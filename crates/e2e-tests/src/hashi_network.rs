// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;
use hashi::Hashi;
use hashi::ServerVersion;
use hashi::config::AnchorCommittee;
use hashi::config::ComplaintResponsePolicy;
use hashi::config::Config as HashiConfig;
use hashi::config::HashiIds;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use sui_futures::service::Service;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::Epoch;
use sui_rpc::proto::sui::rpc::v2::GetEpochRequest;
use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
use sui_sdk_types::Address;
use sui_sdk_types::Identifier;
use sui_sdk_types::ValidatorCommittee;
use sui_transaction_builder::Function;
use sui_transaction_builder::TransactionBuilder;
use tracing::debug;

use crate::BitcoinNodeHandle;
use crate::SuiNetworkHandle;

const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);
const TEST_WEIGHT_DIVISOR: u16 = 100;

pub struct HashiNodeHandle {
    config: HashiConfig,
    pub(crate) config_path: Option<std::path::PathBuf>,
    /// The running service and Hashi instance. Both are dropped together on shutdown
    /// to ensure the database lock is released before a new instance can be created.
    service: Option<(Service, Arc<Hashi>, prometheus::Registry)>,
}

impl Drop for HashiNodeHandle {
    /// Tear the node down and wait (bounded) until nothing holds its database
    /// any more.
    ///
    /// Dropping the `Service` aborts the node's tasks, but a `spawn_blocking`
    /// closure that a task already queued (e.g. the post-reconfig major
    /// compaction) keeps running on the blocking pool with its own `db`
    /// clone. The test's environment directory is deleted right after the
    /// handles drop; if that happens under such a closure, its storage
    /// workers crash on the missing files and the closure can wedge, and the
    /// test runtime then waits on it forever (nextest kills the test at
    /// terminate-after). The database lock is released only once every
    /// handle is gone, so a successful re-open is the exact "no DB work in
    /// flight" signal; the same idiom `create_hashi_retry` uses for restarts.
    fn drop(&mut self) {
        const MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
        const STEP: std::time::Duration = std::time::Duration::from_millis(100);

        if self.service.take().is_none() {
            return;
        }
        let Some(db_path) = self.config.db.as_deref() else {
            return;
        };
        let started = std::time::Instant::now();
        loop {
            match hashi::db::Database::open(db_path) {
                Ok(_probe) => return,
                Err(_) if started.elapsed() < MAX_WAIT => std::thread::sleep(STEP),
                Err(e) => {
                    tracing::warn!(
                        "Hashi node database still locked {:?} after shutdown; \
                         tearing down anyway: {e}",
                        started.elapsed()
                    );
                    return;
                }
            }
        }
    }
}

impl HashiNodeHandle {
    pub fn new(config: HashiConfig) -> Result<Self> {
        Ok(Self {
            config,
            config_path: None,
            service: None,
        })
    }

    pub async fn start(&mut self) -> Result<()> {
        if self.service.is_some() {
            anyhow::bail!("Hashi node already started");
        }
        let (hashi, registry) =
            Self::create_hashi_retry(&self.config, self.config_path.as_deref()).await?;
        let service = hashi.clone().start().await?;
        self.service = Some((service, hashi, registry));
        Ok(())
    }

    pub fn is_running(&self) -> bool {
        self.service.is_some()
    }

    fn create_hashi(
        config: &HashiConfig,
        config_path: Option<&Path>,
    ) -> Result<(Arc<Hashi>, prometheus::Registry)> {
        let server_version = ServerVersion::new("test-hashi", "0.1.0");
        let registry = prometheus::Registry::new();
        let hashi = Hashi::new_with_registry(
            server_version,
            config_path.map(Path::to_path_buf),
            config.clone(),
            &registry,
        )?;
        Ok((hashi, registry))
    }

    /// Create a Hashi instance with retry logic for database lock contention.
    ///
    /// After shutdown, there may be a brief delay before the database lock is released.
    async fn create_hashi_retry(
        config: &HashiConfig,
        config_path: Option<&Path>,
    ) -> Result<(Arc<Hashi>, prometheus::Registry)> {
        const MAX_ATTEMPTS: u32 = 10;

        for attempt in 1..=MAX_ATTEMPTS {
            match Self::create_hashi(config, config_path) {
                Ok(hashi) => return Ok(hashi),
                Err(e) if attempt == MAX_ATTEMPTS => return Err(e),
                Err(e) => {
                    tracing::debug!(
                        "Failed to create Hashi (attempt {attempt}/{MAX_ATTEMPTS}): {e}"
                    );
                    tokio::time::sleep(POLL_INTERVAL).await;
                }
            }
        }
        unreachable!()
    }

    pub async fn shutdown(&mut self) {
        let Some((service, _hashi, _registry)) = self.service.take() else {
            tracing::warn!("Hashi node not running, cannot shutdown");
            return;
        };
        let result = service.shutdown().await;
        if let Err(e) = result {
            tracing::warn!("Hashi shutdown error: {e}");
        }
    }

    pub async fn restart(&mut self) -> Result<()> {
        self.shutdown().await;
        self.start().await
    }

    /// Open the node's DB independently (node must be stopped).
    pub fn open_db(&self) -> Result<hashi::db::Database> {
        assert!(
            self.service.is_none(),
            "Cannot open DB while node is running"
        );
        let db_path = self.config.db.as_deref().expect("db path not set");
        for _ in 0..10 {
            if let Ok(db) = hashi::db::Database::open(db_path) {
                return Ok(db);
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        hashi::db::Database::open(db_path)
    }

    /// Read-only access to the node's underlying `HashiConfig`. Useful for
    /// tests that need to serialise the config to disk (e.g. backup/restore
    /// round-trip tests) without forcing every caller to build their own.
    pub fn config(&self) -> &HashiConfig {
        &self.config
    }

    /// Mutable access to the node's config, which takes effect on its next
    /// (re)start.
    pub fn config_mut(&mut self) -> &mut HashiConfig {
        &mut self.config
    }

    pub fn validator_address(&self) -> sui_sdk_types::Address {
        self.config
            .validator_address()
            .expect("validator_address not set")
    }

    pub fn hashi(&self) -> &Arc<Hashi> {
        &self.service.as_ref().expect("Hashi node not started").1
    }

    #[cfg(test)]
    pub(crate) fn metrics_registry(&self) -> &prometheus::Registry {
        &self.service.as_ref().expect("Hashi node not started").2
    }

    pub fn endpoint_url(&self) -> &str {
        self.config.endpoint_url().expect("endpoint_url not set")
    }

    pub fn metrics_url(&self) -> String {
        format!("http://{}", self.metrics_address())
    }

    pub fn listen_address(&self) -> SocketAddr {
        self.config.listen_address()
    }

    pub fn metrics_address(&self) -> SocketAddr {
        self.config.metrics_http_address()
    }

    pub async fn wait_for_mpc_key(&self, timeout: std::time::Duration) -> Result<()> {
        tokio::time::timeout(timeout, self.wait_for_mpc_key_inner())
            .await
            .map_err(|_| anyhow::anyhow!("MPC key timed out after {:?}", timeout))?
    }

    async fn wait_for_mpc_key_inner(&self) -> Result<()> {
        loop {
            if let Some(mpc_handle) = self.hashi().mpc_handle()
                && mpc_handle.public_key().is_some()
                && self.hashi().signing_verifying_key().is_some()
            {
                return Ok(());
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub(crate) async fn wait_for_local_limiter(&self, timeout: std::time::Duration) -> Result<()> {
        tokio::time::timeout(timeout, self.wait_for_local_limiter_inner())
            .await
            .map_err(|_| anyhow::anyhow!("local limiter bootstrap timed out after {:?}", timeout))
    }

    async fn wait_for_local_limiter_inner(&self) {
        loop {
            if self.hashi().local_limiter().is_some() {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub(crate) async fn wait_for_guardian_client(
        &self,
        timeout: std::time::Duration,
    ) -> Result<()> {
        tokio::time::timeout(timeout, self.wait_for_guardian_client_inner())
            .await
            .map_err(|_| {
                anyhow::anyhow!("guardian client resolution timed out after {:?}", timeout)
            })
    }

    async fn wait_for_guardian_client_inner(&self) {
        loop {
            if self.hashi().guardian_client().is_some() {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub fn current_epoch(&self) -> Option<u64> {
        self.hashi()
            .onchain_state_opt()
            .map(|s| s.state().hashi().committees.epoch())
    }

    pub async fn wait_for_epoch(
        &self,
        target_epoch: u64,
        timeout: std::time::Duration,
    ) -> Result<()> {
        tokio::time::timeout(timeout, self.wait_for_epoch_inner(target_epoch))
            .await
            .map_err(|_| anyhow::anyhow!("Timed out waiting for Hashi epoch {target_epoch}"))
    }

    async fn wait_for_epoch_inner(&self, target_epoch: u64) {
        loop {
            let onchain_state = match self.hashi().onchain_state_opt() {
                Some(state) => state,
                None => {
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                }
            };
            let epoch = onchain_state.state().hashi().committees.epoch();
            if epoch >= target_epoch {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

pub struct HashiNetwork {
    ids: HashiIds,
    /// `UpgradeCap` object id, held by the publisher until the launch tx
    /// (`hashi::finish_publish`) hands it into on-chain custody.
    upgrade_cap_id: Address,
    /// Guardian parameters, published on-chain by the launch tx.
    guardian: hashi::publish::GuardianConfig,
    nodes: Vec<HashiNodeHandle>,
    /// The severable Sui RPC proxy in front of the node selected via
    /// `with_sui_rpc_proxy_for_node`, if any.
    sui_rpc_proxy: Option<crate::tcp_proxy::TcpProxy>,
}

impl HashiNetwork {
    pub fn nodes(&self) -> &[HashiNodeHandle] {
        &self.nodes
    }

    /// The severable Sui RPC proxy set up by `with_sui_rpc_proxy_for_node`.
    pub fn sui_rpc_proxy(&self) -> Option<&crate::tcp_proxy::TcpProxy> {
        self.sui_rpc_proxy.as_ref()
    }

    pub fn upgrade_cap_id(&self) -> Address {
        self.upgrade_cap_id
    }

    pub fn guardian(&self) -> &hashi::publish::GuardianConfig {
        &self.guardian
    }

    pub fn nodes_mut(&mut self) -> &mut [HashiNodeHandle] {
        &mut self.nodes
    }

    /// Send the launch switch (`hashi::finish_publish`): wait until every
    /// `expected` validator is fully registered, assert genesis has not
    /// started, then configure the deploy and hand the `UpgradeCap` into
    /// on-chain custody — unlocking the genesis `start_reconfig`. The
    /// initial committee is exactly the set of fully-registered validators
    /// at this moment.
    pub async fn launch_genesis(
        &self,
        client: &mut sui_rpc::Client,
        publisher: &sui_crypto::ed25519::Ed25519PrivateKey,
        expected: &[Address],
        timeout: std::time::Duration,
    ) -> Result<()> {
        wait_for_registered_validators(&self.nodes[0], expected, timeout).await?;

        // The gate must have held while validators registered: even though
        // every node has been retrying start_reconfig, genesis cannot begin
        // before the launch tx below.
        if let Some(onchain) = self.nodes[0].hashi().onchain_state_opt() {
            anyhow::ensure!(
                onchain.current_committee().is_none()
                    && onchain
                        .state()
                        .hashi()
                        .committees
                        .pending_epoch_change()
                        .is_none(),
                "genesis started before the launch tx (finish_publish)"
            );
        }

        hashi::publish::finish_publish(
            client,
            &publisher.clone().into(),
            &self.ids,
            self.upgrade_cap_id,
            hashi::constants::BITCOIN_REGTEST_CHAIN_ID,
            &self.guardian,
            &hashi::publish::BitcoinConfigOverrides::default(),
        )
        .await?;
        debug!("finish_publish sent — genesis unlocked");
        Ok(())
    }

    pub async fn restart(&mut self) -> Result<()> {
        futures::future::try_join_all(self.nodes.iter_mut().map(|node| node.restart())).await?;
        Ok(())
    }

    pub fn ids(&self) -> HashiIds {
        self.ids
    }

    pub async fn register_and_start_pending_node(&mut self, client: sui_rpc::Client) -> Result<()> {
        // The registration call must route through the package that is enabled
        // NOW (the default boot upgrades and disables v1 — the original id
        // aborts at `versioning::assert_version_enabled`). The pending node has
        // no Hashi instance to read the chain through, so borrow a running
        // node's onchain state for the executor's version routing.
        let onchain_state = self
            .nodes
            .iter()
            .find(|n| n.is_running())
            .map(|n| n.hashi().onchain_state().clone());
        let node = self
            .nodes
            .iter_mut()
            .find(|n| n.service.is_none())
            .ok_or_else(|| anyhow::anyhow!("no pending nodes to start"))?;
        // The node's ports were picked (and released) when the network was
        // built, and have sat unbound through everything the test did since —
        // minutes, under the upgraded-chain boot — so on a busy CI runner
        // another process may hold them by now, and the gRPC server panics on
        // bind. Re-pick immediately before the registration that publishes the
        // endpoint on-chain, shrinking the reservation window to milliseconds.
        let listen_addr =
            std::net::SocketAddr::from(([127, 0, 0, 1], hashi::config::get_available_port()));
        node.config.listen_address = Some(listen_addr);
        node.config.endpoint_url = Some(format!("https://{listen_addr}"));
        node.config.metrics_http_address = Some(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            hashi::config::get_available_port(),
        )));
        register_onchain(client, &node.config, onchain_state.as_ref()).await?;
        node.start().await?;
        Ok(())
    }

    /// Start every validator that isn't already running, staggered to avoid the
    /// Kyoto peer-ban cascade on regtest. Does NOT register them on-chain —
    /// registration is the operator's responsibility (e.g. via the CLI in
    /// localnet `--manual` mode); a node that boots already-registered simply
    /// publishes its next-epoch keys and proceeds to genesis.
    pub async fn start_pending_validators(&mut self) -> Result<()> {
        let mut first = true;
        for node in self.nodes.iter_mut().filter(|n| !n.is_running()) {
            if !first {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            first = false;
            node.start().await?;
        }
        Ok(())
    }
}

pub struct HashiNetworkBuilder {
    pub num_nodes: usize,
    /// `None` means all `num_nodes` are active (default).
    pub num_initially_active_nodes: Option<usize>,
    pub test_batch_size_per_weight: Option<u16>,
    /// `None` means full Sui voting power weights (no reduction).
    pub test_weight_divisor: Option<u16>,
    /// Overrides `withdrawal_batching_delay_ms` in each node's config.
    /// Defaults to `Some(0)` (no delay) for tests.
    pub withdrawal_batching_delay_ms: Option<u64>,
    /// Overrides `withdrawal_max_batch_size` in each node's config.
    /// `None` uses the production default (40).
    pub withdrawal_max_batch_size: Option<usize>,
    /// Overrides `max_mempool_chain_depth` in each node's config.
    /// `None` uses the production default (5).
    pub max_mempool_chain_depth: Option<usize>,
    /// Node index whose shares should be corrupted by all other nodes,
    /// triggering the complaint recovery flow.
    pub test_corrupt_shares_target: Option<usize>,
    /// Overrides `complaint_response_policy` in each node's config. `None`
    /// answers every complaint when `test_corrupt_shares_target` is set, and
    /// otherwise keeps the production default (answer none).
    pub complaint_response_policy: Option<ComplaintResponsePolicy>,
    /// Node index whose Sui RPC connection is routed through a severable
    /// [`TcpProxy`](crate::tcp_proxy::TcpProxy), so tests can simulate a
    /// fullnode outage for that node alone.
    pub sui_rpc_proxy_node: Option<usize>,
    pub enforce_verified_sui_clock: bool,
}

impl HashiNetworkBuilder {
    pub fn new() -> Self {
        Self {
            num_nodes: 1,
            num_initially_active_nodes: None,
            test_batch_size_per_weight: None,
            test_weight_divisor: Some(TEST_WEIGHT_DIVISOR),
            withdrawal_batching_delay_ms: Some(0),
            withdrawal_max_batch_size: None,
            max_mempool_chain_depth: None,
            test_corrupt_shares_target: None,
            complaint_response_policy: None,
            sui_rpc_proxy_node: None,
            enforce_verified_sui_clock: false,
        }
    }

    pub fn with_num_nodes(mut self, num_nodes: usize) -> Self {
        self.num_nodes = num_nodes;
        self
    }

    pub fn with_initially_active(mut self, initially_active: usize) -> Self {
        self.num_initially_active_nodes = Some(initially_active);
        self
    }

    pub fn with_batch_size_per_weight(mut self, batch_size_per_weight: u16) -> Self {
        self.test_batch_size_per_weight = Some(batch_size_per_weight);
        self
    }

    pub fn with_corrupt_shares_target(mut self, target_node_index: usize) -> Self {
        self.test_corrupt_shares_target = Some(target_node_index);
        self
    }

    pub fn with_complaint_response_policy(mut self, policy: ComplaintResponsePolicy) -> Self {
        self.complaint_response_policy = Some(policy);
        self
    }

    pub fn with_sui_rpc_proxy_for_node(mut self, node_index: usize) -> Self {
        self.sui_rpc_proxy_node = Some(node_index);
        self
    }

    pub fn with_verified_sui_clock_enforced(mut self) -> Self {
        self.enforce_verified_sui_clock = true;
        self
    }

    pub fn with_full_voting_power(mut self) -> Self {
        self.test_weight_divisor = None;
        self
    }

    pub fn with_withdrawal_batching_delay_ms(mut self, ms: u64) -> Self {
        self.withdrawal_batching_delay_ms = Some(ms);
        self
    }

    pub fn with_withdrawal_max_batch_size(mut self, size: usize) -> Self {
        self.withdrawal_max_batch_size = Some(size);
        self
    }

    pub fn with_max_mempool_chain_depth(mut self, depth: usize) -> Self {
        self.max_mempool_chain_depth = Some(depth);
        self
    }

    pub async fn build(
        self,
        dir: &Path,
        sui: &SuiNetworkHandle,
        bitcoin: &BitcoinNodeHandle,
        hashi_ids: HashiIds,
        upgrade_cap_id: Address,
        guardian: hashi::publish::GuardianConfig,
    ) -> Result<HashiNetwork> {
        let bitcoin_rpc = bitcoin.rpc_url().to_owned();
        let sui_rpc = sui.rpc_url.clone();
        // Interpose the severable proxy for the selected node before the
        // configs are built, so that node dials the proxy from boot.
        let sui_rpc_proxy = match self.sui_rpc_proxy_node {
            Some(index) => {
                assert!(index < self.num_nodes, "proxied node index out of range");
                let target: std::net::SocketAddr = sui_rpc
                    .strip_prefix("http://")
                    .ok_or_else(|| anyhow::anyhow!("unexpected sui rpc url format: {sui_rpc}"))?
                    .parse()?;
                Some(crate::tcp_proxy::TcpProxy::start(target).await?)
            }
            None => None,
        };
        let service_info = sui
            .client
            .clone()
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner();
        let genesis = sui
            .client
            .clone()
            .ledger_client()
            .get_epoch(
                GetEpochRequest::new(0).with_read_mask(FieldMask::from_paths([
                    Epoch::path_builder().committee().finish(),
                ])),
            )
            .await?
            .into_inner();
        let anchor =
            AnchorCommittee::from(&ValidatorCommittee::try_from(genesis.epoch().committee())?);

        // Resolve the corrupt shares target index to a validator address.
        let corrupt_target_address = self.test_corrupt_shares_target.map(|idx| {
            *sui.validator_keys
                .keys()
                .nth(idx)
                .expect("corrupt target index out of range")
        });

        let mut configs = Vec::with_capacity(self.num_nodes);
        for (i, (validator_address, private_key)) in
            sui.validator_keys.iter().take(self.num_nodes).enumerate()
        {
            let mut config = HashiConfig::new_for_testing();
            config.test_weight_divisor = self.test_weight_divisor;
            config.test_batch_size_per_weight = self.test_batch_size_per_weight;
            config.withdrawal_batching_delay_ms = self.withdrawal_batching_delay_ms;
            config.withdrawal_max_batch_size = self.withdrawal_max_batch_size;
            config.max_mempool_chain_depth = self.max_mempool_chain_depth;
            config.test_sui_anchor_committee = Some(anchor.clone());
            config.test_enforce_verified_sui_clock =
                self.enforce_verified_sui_clock.then_some(true);
            // All nodes EXCEPT the target corrupt shares for the target.
            if let Some(target_addr) = corrupt_target_address
                && Some(i) != self.test_corrupt_shares_target
            {
                config.test_corrupt_shares_for = Some(target_addr);
            }
            config.complaint_response_policy = self
                .complaint_response_policy
                .clone()
                .or(corrupt_target_address.map(|_| ComplaintResponsePolicy::AllowAll));
            // Deliberately NO local `guardian_endpoint`: nodes must resolve
            // the guardian client lazily from the on-chain guardian_node_url set
            // by the launch tx, so every e2e run exercises the
            // guardian-set-up-last path.
            config.hashi_ids = Some(hashi_ids);
            config.validator_address = Some(*validator_address);
            config.operator_private_key = Some(private_key.to_pem()?);
            config.sui_rpc = match (&sui_rpc_proxy, self.sui_rpc_proxy_node) {
                (Some(proxy), Some(index)) if index == i => Some(proxy.url()),
                _ => Some(sui_rpc.clone()),
            };
            config.bitcoin_rpc = Some(bitcoin_rpc.clone());
            config.bitcoin_rpc_auth = Some(hashi::btc_monitor::config::BtcRpcAuth::UserPass(
                crate::bitcoin_node::RPC_USER.into(),
                crate::bitcoin_node::RPC_PASSWORD.into(),
            ));
            config.bitcoin_trusted_peers = Some(vec![bitcoin.p2p_address()]);
            config.bitcoin_chain_id = Some(hashi::constants::BITCOIN_REGTEST_CHAIN_ID.to_string());
            config.sui_chain_id = service_info.chain_id.clone();
            let node_name = validator_address.to_string();
            config.backup_dir = dir.join("backups").join(&node_name);
            config.db = Some(dir.join(node_name));
            configs.push(config);
        }

        let initially_active = self.num_initially_active_nodes.unwrap_or(configs.len());
        assert!(
            initially_active <= configs.len(),
            "initially_active ({initially_active}) must be <= num_nodes ({})",
            configs.len()
        );
        // Nodes register themselves on startup, and will trigger
        // start_reconfig + DKG + end_reconfig automatically once the
        // publisher sends finish_publish (the launch switch), which the
        // harness does after all initially-active validators are registered.
        let mut nodes = Vec::with_capacity(configs.len());
        for config in configs {
            let node_handle = HashiNodeHandle::new(config)?;
            nodes.push(node_handle);
        }
        // Start only the active nodes.
        // Stagger startup so each validator's Kyoto light client finishes its
        // initial compact-filter-header sync before the next one connects to
        // the same bitcoind P2P peer. Without this delay all Kyoto instances
        // race on CFilter headers, triggering peer bans and crashes on regtest
        // (which has no DNS seeds for recovery).
        for (i, node) in nodes[..initially_active].iter_mut().enumerate() {
            if i > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            node.start().await?;
            debug!(
                "Created Hashi node {} at listen: {}, endpoint: {}, metrics: {}",
                node.config.validator_address()?,
                node.listen_address(),
                node.endpoint_url(),
                node.metrics_address()
            );
        }

        let network = HashiNetwork {
            ids: hashi_ids,
            upgrade_cap_id,
            guardian,
            nodes,
            sui_rpc_proxy,
        };

        // Unlock genesis, then wait for the initial committee to appear
        // on-chain, which indicates that the genesis bootstrap
        // (start_reconfig → DKG → end_reconfig) has completed. Skipped when
        // no nodes are started up front (e.g. localnet `--manual` mode,
        // where registration and launch are driven externally after the
        // validators are launched).
        if initially_active > 0 {
            // The genesis committee is formed from whoever is fully
            // registered when start_reconfig lands, so every
            // initially-active validator must be registered (with its
            // next-epoch keys) before the launch tx unlocks it.
            let expected = network.nodes[..initially_active]
                .iter()
                .map(|node| node.config.validator_address())
                .collect::<Result<Vec<_>>>()?;
            let publisher = sui
                .user_keys
                .first()
                .ok_or_else(|| anyhow::anyhow!("no publisher key in Sui network handle"))?;
            let mut client = sui.client.clone();
            network
                .launch_genesis(
                    &mut client,
                    publisher,
                    &expected,
                    std::time::Duration::from_secs(120),
                )
                .await?;

            let genesis_timeout = std::time::Duration::from_secs(120);
            tokio::time::timeout(genesis_timeout, async {
                loop {
                    if let Some(onchain) = network.nodes[0].hashi().onchain_state_opt()
                        && onchain.current_committee().is_some()
                        && onchain
                            .state()
                            .hashi()
                            .committees
                            .pending_epoch_change()
                            .is_none()
                    {
                        break;
                    }
                    tokio::time::sleep(POLL_INTERVAL).await;
                }
            })
            .await
            .map_err(|_| anyhow::anyhow!("Timed out waiting for initial committee to form"))?;
            debug!("Initial committee formed on-chain");
        }

        Ok(network)
    }
}

/// Wait until every `expected` validator is fully registered on-chain:
/// present in the members bag with its next-epoch encryption key set (the
/// last piece a node registers before it is eligible for the genesis
/// committee).
pub async fn wait_for_registered_validators(
    node: &HashiNodeHandle,
    expected: &[Address],
    timeout: std::time::Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, async {
        loop {
            if let Some(onchain) = node.hashi().onchain_state_opt()
                && expected.iter().all(|address| {
                    onchain
                        .state()
                        .hashi()
                        .committees
                        .members()
                        .get(address)
                        .is_some_and(|m| m.next_epoch_encryption_public_key().is_some())
                })
            {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Timed out waiting for validators to register on-chain"))
}

impl Default for HashiNetworkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// `onchain_state` supplies the executor's version routing so the register
/// call executes the package that is enabled at submission time. Without it
/// the executor falls back to the ORIGINAL package id, which aborts once the
/// post-upgrade boot has disabled v1.
async fn register_onchain(
    client: sui_rpc::Client,
    config: &HashiConfig,
    onchain_state: Option<&hashi::onchain::OnchainState>,
) -> Result<()> {
    let signer = config.operator_private_key()?;
    let hashi_ids = config.hashi_ids();
    let mut executor = hashi::sui_tx_executor::SuiTxExecutor::new(
        client,
        signer,
        hashi_ids,
        hashi::sui_tx_executor::draft_check::Caller::Cli,
    );
    if let Some(onchain_state) = onchain_state {
        executor = executor.with_onchain_state(onchain_state);
    }
    executor
        .execute_register_or_update_validator(config, None, None, None, true)
        .await
        .map(|_| ())
}

/// `call_package_id` is the package the Move call routes through — the
/// chain's LATEST package (resolve it from a node's onchain state after the
/// boot-time upgrade); the original id aborts once v1 is disabled.
pub async fn update_tls_public_key(
    client: sui_rpc::Client,
    config: &HashiConfig,
    call_package_id: Address,
) -> Result<()> {
    let hashi_ids = config.hashi_ids();
    let private_key = config.operator_private_key()?;
    let validator_address = config.validator_address()?;
    let tls_key = config.tls_public_key()?;

    let mut executor = hashi::sui_tx_executor::SuiTxExecutor::new(
        client,
        private_key,
        hashi_ids,
        hashi::sui_tx_executor::draft_check::Caller::Cli,
    );

    let mut builder = TransactionBuilder::new();

    let hashi_arg = builder.object(executor.hashi_input().await?);
    let validator_address_arg = builder.pure(&validator_address);
    let tls_key_arg = builder.pure(&tls_key.as_bytes().to_vec());

    let preimage = hashi_types::committee::tls_proof_of_possession_preimage(
        hashi_ids.hashi_object_id,
        validator_address,
        *tls_key.as_bytes(),
    );
    let pop = ed25519_dalek::Signer::sign(&config.tls_private_key()?, &preimage);
    let tls_pop_arg = builder.pure(&pop.to_bytes().to_vec());

    builder.move_call(
        Function::new(
            call_package_id,
            Identifier::from_static("validator"),
            Identifier::from_static("update_tls_public_key"),
        ),
        vec![hashi_arg, validator_address_arg, tls_key_arg, tls_pop_arg],
    );

    let response = executor.execute(builder).await?;
    assert!(
        response.transaction().effects().status().success(),
        "update_tls_public_key failed"
    );

    Ok(())
}
