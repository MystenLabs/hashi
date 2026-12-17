// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The auditor polls Sui, guardian logs, and Bitcoin through these methods.
//!
//! Why it exists:
//! - `RpcPollers` owns the three source handles and records how far each source is checked.
//! - Auditor tick handlers read each source and update the flow machines.
//!
//! How it works:
//! 1. Read Sui events and guardian logs into the flow machines.
//! 2. Check that each deposit approval names an output that pays it.
//! 3. Check Bitcoin confirmations from each withdrawal's Sui approval on, also with no guardian log.
//! 4. Find each source that is behind its limit. The auditor reports it as a `SourceStale` finding.
//! 5. Leave pool updates and checks to the auditor scheduler.
//! 6. At startup, catch up Sui, then the guardian, then Bitcoin. Retry a failed source with a
//!    backoff until it is current, but once the snapshot records a full Bitcoin pass, stop
//!    retrying the guardian and Bitcoin `CATCH_UP_SOURCE_LIMIT` after Sui is current.

use super::Auditor;
use crate::config::Config;
use crate::domain::Cursors;
use crate::findings::MonitorFinding;
use crate::metrics::SOURCE_BTC;
use crate::metrics::SOURCE_GUARDIAN;
use crate::metrics::SOURCE_SUI;
use crate::rpc::PollCursor;
use crate::rpc::btc::BtcRpcClient;
use crate::rpc::btc::checked_confirmation_threshold;
use crate::rpc::esplora::EsploraClient;
use crate::rpc::guardian::GuardianCursor;
use crate::rpc::guardian::GuardianWithdrawalsPoller;
use crate::rpc::sui::HashiSettings;
use crate::rpc::sui::SuiPoller;
use crate::state_machine::DepositStateMachine;
use crate::state_machine::WithdrawalStateMachine;
use bitcoin::Txid;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::time::Duration;
use sui_sdk_types::Address;
use tokio::time::Instant;

/// How far behind a source may fall before a `SourceStale` finding, in
/// seconds. The guardian cursor is the start of the current hour directory,
/// which is finished 10 minutes after the hour, at the next poll. So it
/// normally lags up to about 75 minutes. Sui and Bitcoin lag a few minutes.
pub(crate) const SOURCE_STALE_LIMIT: u64 = 3 * 60 * 60;

pub struct RpcPollers {
    pub guardian_poller: GuardianWithdrawalsPoller,
    pub sui_poller: SuiPoller,
    pub btc_client: BtcRpcClient,
    /// The reference Bitcoin source. See `approval_checks`.
    pub reference_btc: EsploraClient,
    /// When the last full Bitcoin pass started, restored from the snapshot at
    /// startup, or `None` if none is recorded.
    pub(super) btc_checked_through: Option<UnixSeconds>,
    /// The Hashi object, whose settings the auditor re-reads.
    pub(super) hashi_object_id: Address,
    /// The settings the monitor judges at. See `settings`.
    pub(super) settings: HashiSettings,
    /// The settings of the last good read.
    pub(super) onchain_settings: HashiSettings,
    /// The Hashi object's version at the last good read.
    pub(super) settings_version: u64,
    /// When the last good settings read finished.
    pub(super) settings_read_at: UnixSeconds,
    /// The package version the `UpgradeCap` held at startup, with its id.
    pub(super) newest_package: Option<(u64, Address)>,
    /// The enabled package versions at the last good settings read.
    pub(super) enabled_versions: BTreeSet<u64>,
}

impl RpcPollers {
    /// Initialize the source handles at their saved or genesis positions.
    pub async fn new(
        cfg: &Config,
        guardian_start: GuardianCursor,
        sui_start: u64,
    ) -> anyhow::Result<Self> {
        let mut guardian_poller = GuardianWithdrawalsPoller::new(cfg, guardian_start).await?;
        let (hashi_btc_keys, hashi_object_id) = guardian_poller
            .read_hashi_identity(cfg.deployment.bitcoin_network)
            .await?;
        let mut sui_poller = SuiPoller::new(&cfg.sui, hashi_btc_keys, hashi_object_id, sui_start)?;
        let read = sui_poller.read_settings(hashi_object_id).await?;
        let confirmations = checked_confirmation_threshold(
            read.settings.confirmation_threshold,
            cfg.deployment.bitcoin_network,
        )?;
        let settings = HashiSettings {
            confirmation_threshold: confirmations,
            ..read.settings
        };
        tracing::info!(
            confirmations,
            deposit_delay_secs = settings.deposit_delay_secs,
            "read Hashi's Bitcoin confirmation threshold and deposit delay"
        );
        sui_poller.find_hbtc_treasury_cap(hashi_object_id).await?;
        Ok(Self {
            guardian_poller,
            sui_poller,
            btc_client: BtcRpcClient::new(cfg, confirmations, SOURCE_STALE_LIMIT)?,
            reference_btc: EsploraClient::new(&cfg.btc.reference_api_url, confirmations),
            btc_checked_through: None,
            hashi_object_id,
            settings,
            onchain_settings: read.settings,
            settings_version: read.version,
            settings_read_at: now_timestamp_secs(),
            newest_package: read.newest_package,
            enabled_versions: read.enabled_versions,
        })
    }

    pub fn cursors(&self) -> Cursors {
        Cursors {
            sui: self.sui_read_until(),
            guardian: self.guardian_read_until(),
        }
    }

    /// A `SourceStale` finding for each source checked longer ago than
    /// `SOURCE_STALE_LIMIT`.
    pub fn stale_sources(&self, now: UnixSeconds) -> Vec<MonitorFinding> {
        [
            (SOURCE_SUI, self.sui_read_until()),
            (SOURCE_GUARDIAN, self.guardian_read_until()),
            (SOURCE_BTC, self.btc_read_until()),
        ]
        .into_iter()
        .filter(|(_, checked_through)| now.saturating_sub(*checked_through) > SOURCE_STALE_LIMIT)
        .map(|(source, checked_through)| MonitorFinding::SourceStale {
            source,
            checked_through,
            limit_secs: SOURCE_STALE_LIMIT,
        })
        .collect()
    }
}

// ====================
//         Sui
// ====================

impl RpcPollers {
    pub fn sui_read_until(&self) -> UnixSeconds {
        self.sui_poller.read_until()
    }

    /// The newest checkpoint the Sui node serves.
    async fn latest_sui_checkpoint(&mut self) -> anyhow::Result<u64> {
        self.sui_poller.latest_checkpoint().await
    }

    /// Fail unless the Sui node still serves the start. See
    /// `SuiPoller::ensure_start_is_served`.
    pub async fn ensure_sui_serves_start(&mut self) -> anyhow::Result<()> {
        self.sui_poller.ensure_start_is_served().await
    }
}

impl Auditor {
    pub async fn tick_sui(&mut self) -> anyhow::Result<()> {
        // The head at the tick's start bounds the tick, so it ends.
        let up_to = self.rpc_pollers.latest_sui_checkpoint().await?;
        while let Some(poll) = self.rpc_pollers.sui_poller.poll(up_to).await? {
            self.report_findings("sui", &poll.findings);
            self.learn_unknown_types(poll.unknown_types).await;
            self.learn_versions(poll.versions);
            self.ingest_batch(poll.events);
            self.metrics
                .set_checked_through(SOURCE_SUI, self.rpc_pollers.sui_read_until());
        }
        Ok(())
    }
}

// ====================
//       Guardian
// ====================

impl RpcPollers {
    pub fn guardian_read_until(&self) -> UnixSeconds {
        self.guardian_poller.read_until()
    }
}

impl Auditor {
    /// Read every finished directory, then the new logs of the current one.
    pub async fn tick_guardian(&mut self) -> anyhow::Result<()> {
        loop {
            let poll = self.rpc_pollers.guardian_poller.poll().await?;
            self.report_findings("guardian", &poll.findings);
            self.ingest_batch(poll.events);
            self.metrics
                .set_checked_through(SOURCE_GUARDIAN, self.rpc_pollers.guardian_read_until());
            if !poll.dir_done {
                return Ok(());
            }
        }
    }
}

// ====================
//       Bitcoin
// ====================

impl RpcPollers {
    pub fn btc_read_until(&self) -> UnixSeconds {
        self.btc_checked_through.unwrap_or_default()
    }
}

impl Auditor {
    /// Collect Bitcoin lookup targets and log their counts.
    fn txids_to_poll(&self) -> Vec<Txid> {
        let withdrawals = self
            .pending_withdrawals
            .values()
            .filter(|sm| sm.expects_btc());
        let deposits = self.pending_deposits.values().filter(|sm| sm.expects_btc());
        let withdrawal_count = withdrawals.clone().count();
        let deposit_count = deposits.clone().count();
        let unique_txids = withdrawals
            .map(WithdrawalStateMachine::btc_txid)
            .chain(deposits.map(DepositStateMachine::btc_txid))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        tracing::info!(
            withdrawal_count,
            deposit_count,
            unique_txids = unique_txids.len(),
            "starting bitcoin confirmation lookups"
        );
        unique_txids
    }

    /// Pings Bitcoin RPC for all relevant withdrawals & deposits.
    /// Returns domain findings and bubbles up infra errors. `started_at` is
    /// taken before the lookups, so the machines record it as their check time.
    fn fetch_btc_info(&mut self, started_at: UnixSeconds) -> anyhow::Result<Vec<MonitorFinding>> {
        let tip_height = self.rpc_pollers.btc_client.synced_height();
        // Before the node's sync check can fail the tick: a node that peers
        // withhold blocks from fails it, and the reference source still checks.
        // Report now, so that a later error in this tick does not lose them.
        let approvals = self.check_approvals(tip_height.as_ref().ok().copied());
        self.report_findings("btc", &approvals);
        let tip_height = tip_height?;
        // A "not confirmed yet" answer goes stale. A confirmed one is kept
        // until no flow names its txid.
        self.rpc_pollers.btc_client.forget_unconfirmed();
        let unique_txids = self.txids_to_poll();
        self.rpc_pollers
            .btc_client
            .prefetch_confirmations(&unique_txids, tip_height)?;
        let mut findings = Vec::new();
        for sm in self.pending_withdrawals.values_mut() {
            findings.extend(sm.try_fetch_btc_tx(
                &self.cfg.timing,
                &self.rpc_pollers.btc_client,
                started_at,
            )?);
        }

        for sm in self.pending_deposits.values_mut() {
            findings.extend(sm.try_fetch_btc_tx(
                &self.cfg.timing,
                &self.rpc_pollers.btc_client,
                started_at,
            )?);
        }

        Ok(findings)
    }

    /// Read Bitcoin confirmations and report findings for pending flows.
    /// Complete flows' dependent machines must already be closed or ready to close when this tick finishes.
    pub fn tick_btc(&mut self) -> anyhow::Result<()> {
        let started_at = now_timestamp_secs();
        let findings = self.fetch_btc_info(started_at)?;
        // The machines Bitcoin answered stay until pool maintenance removes them.
        tracing::info!(
            withdrawals_waiting = self
                .pending_withdrawals
                .values()
                .filter(|sm| sm.expects_btc())
                .count(),
            deposits_waiting = self
                .pending_deposits
                .values()
                .filter(|sm| sm.expects_btc())
                .count(),
            "finished bitcoin confirmation lookups"
        );
        self.report_findings("btc", &findings);
        self.rpc_pollers.btc_checked_through = Some(started_at);
        self.metrics.set_checked_through(SOURCE_BTC, started_at);
        Ok(())
    }
}

// ====================
//   Initial catch-up
// ====================

/// The wait after the first failed try of an initial catch-up.
const CATCH_UP_FIRST_BACKOFF: Duration = Duration::from_secs(1);
/// The longest wait between two tries of a failed initial catch-up.
const CATCH_UP_MAX_BACKOFF: Duration = Duration::from_secs(60);
const CATCH_UP_SOURCE_LIMIT: Duration = Duration::from_secs(60);

/// The wait before the next try of a failed initial catch-up. It doubles at
/// each failure, up to `CATCH_UP_MAX_BACKOFF`, and ends at the deadline at the
/// latest.
struct CatchUpBackoff {
    delay: Duration,
    deadline: Option<Instant>,
}

impl CatchUpBackoff {
    fn new(deadline: Option<Instant>) -> Self {
        Self {
            delay: CATCH_UP_FIRST_BACKOFF,
            deadline,
        }
    }

    /// Log the failure, then wait before the next try and return true. At or
    /// past the deadline, return false without waiting.
    async fn wait(&mut self, source: &'static str, error: anyhow::Error) -> bool {
        let now = Instant::now();
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            tracing::warn!(
                source,
                ?error,
                "initial catch-up failed; the loop retries it"
            );
            return false;
        }
        let delay = self
            .deadline
            .map_or(self.delay, |deadline| self.delay.min(deadline - now));
        tracing::warn!(
            source,
            ?error,
            retry_in = ?delay,
            "initial catch-up failed; retrying"
        );
        tokio::time::sleep(delay).await;
        self.delay = (self.delay * 2).min(CATCH_UP_MAX_BACKOFF);
        true
    }
}

impl Auditor {
    /// Catch up Sui, then the guardian, then Bitcoin. Sui and the guardian add
    /// the machines, so Bitcoin comes last to look them up. Retry a failed
    /// source until it is current, except as `source_deadline` says.
    pub async fn persistent_catch_up(&mut self) {
        let mut backoff = CatchUpBackoff::new(None);
        while let Err(error) = self.tick_sui().await {
            backoff.wait(SOURCE_SUI, error).await;
        }
        tracing::info!(source = SOURCE_SUI, "finished initial catch-up");
        let deadline = self.source_deadline();
        if self.catch_up_guardian(deadline).await {
            tracing::info!(source = SOURCE_GUARDIAN, "finished initial catch-up");
        }
        if self.catch_up_btc(deadline).await {
            tracing::info!(source = SOURCE_BTC, "finished initial catch-up");
        }
    }

    fn source_deadline(&self) -> Option<Instant> {
        self.rpc_pollers
            .btc_checked_through
            .is_some()
            .then(|| Instant::now() + CATCH_UP_SOURCE_LIMIT)
    }

    async fn catch_up_guardian(&mut self, deadline: Option<Instant>) -> bool {
        let mut backoff = CatchUpBackoff::new(deadline);
        loop {
            let Err(error) = self.tick_guardian().await else {
                return true;
            };
            if !backoff.wait(SOURCE_GUARDIAN, error).await {
                return false;
            }
        }
    }

    async fn catch_up_btc(&mut self, deadline: Option<Instant>) -> bool {
        let mut backoff = CatchUpBackoff::new(deadline);
        loop {
            self.reread_settings().await;
            let Err(error) = self.tick_btc() else {
                return true;
            };
            if !backoff.wait(SOURCE_BTC, error).await {
                return false;
            }
        }
    }
}

#[cfg(test)]
impl RpcPollers {
    /// Create source handles for tests that do not poll external services.
    pub fn for_tests(cfg: &Config, timestamp: UnixSeconds) -> Self {
        use crate::rpc::btc::MAINNET_MIN_CONFIRMATIONS;
        use crate::rpc::sui::tests::poller_scanned;

        Self {
            guardian_poller: GuardianWithdrawalsPoller::for_tests(cfg, timestamp),
            sui_poller: poller_scanned(timestamp),
            btc_client: BtcRpcClient::new(cfg, MAINNET_MIN_CONFIRMATIONS, SOURCE_STALE_LIMIT)
                .unwrap(),
            reference_btc: EsploraClient::new(
                &cfg.btc.reference_api_url,
                MAINNET_MIN_CONFIRMATIONS,
            ),
            btc_checked_through: Some(timestamp),
            hashi_object_id: Address::ZERO,
            settings: HashiSettings {
                confirmation_threshold: MAINNET_MIN_CONFIRMATIONS,
                deposit_delay_secs: 600,
            },
            onchain_settings: HashiSettings {
                confirmation_threshold: MAINNET_MIN_CONFIRMATIONS,
                deposit_delay_secs: 600,
            },
            settings_version: 0,
            settings_read_at: timestamp,
            newest_package: None,
            enabled_versions: BTreeSet::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::auditor_with;
    use crate::domain::DepositId;
    use crate::domain::SuiDepositApprovedEvent;
    use crate::metrics::MonitorMetrics;
    use crate::rpc::sui::tests::poller_serving_hashi;
    use crate::test_utils::btc_rpc_answering;
    use crate::test_utils::p2wpkh;
    use crate::test_utils::synced_btc_node_answers;
    use bitcoin::Amount;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use bitcoin::TxOut;
    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::transaction::Version;
    use std::sync::Arc;

    const IN_IBD: &str = r#"{"result":{"chain":"regtest","blocks":90,"headers":100,"time":0,"initialblockdownload":true},"error":null,"id":"hashi-monitor"}"#;

    fn auditor_with_btc_answers(bodies: Vec<String>) -> Auditor {
        let (rpc_url, _server) = btc_rpc_answering(bodies);
        let mut cfg = Config::for_tests();
        cfg.btc.rpc_url = rpc_url;
        auditor_with(&cfg, Arc::new(MonitorMetrics::new()))
    }

    #[tokio::test(start_paused = true)]
    async fn a_restart_leaves_a_bitcoin_node_that_is_not_synced_to_the_loop() {
        let mut auditor = auditor_with_btc_answers(vec![IN_IBD.to_string(); 20]);
        let mut state = auditor.state();
        state.btc_checked_through = Some(1_700_000_000);
        auditor.restore(state);
        let deadline = auditor.source_deadline();
        let started = Instant::now();

        let caught_up =
            tokio::time::timeout(Duration::from_secs(600), auditor.catch_up_btc(deadline)).await;

        assert_eq!(caught_up, Ok(false));
        assert!(started.elapsed() >= Duration::from_secs(60));
        assert_eq!(auditor.rpc_pollers.btc_read_until(), 1_700_000_000);
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_run_waits_for_bitcoin_to_answer_the_history() {
        let mut bodies = vec![IN_IBD.to_string(); 8];
        bodies.extend(synced_btc_node_answers());
        let mut auditor = auditor_with_btc_answers(bodies);
        let mut state = auditor.state();
        state.btc_checked_through = None;
        auditor.restore(state);
        assert_eq!(auditor.state().btc_checked_through, None);
        let deadline = auditor.source_deadline();

        let caught_up =
            tokio::time::timeout(Duration::from_secs(600), auditor.catch_up_btc(deadline)).await;

        assert_eq!(caught_up, Ok(true));
        assert!(auditor.state().btc_checked_through.is_some());
    }

    #[tokio::test]
    async fn each_bitcoin_catch_up_attempt_judges_at_the_settings_read_just_before_it() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: p2wpkh(0x54),
            }],
        };
        let mut bodies = vec![IN_IBD.to_string()];
        bodies.extend(synced_btc_node_answers());
        bodies.extend([
            format!(
                r#"[{{"result":{{"hex":"{}","blockhash":"{}","confirmations":3}},"error":null,"id":0}}]"#,
                serialize_hex(&tx),
                "11".repeat(32),
            ),
            r#"[{"result":{"time":900,"height":98},"error":null,"id":0}]"#.to_string(),
            format!(r#"[{{"result":"{}","error":null,"id":0}}]"#, "22".repeat(32)),
            r#"[{"result":{"time":1000,"height":100},"error":null,"id":0}]"#.to_string(),
            r#"[{"result":{"confirmations":3},"error":null,"id":0}]"#.to_string(),
        ]);
        let mut auditor = auditor_with_btc_answers(bodies);
        auditor.rpc_pollers.sui_poller = poller_serving_hashi(vec![(1, 6), (2, 3)], 0).await;
        let mut state = auditor.state();
        state.btc_checked_through = None;
        auditor.restore(state);
        let approval = SuiDepositApprovedEvent {
            timestamp_secs: now_timestamp_secs() - 3_600,
            request_id: sui_sdk_types::Address::new([1; 32]),
            deposit_id: DepositId::new(tx.compute_txid(), 0),
            amount: 5_000,
            script_pubkey: p2wpkh(0x54),
        };
        let request_id = approval.request_id;
        auditor.unsettled_approvals.insert(
            approval.request_id,
            (approval, Some(now_timestamp_secs() + 3_600)),
        );
        let deadline = auditor.source_deadline();

        let caught_up =
            tokio::time::timeout(Duration::from_secs(30), auditor.catch_up_btc(deadline)).await;

        assert_eq!(caught_up, Ok(true));
        assert!(!auditor.unsettled_approvals.contains_key(&request_id));
        assert!(
            !auditor.metrics.render().contains("DepositUnbacked"),
            "{}",
            auditor.metrics.render()
        );
    }

    #[tokio::test]
    async fn a_source_behind_its_limit_is_stale() {
        let mut pollers = RpcPollers::for_tests(&Config::for_tests(), 1_700_000_000);
        let sui = pollers.sui_read_until();
        let guardian = pollers.guardian_read_until();
        pollers.btc_checked_through = Some(sui);
        let stale = |now| {
            pollers
                .stale_sources(now)
                .into_iter()
                .map(|finding| match finding {
                    MonitorFinding::SourceStale { source, .. } => source,
                    other => panic!("unexpected {other}"),
                })
                .collect::<Vec<_>>()
        };

        // The guardian cursor is at the start of the hour, behind Sui.
        assert!(guardian < sui);
        assert!(stale(guardian + SOURCE_STALE_LIMIT).is_empty());
        assert_eq!(
            stale(guardian + SOURCE_STALE_LIMIT + 1),
            vec![SOURCE_GUARDIAN]
        );
        assert_eq!(
            stale(sui + SOURCE_STALE_LIMIT + 1),
            vec![SOURCE_SUI, SOURCE_GUARDIAN, SOURCE_BTC]
        );
    }
}
