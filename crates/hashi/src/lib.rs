// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::RwLock;

use anyhow::anyhow;
use hashi_types::committee::Bls12381PrivateKey;
use hashi_types::committee::EncryptionPrivateKey;
use hashi_types::committee::EncryptionPublicKey;
use sui_futures::service::Service;

pub mod backup;
pub mod backup_remote;
pub mod btc_monitor;
pub mod cli;
pub mod communication;
pub mod config;
pub mod constants;
pub mod db;
pub(crate) mod deposit_tracker;
pub mod deposits;
pub mod finalize_bitcoin_check;
pub mod grpc;
pub mod guardian_limiter;
pub mod keys;
pub mod leader;
pub mod metrics;
pub mod metrics_push;
pub mod mpc;
pub mod onchain;
pub mod publish;
pub mod published;
pub mod storage;
pub mod sui_rpc_client;
pub mod sui_tx_executor;
pub mod tls;
pub mod trm;
pub mod utxo_pool;
pub mod verified_reader;
pub mod withdrawals;

// TODO: Tune based on production workload.
const BATCH_SIZE_PER_WEIGHT: u16 = 10;

pub(crate) struct NextEpochKeys {
    pub encryption_public_key: EncryptionPublicKey,
    pub signing_private_key: Bls12381PrivateKey,
}

pub fn init_crypto_provider() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();
}

pub struct Hashi {
    pub server_version: ServerVersion,
    pub config_path: Option<PathBuf>,
    pub config: config::Config,
    pub metrics: Arc<metrics::Metrics>,
    pub db: Arc<db::Database>,
    onchain_state: OnceLock<onchain::OnchainState>,
    mpc_manager: OnceLock<Arc<mpc::FairRwLock<mpc::MpcManager>>>,
    shape_params: RwLock<Option<Arc<mpc::shape_params::ShapeParams>>>,
    public_outputs: Arc<mpc::public_outputs::PublicOutputs>,
    identified_bad_nodes: Arc<mpc::identified_bad_nodes::IdentifiedBadNodes>,
    mpc_manager_install: Mutex<()>,
    signing_manager: RwLock<Option<Arc<mpc::SigningManager>>>,
    mpc_handle: OnceLock<mpc::MpcHandle>,
    backup_handle: OnceLock<backup::BackupHandle>,
    btc_monitor: OnceLock<crate::btc_monitor::monitor::MonitorClient>,
    trm_client: Option<trm::TrmClient>,
    guardian_client: OnceLock<Option<grpc::guardian_client::GuardianClient>>,
    guardian_btc_pubkey: OnceLock<Option<hashi_types::bitcoin::BitcoinPubkey>>,
    local_limiter: OnceLock<Arc<guardian_limiter::LocalLimiter>>,
    /// The last guardian-finalized withdrawal and the guardian seq read since, for pacing.
    guardian_pacing: RwLock<guardian_limiter::FinalizePacing>,
    finalize_bitcoin_check: Arc<finalize_bitcoin_check::FinalizeBitcoinCheck>,
    /// Reconfig completion signatures by epoch.
    reconfig_signatures: RwLock<HashMap<u64, Vec<u8>>>,
    /// This node's `PresigDealerSet` signatures by (epoch, batch index).
    presig_dealer_set_signatures: RwLock<HashMap<(u64, u32), Vec<u8>>>,
    reported_registration_aborts: RwLock<HashSet<String>>,
}

impl Hashi {
    pub fn new(
        server_version: ServerVersion,
        config_path: Option<PathBuf>,
        config: config::Config,
    ) -> anyhow::Result<Arc<Self>> {
        init_crypto_provider();
        let db_path = config
            .db
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing required `db` in node config"))?;
        let db = db::Database::open(db_path)?;
        let metrics = Arc::new(metrics::Metrics::new_default());
        let trm_client = trm::TrmClient::from_config(&config)?;
        metrics.trm_enabled.set(i64::from(trm_client.is_some()));
        let finalize_bitcoin_check = Arc::new(finalize_bitcoin_check::FinalizeBitcoinCheck::new(
            metrics.clone(),
        ));
        Ok(Arc::new(Self {
            server_version,
            config_path,
            config,
            metrics,
            db: Arc::new(db),
            onchain_state: OnceLock::new(),
            mpc_manager: OnceLock::new(),
            shape_params: RwLock::new(None),
            public_outputs: Arc::default(),
            identified_bad_nodes: Arc::default(),
            mpc_manager_install: Mutex::new(()),
            signing_manager: RwLock::new(None),
            mpc_handle: OnceLock::new(),
            backup_handle: OnceLock::new(),
            btc_monitor: OnceLock::new(),
            trm_client,
            guardian_client: OnceLock::new(),
            guardian_btc_pubkey: OnceLock::new(),
            local_limiter: OnceLock::new(),
            guardian_pacing: RwLock::new(guardian_limiter::FinalizePacing::default()),
            finalize_bitcoin_check,
            reconfig_signatures: RwLock::new(HashMap::new()),
            presig_dealer_set_signatures: RwLock::new(HashMap::new()),
            reported_registration_aborts: RwLock::new(HashSet::new()),
        }))
    }

    pub fn new_with_registry(
        server_version: ServerVersion,
        config_path: Option<PathBuf>,
        config: config::Config,
        registry: &prometheus::Registry,
    ) -> anyhow::Result<Arc<Self>> {
        init_crypto_provider();
        let db_path = config
            .db
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing required `db` in node config"))?;
        let db = db::Database::open(db_path)?;
        let metrics = Arc::new(metrics::Metrics::new(registry));
        let trm_client = trm::TrmClient::from_config(&config)?;
        metrics.trm_enabled.set(i64::from(trm_client.is_some()));
        let finalize_bitcoin_check = Arc::new(finalize_bitcoin_check::FinalizeBitcoinCheck::new(
            metrics.clone(),
        ));
        Ok(Arc::new(Self {
            server_version,
            config_path,
            config,
            metrics,
            db: Arc::new(db),
            onchain_state: OnceLock::new(),
            mpc_manager: OnceLock::new(),
            shape_params: RwLock::new(None),
            public_outputs: Arc::default(),
            identified_bad_nodes: Arc::default(),
            mpc_manager_install: Mutex::new(()),
            signing_manager: RwLock::new(None),
            mpc_handle: OnceLock::new(),
            backup_handle: OnceLock::new(),
            btc_monitor: OnceLock::new(),
            trm_client,
            guardian_client: OnceLock::new(),
            guardian_btc_pubkey: OnceLock::new(),
            local_limiter: OnceLock::new(),
            guardian_pacing: RwLock::new(guardian_limiter::FinalizePacing::default()),
            finalize_bitcoin_check,
            reconfig_signatures: RwLock::new(HashMap::new()),
            presig_dealer_set_signatures: RwLock::new(HashMap::new()),
            reported_registration_aborts: RwLock::new(HashSet::new()),
        }))
    }

    pub(crate) fn guardian_should_defer_finalize(
        &self,
        next_seq: u64,
        wid: sui_sdk_types::Address,
    ) -> bool {
        self.guardian_pacing
            .read()
            .unwrap()
            .should_defer(next_seq, wid)
    }

    fn guardian_read_generation(&self) -> u64 {
        self.guardian_pacing.read().unwrap().generation()
    }

    fn record_guardian_next_seq(&self, next_seq: u64, read_generation: u64) {
        self.guardian_pacing
            .write()
            .unwrap()
            .record_guardian_next_seq(next_seq, read_generation);
    }

    /// Record a successful guardian finalize; monotonic in `seq`.
    pub(crate) fn record_guardian_finalized(&self, seq: u64, wid: sui_sdk_types::Address) {
        self.guardian_pacing
            .write()
            .unwrap()
            .record_finalized(seq, wid);
    }

    pub fn onchain_state(&self) -> &onchain::OnchainState {
        self.onchain_state
            .get()
            .expect("hashi has not finished initializing")
    }

    // Return reference to the onchain state, allowing the caller to check if it has been
    // initialized or not
    pub fn onchain_state_opt(&self) -> Option<&onchain::OnchainState> {
        self.onchain_state.get()
    }

    pub fn mpc_manager(&self) -> Option<Arc<mpc::FairRwLock<mpc::MpcManager>>> {
        self.mpc_manager.get().cloned()
    }

    pub fn set_mpc_manager(&self, mut manager: mpc::MpcManager) {
        let _installing = self.mpc_manager_install.lock().unwrap();
        self.metrics
            .mpc_manager_epoch
            .set(manager.mpc_config.epoch as i64);
        self.metrics
            .mpc_committee_members
            .set(manager.committee.members().len() as i64);
        *self.shape_params.write().unwrap() = Some(Arc::new(manager.shape_params()));
        match self.mpc_manager.get() {
            Some(lock) => {
                // RwLock::write only fails if poisoned (a thread panicked while holding the lock).
                // Poisoning indicates a bug, so we propagate the panic rather than recover.
                let mut installed = lock.write().unwrap();
                manager.adopt_public_outputs(&self.public_outputs);
                manager.adopt_identified_bad_nodes(&self.identified_bad_nodes);
                *installed = manager;
            }
            None => {
                // First-time initialization (e.g. new committee member joining mid-rotation).
                manager.adopt_public_outputs(&self.public_outputs);
                manager.adopt_identified_bad_nodes(&self.identified_bad_nodes);
                let _ = self
                    .mpc_manager
                    .set(Arc::new(mpc::FairRwLock::new(manager)));
            }
        }
    }

    pub(crate) fn shape_params(&self) -> Option<Arc<mpc::shape_params::ShapeParams>> {
        self.shape_params.read().unwrap().clone()
    }

    pub(crate) fn public_outputs(&self) -> &mpc::public_outputs::PublicOutputs {
        &self.public_outputs
    }

    pub(crate) fn identified_bad_nodes(&self) -> &mpc::identified_bad_nodes::IdentifiedBadNodes {
        &self.identified_bad_nodes
    }

    pub fn signing_manager_for(&self, epoch: u64) -> Option<Arc<mpc::SigningManager>> {
        let stored = self.signing_manager.read().unwrap();
        stored
            .as_ref()
            .filter(|manager| manager.epoch() == epoch)
            .cloned()
    }

    pub fn current_signing_manager(&self) -> Option<Arc<mpc::SigningManager>> {
        let epoch = self.onchain_state_opt()?.epoch();
        self.signing_manager_for(epoch)
    }

    pub fn signing_verifying_key(&self) -> Option<fastcrypto_threshold::threshold_schnorr::G> {
        self.signing_manager
            .read()
            .unwrap()
            .as_ref()
            .map(|manager| manager.verifying_key())
    }

    pub fn store_signing_manager(&self, manager: mpc::SigningManager) {
        *self.signing_manager.write().unwrap() = Some(Arc::new(manager));
    }

    /// Test-only
    pub fn clear_signing_manager_for_test(&self) {
        *self.signing_manager.write().unwrap() = None;
    }

    /// Test-only: wake the independent backup worker using its periodic refresh path.
    pub fn refresh_mpc_recovery_for_test(&self) {
        self.backup_handle
            .get()
            .expect("BackupHandle not initialized")
            .refresh_mpc_recovery_for_test();
    }

    pub fn btc_monitor(&self) -> &crate::btc_monitor::monitor::MonitorClient {
        self.btc_monitor.get().expect("BtcMonitor not initialized")
    }

    pub fn store_reconfig_signature(&self, epoch: u64, signature: Vec<u8>) {
        self.reconfig_signatures
            .write()
            .unwrap()
            .insert(epoch, signature);
    }

    pub fn get_reconfig_signature(&self, epoch: u64) -> Option<Vec<u8>> {
        self.reconfig_signatures
            .read()
            .unwrap()
            .get(&epoch)
            .cloned()
    }

    pub fn store_presig_dealer_set_signature_if_absent(
        &self,
        epoch: u64,
        batch_index: u32,
        signature: Vec<u8>,
    ) -> bool {
        let mut signatures = self.presig_dealer_set_signatures.write().unwrap();
        signatures.retain(|(e, _), _| *e >= epoch);
        match signatures.entry((epoch, batch_index)) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(signature);
                true
            }
        }
    }

    pub fn get_presig_dealer_set_signature(&self, epoch: u64, batch_index: u32) -> Option<Vec<u8>> {
        self.presig_dealer_set_signatures
            .read()
            .unwrap()
            .get(&(epoch, batch_index))
            .cloned()
    }

    pub fn mpc_handle(&self) -> Option<&mpc::MpcHandle> {
        self.mpc_handle.get()
    }

    pub fn trm_client(&self) -> Option<&trm::TrmClient> {
        self.trm_client.as_ref()
    }

    pub fn guardian_client(&self) -> Option<&grpc::guardian_client::GuardianClient> {
        if self.guardian_client.get().is_none() {
            // Pre-launch boot: no guardian endpoint existed at startup.
            // `guardian_node_url` lands on-chain with the launch tx
            // (finish_publish); resolve the client on first use afterwards.
            let endpoint = self.onchain_state_opt().and_then(|onchain| {
                let state = onchain.state();
                state
                    .hashi()
                    .config
                    .guardian_node_url()
                    .map(|s| s.to_string())
            });
            if let Some(endpoint) = endpoint {
                match self.new_guardian_client(&endpoint) {
                    Ok(guardian) => {
                        tracing::info!(
                            "Guardian client configured from on-chain config for {}",
                            guardian.endpoint()
                        );
                        self.metrics.guardian_enabled.set(1);
                        let _ = self.guardian_client.set(Some(guardian));
                    }
                    Err(e) => {
                        tracing::warn!("Failed to configure guardian client for {endpoint}: {e:#}")
                    }
                }
            }
        }
        self.guardian_client.get().and_then(|opt| opt.as_ref())
    }

    fn new_guardian_client(
        &self,
        endpoint: &str,
    ) -> anyhow::Result<grpc::guardian_client::GuardianClient> {
        let guardian =
            grpc::guardian_client::GuardianClient::new(endpoint, &self.config.tls_private_key()?)?;
        Ok(guardian.with_metrics(self.metrics.clone()))
    }

    pub fn guardian_btc_pubkey(&self) -> Option<&hashi_types::bitcoin::BitcoinPubkey> {
        self.guardian_btc_pubkey.get().and_then(|opt| opt.as_ref())
    }

    pub fn local_limiter(&self) -> Option<Arc<guardian_limiter::LocalLimiter>> {
        self.local_limiter.get().cloned()
    }

    async fn initialize_onchain_state(&self) -> anyhow::Result<Service> {
        let (onchain_state, service) = onchain::OnchainState::new(
            self.config.sui_rpc.as_deref().unwrap(),
            self.config.hashi_ids(),
            self.config.tls_private_key().ok(),
            Some(self.config.grpc_max_decoding_message_size()),
            Some(self.metrics.clone()),
            self.clock_verification()?,
        )
        .await?;
        self.onchain_state
            .set(onchain_state)
            .map_err(|_| anyhow!("OnchainState already initialized"))?;
        Ok(service)
    }

    fn clock_verification(&self) -> anyhow::Result<Option<onchain::ClockVerification>> {
        let Some((anchor, mode)) = self.config.sui_checkpoint_verification()? else {
            tracing::info!(
                "Not verifying Sui checkpoint signatures: no anchor committee for Sui chain {}",
                self.config.sui_chain_id()
            );
            self.metrics.sui_checkpoint_verification.set(0);
            return Ok(None);
        };
        let archive = self.config.sui_archive_rpc();
        let built = anchor.and_then(|anchor| {
            self.config
                .sui_rpc
                .as_deref()
                .map(|url| ("sui-rpc", url))
                .into_iter()
                .chain(archive.map(|url| ("sui-archive-rpc", url)))
                .map(|(key, url)| {
                    sui_rpc_client::new_sui_rpc_client(url)
                        .map_err(|error| anyhow!("no Sui client for {key}: {error}"))
                })
                .collect::<anyhow::Result<Vec<_>>>()
                .and_then(|sources| {
                    let range = Arc::new(
                        verified_reader::CommitteeRange::persisted(
                            anchor,
                            self.config.sui_chain_id(),
                            Arc::clone(&self.db),
                        )?
                        .with_metrics(Arc::clone(&self.metrics)),
                    );
                    let epochs = Arc::new(verified_reader::VerifiedEpochs::new(
                        Arc::clone(&range),
                        mode,
                        sources.clone(),
                        Some(Arc::clone(&self.metrics)),
                    ));
                    Ok((
                        verified_reader::CheckpointVerifier::with_range(range, sources),
                        epochs,
                    ))
                })
        });
        let (verifier, epochs) = match (built, mode) {
            (Ok(built), _) => built,
            (Err(error), verified_reader::VerificationMode::Enforce) => return Err(error),
            (Err(error), verified_reader::VerificationMode::Shadow) => {
                tracing::error!("Not verifying Sui checkpoint signatures: {error:#}");
                self.metrics.sui_checkpoint_verification.set(-1);
                return Ok(None);
            }
        };
        let committee_epoch = verifier.newest_committee_epoch();
        tracing::info!(
            ?mode,
            committee_epoch,
            archive = archive.is_some(),
            "Verifying Sui checkpoint signatures"
        );
        self.metrics.sui_checkpoint_verification.set(match mode {
            verified_reader::VerificationMode::Shadow => 1,
            verified_reader::VerificationMode::Enforce => 2,
        });
        self.metrics
            .sui_verified_committee_epoch
            .set(committee_epoch as i64);
        Ok(Some(onchain::ClockVerification {
            mode,
            verifier,
            epochs,
        }))
    }

    pub fn prepare_encryption_key(&self, epoch: u64) -> anyhow::Result<EncryptionPublicKey> {
        if let Some(existing) = self.db.get_encryption_key(epoch)? {
            return Ok(existing.public_key());
        }
        let private_key = EncryptionPrivateKey::new(&mut rand::thread_rng());
        let public_key = private_key.public_key();
        self.db
            .store_encryption_key(epoch, &private_key)
            .map_err(|e| anyhow!("failed to store encryption key for epoch {epoch}: {e}"))?;
        Ok(public_key)
    }

    pub(crate) fn prepare_next_epoch_keys(&self, epoch: u64) -> anyhow::Result<NextEpochKeys> {
        let encryption_public_key = self.prepare_encryption_key(epoch)?;
        let signing_private_key = self.prepare_signing_key(epoch)?;
        Ok(NextEpochKeys {
            encryption_public_key,
            signing_private_key,
        })
    }

    /// Returns the checkpoint the registration transaction landed in, or
    /// `None` if the on-chain record already matched and no transaction
    /// was needed.
    pub async fn prepare_and_register_keys(
        self: &Arc<Self>,
        epoch: u64,
    ) -> anyhow::Result<Option<u64>> {
        let keys = self.prepare_next_epoch_keys(epoch)?;
        let mut executor = sui_tx_executor::SuiTxExecutor::from_hashi(self.clone())?;
        let result = executor
            .execute_register_or_update_validator(
                &self.config,
                None,
                Some(&keys.encryption_public_key),
                Some(&keys.signing_private_key),
                self.is_awaiting_genesis(),
            )
            .await;
        match &result {
            Err(e) => {
                let _ = self.report_registration_failure(e);
            }
            Ok(Some(_)) => self.reported_registration_aborts.write().unwrap().clear(),
            Ok(None) => {}
        }
        result
    }

    pub(crate) fn report_registration_failure(&self, err: &anyhow::Error) -> bool {
        let Some(abort_name) = sui_tx_executor::move_abort_name(err) else {
            return false;
        };

        self.metrics
            .validator_registration_aborts_total
            .with_label_values(&[abort_name.as_str()])
            .inc();

        if self
            .reported_registration_aborts
            .write()
            .unwrap()
            .insert(abort_name.clone())
        {
            tracing::error!(
                abort_name,
                "The chain rejected this node's validator registration, so whichever \
                 of its next-epoch keys, endpoint or TLS key this attempt would have \
                 written is unregistered. Error: {err}"
            );
        }
        true
    }

    pub(crate) fn capture_mpc_recovery(
        &self,
        epoch: u64,
        output: &mpc::types::MpcOutput,
    ) -> anyhow::Result<Option<backup::MpcRecoveryRecord>> {
        Ok(backup::MpcRecoveryRecord::from_output(
            self.config.sui_chain_id(),
            self.config.hashi_ids().hashi_object_id,
            epoch,
            self.config.validator_address()?,
            output,
        ))
    }

    pub(crate) fn maintain_backups_after_epoch_change(
        &self,
        epoch: u64,
        action: &backup::BackupAction,
    ) -> anyhow::Result<Option<PathBuf>> {
        let write_backup = match action {
            backup::BackupAction::CleanupOnly => false,
            backup::BackupAction::SaveNodeState | backup::BackupAction::SaveWithRecovery(_) => true,
        };
        match crate::backup::cleanup_old_backups(
            &self.config.backup_dir,
            jiff::Timestamp::now(),
            write_backup && self.config_path.is_some(),
            self.onchain_state_opt()
                .map(|state| state.state().hashi().committees.epoch()),
        ) {
            Ok(stats) => tracing::info!(
                epoch,
                write_backup,
                directory = %self.config.backup_dir.display(),
                removed = stats.removed,
                failed = stats.failed,
                "Epoch backup retention sweep completed",
            ),
            Err(error) => tracing::warn!(
                epoch,
                write_backup,
                "Cleanup of expired backups failed; continuing epoch maintenance: {error:#}",
            ),
        }
        let recovery = match action {
            backup::BackupAction::CleanupOnly => return Ok(None),
            backup::BackupAction::SaveNodeState => None,
            backup::BackupAction::SaveWithRecovery(recovery) => Some(recovery.as_ref()),
        };
        let Some(config_path) = self.config_path.as_deref() else {
            tracing::warn!(
                epoch,
                "Skipping automatic backup: server config path is not set"
            );
            return Ok(None);
        };
        if let Some(recovery) = recovery {
            recovery.validate()?;
            let backup::MpcRecoveryRecord::V1(record) = recovery;
            match crate::backup::find_mpc_backup(
                &self.config.backup_dir,
                record.epoch,
                &self.config.backup_pgp_cert,
            ) {
                Ok(Some(path)) => {
                    tracing::info!(
                        epoch = record.epoch,
                        output = %path.display(),
                        "Reusing scheduled local MPC recovery backup"
                    );
                    return Ok(Some(path));
                }
                Ok(None) => {}
                Err(error) => tracing::warn!(
                    epoch = record.epoch,
                    "Failed to discover existing MPC recovery backup; creating a new archive: {error:#}"
                ),
            }
        }
        let output_path = crate::backup::save(
            config_path,
            &self.config,
            self.db.as_ref(),
            &self.config.backup_pgp_cert,
            &self.config.backup_dir,
            Some(epoch),
            recovery,
        )?;
        self.metrics.backup_scheduled_local_successes.inc();
        // Only a successfully published replacement can make the prior current-epoch
        // MPC archive eligible for expiry. The pre-save sweep protects that copy.
        if recovery.is_some()
            && let Err(error) = crate::backup::cleanup_old_backups(
                &self.config.backup_dir,
                jiff::Timestamp::now(),
                false,
                self.onchain_state_opt()
                    .map(|state| state.state().hashi().committees.epoch()),
            )
        {
            tracing::warn!("Cleanup after publishing MPC recovery backup failed: {error:#}");
        }
        tracing::info!(
            epoch,
            output = %output_path.display(),
            "Scheduled local backup completed after epoch change",
        );
        Ok(Some(output_path))
    }

    fn find_encryption_key_for_committee(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
        epoch: u64,
    ) -> anyhow::Result<EncryptionPrivateKey> {
        self.try_find_encryption_key_for_committee(committee, validator_address, epoch)?
            .ok_or_else(|| anyhow!("validator not in committee for epoch {epoch}"))
    }

    fn try_find_encryption_key_for_committee(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
        epoch: u64,
    ) -> anyhow::Result<Option<EncryptionPrivateKey>> {
        let Some(member) = committee
            .members()
            .iter()
            .find(|m| m.validator_address() == validator_address)
        else {
            return Ok(None);
        };
        let pub_key = member.encryption_public_key();
        self.db
            .find_encryption_key_matching(pub_key)
            .map_err(|e| anyhow!("DB error looking up encryption key for epoch {epoch}: {e}"))?
            .ok_or_else(|| {
                anyhow!(
                    "no DB encryption key matches committee record for epoch {epoch}; \
                     restore the node DB to rejoin this epoch — otherwise replacement \
                     keys are registered automatically and the node rejoins at the next \
                     reconfig"
                )
            })
            .map(Some)
    }

    pub(crate) fn committee_encryption_key_lost(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
    ) -> bool {
        committee
            .members()
            .iter()
            .find(|m| m.validator_address() == validator_address)
            .is_some_and(|m| {
                matches!(
                    self.db
                        .find_encryption_key_matching(m.encryption_public_key()),
                    Ok(None)
                )
            })
    }

    pub(crate) fn committee_signing_key_lost(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
    ) -> bool {
        committee
            .members()
            .iter()
            .find(|m| m.validator_address() == validator_address)
            .is_some_and(|m| matches!(self.db.find_signing_key_matching(m.public_key()), Ok(None)))
    }

    pub(crate) fn committee_key_lost(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
    ) -> bool {
        self.committee_encryption_key_lost(committee, validator_address)
            || self.committee_signing_key_lost(committee, validator_address)
    }

    pub fn prepare_signing_key(&self, epoch: u64) -> anyhow::Result<Bls12381PrivateKey> {
        if let Some(existing) = self.db.get_signing_key(epoch)? {
            return Ok(existing);
        }
        let private_key = Bls12381PrivateKey::generate(&mut rand::thread_rng());
        self.db
            .store_signing_key(epoch, &private_key)
            .map_err(|e| anyhow!("failed to store signing key for epoch {epoch}: {e}"))?;
        Ok(private_key)
    }

    pub(crate) fn find_signing_key_for_committee(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
        epoch: u64,
    ) -> anyhow::Result<Bls12381PrivateKey> {
        self.try_find_signing_key_for_committee(committee, validator_address, epoch)?
            .ok_or_else(|| anyhow!("validator not in committee for epoch {epoch}"))
    }

    fn try_find_signing_key_for_committee(
        &self,
        committee: &hashi_types::committee::RuntimeCommittee,
        validator_address: sui_sdk_types::Address,
        epoch: u64,
    ) -> anyhow::Result<Option<Bls12381PrivateKey>> {
        let Some(member) = committee
            .members()
            .iter()
            .find(|m| m.validator_address() == validator_address)
        else {
            return Ok(None);
        };
        let pub_key = member.public_key();
        self.db
            .find_signing_key_matching(pub_key)
            .map_err(|e| anyhow!("DB error looking up signing key for epoch {epoch}: {e}"))?
            .ok_or_else(|| {
                anyhow!(
                    "no DB signing key matches committee record for epoch {epoch}; \
                     restore the node DB to rejoin this epoch — otherwise replacement \
                     keys are registered automatically and the node rejoins at the next \
                     reconfig"
                )
            })
            .map(Some)
    }

    pub(crate) async fn next_reconfig_epoch(&self) -> anyhow::Result<u64> {
        use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
        let mut client = self.onchain_state().client();
        let service_info = client
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner();
        let sui_epoch = match self.onchain_state().verified_epochs() {
            Some(epochs) => {
                epochs
                    .epoch(
                        verified_reader::EpochRead::NextReconfigEpoch,
                        service_info.epoch(),
                    )
                    .await?
            }
            None => service_info.epoch(),
        };
        let hashi_epoch = self.onchain_state().epoch();
        let is_genesis = self.is_awaiting_genesis();
        Ok(if is_genesis || hashi_epoch < sui_epoch {
            sui_epoch
        } else {
            sui_epoch + 1
        })
    }

    fn resolve_previous_encryption_key(
        &self,
        committee_set: &onchain::types::CommitteeSet,
        target_epoch: u64,
        validator_address: sui_sdk_types::Address,
    ) -> anyhow::Result<Option<EncryptionPrivateKey>> {
        let previous_committee_info = committee_set.previous_committee_for_target(target_epoch);
        if previous_committee_info.is_none() && target_epoch > 0 {
            let sui_epoch = self
                .onchain_state_opt()
                .map(|s| s.latest_checkpoint_epoch());
            tracing::info!(
                target_epoch,
                committee_set_epoch = committee_set.epoch(),
                pending_epoch_change = ?committee_set.pending_epoch_change(),
                sui_epoch = ?sui_epoch,
                "create_mpc_manager: target_epoch>0 with no previous committee recorded; \
                 previous_encryption_key=None (genesis bootstrap onto chain at sui_epoch>0)"
            );
        }
        previous_committee_info
            .map(|(prev_ep, prev_committee)| {
                self.find_encryption_key_for_committee(prev_committee, validator_address, prev_ep)
                    .map(Some)
                    .or_else(|e| {
                        if !prev_committee
                            .members()
                            .iter()
                            .any(|m| m.validator_address() == validator_address)
                        {
                            Ok(None)
                        } else if self
                            .committee_encryption_key_lost(prev_committee, validator_address)
                        {
                            tracing::warn!(
                                previous_epoch = prev_ep,
                                "previous-epoch encryption key lost; continuing without it \
                                 (party-only: cannot deal previous shares)"
                            );
                            Ok(None)
                        } else {
                            Err(e)
                        }
                    })
            })
            .transpose()
            .map(|opt| opt.flatten())
    }

    pub fn create_mpc_manager(
        &self,
        epoch: u64,
        protocol_type: mpc::types::ProtocolType,
    ) -> anyhow::Result<mpc::MpcManager> {
        let state = self.onchain_state().state();
        let hashi = state.hashi();
        let committee_set = &hashi.committees;
        let validator_address = self.config.validator_address()?;
        let encryption_key = self.try_find_encryption_key_for_committee(
            committee_set
                .committees()
                .get(&epoch)
                .ok_or_else(|| anyhow!("no committee for epoch {epoch}"))?,
            validator_address,
            epoch,
        )?;
        let previous_encryption_key =
            self.resolve_previous_encryption_key(committee_set, epoch, validator_address)?;
        let signing_key = self.try_find_signing_key_for_committee(
            committee_set
                .committees()
                .get(&epoch)
                .ok_or_else(|| anyhow!("no committee for epoch {epoch}"))?,
            validator_address,
            epoch,
        )?;
        let store = Arc::new(storage::EpochPublicMessagesStore::new(
            self.db.clone(),
            epoch,
        ));
        let address = self.config.validator_address()?;
        let chain_id = self.config.sui_chain_id();
        let batch_size_per_weight =
            if let Some(override_val) = self.config.test_batch_size_per_weight {
                assert_test_only_config(
                    chain_id,
                    self.config.bitcoin_chain_id(),
                    "test_batch_size_per_weight",
                );
                override_val
            } else {
                BATCH_SIZE_PER_WEIGHT
            };
        if self.config.test_corrupt_shares_for.is_some() {
            assert_test_only_config(
                chain_id,
                self.config.bitcoin_chain_id(),
                "test_corrupt_shares_for",
            );
        }
        Ok(mpc::MpcManager::new(
            address,
            committee_set,
            epoch,
            protocol_type,
            encryption_key,
            previous_encryption_key,
            signing_key,
            store,
            chain_id,
            self.config.hashi_ids().hashi_object_id,
            self.config.test_weight_divisor,
            batch_size_per_weight,
            self.config.test_corrupt_shares_for,
            self.config.complaint_response_policy().clone(),
            &self.metrics,
        )?)
    }

    /// Verify the Sui RPC endpoint is on the expected chain.
    async fn verify_sui_chain_id(&self) -> anyhow::Result<()> {
        use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;

        let sui_rpc_url = self.config.sui_rpc.as_deref().unwrap();
        let mut client = sui_rpc_client::new_sui_rpc_client(sui_rpc_url)?;

        let service_info = client
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner();

        let rpc_chain_id = service_info.chain_id();

        let expected = self.config.sui_chain_id();

        anyhow::ensure!(
            rpc_chain_id == expected,
            "Sui chain ID mismatch: local config has {expected}, \
             but RPC endpoint reports {rpc_chain_id}"
        );

        tracing::info!("Sui chain ID verified: {expected}");
        Ok(())
    }

    /// Refuse to run on a Sui chain / Bitcoin chain pairing the protocol
    /// never deploys (`constants::check_sui_bitcoin_chain_pairing`). Reads
    /// only the local config (whose `sui_chain_id` `verify_sui_chain_id` then
    /// confirms against the RPC) and no on-chain state, so it runs on every
    /// boot including the pre-launch key-registration boots.
    /// Deliberately separate from `verify_bitcoin_chain_id`, which skips
    /// before the launch tx: this is the check that keeps a signet-configured
    /// node from ever joining a mainnet committee.
    pub fn verify_chain_pairing(&self) -> anyhow::Result<()> {
        let sui_chain_id = self.config.sui_chain_id();
        let bitcoin_chain_id = self.config.bitcoin_chain_id();
        constants::check_sui_bitcoin_chain_pairing(sui_chain_id, bitcoin_chain_id)?;
        tracing::info!("Sui/Bitcoin chain pairing verified: {sui_chain_id} / {bitcoin_chain_id}");
        Ok(())
    }

    /// Refuse to run on Hashi ids that do not belong to the configured Sui
    /// chain (`constants::check_hashi_ids_for_sui_chain`). With
    /// `verify_chain_pairing`, this makes mainnet all or nothing: the Sui
    /// chain, the Bitcoin chain, and the Hashi ids. Reads only the local
    /// config, so it runs on every boot.
    pub fn verify_hashi_ids(&self) -> anyhow::Result<()> {
        let sui_chain_id = self.config.sui_chain_id();
        let ids = self.config.hashi_ids();
        constants::check_hashi_ids_for_sui_chain(sui_chain_id, ids)?;
        tracing::info!(
            "Hashi ids verified for Sui chain {sui_chain_id}: package {}, object {}",
            ids.package_id,
            ids.hashi_object_id
        );
        Ok(())
    }

    /// Verify the local config's `bitcoin_chain_id` matches the value stored on-chain.
    ///
    /// Before the launch tx (`finish_publish`) the value does not exist
    /// on-chain yet — nodes boot in that window to register their keys — so
    /// absence skips the check rather than failing; any restart after launch
    /// re-verifies. Reconfig participation re-runs the check
    /// (`MpcService::handle_reconfig`), which covers nodes that booted
    /// pre-launch and never restarted: a pending epoch change implies the
    /// launch happened, so the value is present by then.
    pub(crate) fn verify_bitcoin_chain_id(&self) -> anyhow::Result<()> {
        use bitcoin::hashes::Hash as _;
        use std::str::FromStr;

        let Some(onchain_chain_id) = self
            .onchain_state()
            .state()
            .hashi()
            .config
            .bitcoin_chain_id()
        else {
            tracing::warn!(
                "bitcoin_chain_id not on-chain yet (pre-launch, before finish_publish); \
                 skipping verification"
            );
            return Ok(());
        };

        let local_chain_id = self.config.bitcoin_chain_id();
        let block_hash = btc_monitor::config::BlockHash::from_str(local_chain_id)?;
        let local_addr = sui_sdk_types::Address::new(*block_hash.as_byte_array());

        anyhow::ensure!(
            local_addr == onchain_chain_id,
            "bitcoin chain ID mismatch: local config has {local_chain_id}, \
             but on-chain value is {onchain_chain_id}"
        );

        tracing::info!("Bitcoin chain ID verified: {local_chain_id}");
        Ok(())
    }

    /// Verify the connected bitcoind is on the expected network.
    fn verify_bitcoind_network(&self) -> anyhow::Result<()> {
        let rpc = crate::btc_monitor::config::new_rpc_client(
            self.config.bitcoin_rpc(),
            self.config.bitcoin_rpc_auth(),
        )?;

        let info = rpc.get_blockchain_info()?.into_model()?;
        let expected = self.config.bitcoin_network();

        anyhow::ensure!(
            info.chain == expected,
            "bitcoind network mismatch: expected {expected:?}, but node reports {:?}",
            info.chain
        );

        tracing::info!("Bitcoind network verified: {expected:?}");
        Ok(())
    }

    fn initialize_btc_monitor(&self) -> anyhow::Result<Service> {
        self.verify_bitcoind_network()?;

        let monitor_config = crate::btc_monitor::config::MonitorConfig::builder()
            .network(self.config.bitcoin_network())
            .start_height(self.config.bitcoin_start_height())
            .bitcoind_rpc_config(
                self.config.bitcoin_rpc().to_string(),
                self.config.bitcoin_rpc_auth(),
            )
            .trusted_peers(self.config.bitcoin_trusted_peers()?)
            .build();
        let (client, service) = crate::btc_monitor::monitor::Monitor::run_with_tracker(
            monitor_config,
            self.metrics.clone(),
            self.onchain_state().deposit_tracker().clone(),
        )
        .expect("Failed to start BtcMonitor");
        self.btc_monitor
            .set(client)
            .map_err(|_| anyhow!("BtcMonitor already initialized"))?;
        Ok(service)
    }

    pub async fn start(self: Arc<Self>) -> anyhow::Result<Service> {
        // Refuse a config that mixes networks before any network I/O, then
        // verify Sui RPC is on the expected chain before loading any state.
        self.verify_chain_pairing()?;
        self.verify_hashi_ids()?;
        self.verify_sui_chain_id().await?;

        // Initialize on-chain state first so we can read guardian config from it.
        let onchain_service = self.initialize_onchain_state().await?;

        // Guardian endpoint: prefer the on-chain value (published by the
        // launch tx, `finish_publish`), falling back to local config. On a
        // pre-launch boot neither may exist yet — nodes still need to start
        // to register their keys — so leave the client unresolved;
        // `guardian_client()` resolves it lazily from on-chain config once
        // the launch lands.
        let guardian_endpoint = {
            let state = self.onchain_state().state();
            state
                .hashi()
                .config
                .guardian_node_url()
                .map(|s| s.to_string())
        }
        .or_else(|| self.config.guardian_endpoint().map(|s| s.to_string()));

        match guardian_endpoint {
            Some(guardian_endpoint) => {
                let guardian = self.new_guardian_client(&guardian_endpoint).map_err(|e| {
                    anyhow!("Failed to configure guardian client for {guardian_endpoint}: {e:#}")
                })?;
                tracing::info!("Guardian client configured for {}", guardian.endpoint());

                self.metrics.guardian_enabled.set(1);
                self.guardian_client
                    .set(Some(guardian))
                    .map_err(|_| anyhow!("Guardian client already initialized"))?;
            }
            None => tracing::warn!(
                "Guardian endpoint not available yet (pre-launch: `guardian_node_url` lands \
                 on-chain with finish_publish and no local `guardian_endpoint` is set); \
                 will configure the guardian client once it appears on-chain"
            ),
        }

        // Verify the local bitcoin_chain_id matches the on-chain value.
        self.verify_bitcoin_chain_id()?;

        let next_epoch_keys = match self.next_reconfig_epoch().await {
            Ok(next_epoch) => self
                .prepare_next_epoch_keys(next_epoch)
                .inspect_err(|e| {
                    tracing::warn!(
                        "Failed to prepare encryption/signing keys for epoch {next_epoch}: {e}; \
                         will retry before next start_reconfig"
                    )
                })
                .ok(),
            Err(e) => {
                tracing::warn!("Failed to compute next reconfig epoch: {e}");
                None
            }
        };

        self.sweep_coins(
            &mut self.onchain_state().client(),
            sui_tx_executor::SweepOccasion::Startup,
        )
        .await;

        let mut executor =
            sui_tx_executor::SuiTxExecutor::from_config(&self.config, self.onchain_state())?;
        let encryption_public_key = next_epoch_keys.as_ref().map(|k| &k.encryption_public_key);
        let signing_private_key = next_epoch_keys.as_ref().map(|k| &k.signing_private_key);
        let mut registration = executor
            .execute_register_or_update_validator(
                &self.config,
                None,
                encryption_public_key,
                signing_private_key,
                self.is_awaiting_genesis(),
            )
            .await;
        if registration
            .as_ref()
            .is_err_and(sui_tx_executor::is_coin_payment_refusal)
        {
            tokio::time::sleep(sui_tx_executor::SWEEP_GAP).await;
            self.sweep_coins(
                &mut self.onchain_state().client(),
                sui_tx_executor::SweepOccasion::Routine,
            )
            .await;
            registration = executor
                .execute_register_or_update_validator(
                    &self.config,
                    None,
                    encryption_public_key,
                    signing_private_key,
                    self.is_awaiting_genesis(),
                )
                .await;
        }

        match registration {
            Ok(Some(_)) => {
                tracing::info!("Validator registered/updated on-chain");
                self.reported_registration_aborts.write().unwrap().clear();
            }
            Ok(None) => tracing::debug!("No validator registration or update to send"),
            Err(e) => {
                if !self.report_registration_failure(&e) {
                    tracing::warn!("Failed to register/update validator metadata: {e}");
                }
            }
        }

        if self.is_in_current_committee() {
            tracing::info!("Node is in the current committee; MPC service will recover state");
        } else if self.is_awaiting_genesis() {
            tracing::info!("No initial committee yet; MPC service will handle genesis bootstrap");
        } else {
            tracing::info!(
                "Node is not in the current committee; skipping initial DKG manager creation"
            );
        }

        let (backup_service, backup_handle) = backup::BackupService::new(self.clone());
        self.backup_handle
            .set(backup_handle.clone())
            .expect("BackupHandle already set");
        let (mpc_service, mpc_handle) = mpc::MpcService::new(self.clone(), backup_handle);
        self.mpc_handle
            .set(mpc_handle)
            .expect("MpcHandle already set");

        let btc_monitor_service = self.initialize_btc_monitor().map_err(|e| {
            tracing::error!("Failed to initialize BtcMonitor: {e}");
            e
        })?;
        let utxo_age_metrics_service = self.clone().start_utxo_age_metrics();

        // Start services
        let (_http_addr, http_service) = grpc::HttpService::new(self.clone()).start().await;
        let leader_service = leader::LeaderService::new(self.clone()).start();
        let backup_service = backup_service.start();
        let mpc_service = mpc_service.start();
        let guardian_bootstrap_service = self.clone().start_guardian_bootstrap();
        let finalize_bitcoin_check_probe_service =
            self.clone().start_finalize_bitcoin_check_probe();
        let sui_balance_service = self.clone().start_sui_balance_metric();
        let sui_address_balance_sweeper_service = self.clone().start_sui_address_balance_sweeper();
        let db_metrics_service = self.clone().start_db_metrics();

        let service = Service::new()
            .merge(onchain_service)
            .merge(btc_monitor_service)
            .merge(utxo_age_metrics_service)
            .merge(http_service)
            .merge(leader_service)
            .merge(backup_service)
            .merge(mpc_service)
            .merge(guardian_bootstrap_service)
            .merge(finalize_bitcoin_check_probe_service)
            .merge(sui_balance_service)
            .merge(sui_address_balance_sweeper_service)
            .merge(db_metrics_service);

        Ok(service)
    }

    async fn try_seed_guardian_state(&self) -> bool {
        self.metrics.guardian_bootstrap_attempts_total.inc();
        let read_generation = self.guardian_read_generation();
        let Ok(info) = self.fetch_guardian_info_data().await else {
            return false;
        };
        if !self.verify_and_pin_guardian_btc_pubkey(info.enclave_btc_pubkey) {
            return false;
        }
        let (Some(state), Some(config)) = (info.limiter_state, info.limiter_config) else {
            self.metrics.record_guardian_bootstrap_outcome(
                metrics::GUARDIAN_BOOTSTRAP_OUTCOME_NO_LIMITER_YET,
            );
            tracing::debug!("guardian bootstrap: guardian has no limiter yet");
            return false;
        };
        self.record_guardian_next_seq(state.next_seq, read_generation);
        let limiter = Arc::new(guardian_limiter::LocalLimiter::new(config, state));
        if self.local_limiter.set(limiter.clone()).is_ok() {
            tracing::info!(
                ?state,
                ?config,
                "Local guardian limiter seeded from GetGuardianInfo",
            );
            self.metrics.record_limiter_state(&state, &config);
            self.metrics.guardian_limiter_initialized.set(1);
            // Hand the same Arc to OnchainState so the watcher can advance
            // it inline when WithdrawalSigned fires.
            self.onchain_state().set_local_limiter(limiter);
        }
        self.metrics
            .record_guardian_bootstrap_outcome(metrics::GUARDIAN_BOOTSTRAP_OUTCOME_SUCCESS);
        true
    }

    /// `GetGuardianInfo` RPC + outbound RPC metric; `None` on failure.
    async fn fetch_guardian_info(&self) -> Option<hashi_types::proto::GetGuardianInfoResponse> {
        let client = self.guardian_client()?;
        let rpc_start = std::time::Instant::now();
        let rpc_result = client.get_guardian_info().await;
        let rpc_elapsed = rpc_start.elapsed().as_secs_f64();
        match rpc_result {
            Ok(info) => {
                self.metrics.record_guardian_rpc(
                    metrics::GUARDIAN_RPC_METHOD_GET_GUARDIAN_INFO,
                    metrics::GUARDIAN_RPC_OUTCOME_OK,
                    rpc_elapsed,
                );
                Some(info)
            }
            Err(e) => {
                self.metrics.record_guardian_rpc(
                    metrics::GUARDIAN_RPC_METHOD_GET_GUARDIAN_INFO,
                    metrics::GUARDIAN_RPC_OUTCOME_UNAVAILABLE,
                    rpc_elapsed,
                );
                tracing::warn!("GetGuardianInfo RPC failed: {e}");
                None
            }
        }
    }

    /// Fetch the guardian's `GuardianInfo` over the (TLS) channel and return it.
    /// The guardian is authenticated by TLS and withdrawals are gated by the
    /// on-chain BTC key, so the ed25519 signing key and Nitro attestation are
    /// not checked here (the signing key is verified only by KPs/monitors on the
    /// S3 audit logs). Records the matching bootstrap-outcome metric on failure.
    async fn fetch_guardian_info_data(
        &self,
    ) -> anyhow::Result<hashi_types::guardian::GuardianInfo> {
        let Some(info_pb) = self.fetch_guardian_info().await else {
            self.metrics
                .record_guardian_bootstrap_outcome(metrics::GUARDIAN_BOOTSTRAP_OUTCOME_RPC_FAILURE);
            anyhow::bail!("GetGuardianInfo RPC failed");
        };
        let resp = hashi_types::guardian::GuardianResponse::<
            hashi_types::guardian::GuardianInfo,
        >::try_from(info_pb)
        .map_err(|e| {
            self.metrics.record_guardian_bootstrap_outcome(
                metrics::GUARDIAN_BOOTSTRAP_OUTCOME_PARSE_FAILURE,
            );
            anyhow::anyhow!("parse GuardianInfo: {e:?}")
        })?;
        Ok(resp.response)
    }

    /// Fetch the guardian's authoritative limiter policy and state, plus the
    /// live local limiter handle. `None` if not seeded, the RPC fails, the
    /// pubkey mismatches, or the guardian has no limiter yet.
    async fn guardian_limiter_and_state(
        &self,
    ) -> Option<(
        Arc<guardian_limiter::LocalLimiter>,
        hashi_types::guardian::LimiterConfig,
        hashi_types::guardian::LimiterState,
    )> {
        let limiter = self.local_limiter()?;
        let read_generation = self.guardian_read_generation();
        let info = self.fetch_guardian_info_data().await.ok()?;
        if !self.verify_and_pin_guardian_btc_pubkey(info.enclave_btc_pubkey) {
            return None;
        }
        match (info.limiter_config, info.limiter_state) {
            (Some(config), Some(state)) => {
                self.record_guardian_next_seq(state.next_seq, read_generation);
                Some((limiter, config, state))
            }
            // The enclave installs the config at operator_init and builds the
            // limiter from it at operator_activate, so state can never outrun
            // config. Say so rather than stalling every reconcile in silence.
            (None, Some(_)) => {
                tracing::warn!(
                    "Guardian reported limiter state without a config; skipping reconcile"
                );
                None
            }
            // Provisioned but not yet activated — ordinary mid-rotation.
            _ => None,
        }
    }

    /// Adopt the guardian's limiter policy when a re-provision changed it. The
    /// policy is pinned per enclave session, so a rotation can move it under a
    /// running mirror. It rides the same `GetGuardianInfo` response already
    /// trusted for `LimiterState`, so this widens nothing.
    fn adopt_guardian_limiter_config(
        &self,
        limiter: &guardian_limiter::LocalLimiter,
        config: hashi_types::guardian::LimiterConfig,
    ) {
        let Some(previous) = limiter.adopt_config(config) else {
            return;
        };
        self.metrics.guardian_limiter_config_changed_total.inc();
        let view = limiter.view();
        self.metrics.record_limiter_state(&view.state, &view.config);
        tracing::warn!(
            ?previous,
            ?config,
            "Guardian limiter config changed; local mirror adopted it",
        );
    }

    /// Cross-check the live guardian's BTC pubkey against the on-chain pin and
    /// cache it in `guardian_btc_pubkey` on first successful match.
    fn verify_and_pin_guardian_btc_pubkey(
        &self,
        live: Option<hashi_types::bitcoin::BitcoinPubkey>,
    ) -> bool {
        let expected = self.onchain_state().guardian_btc_public_key();
        if !verify_btc_pub_key_matches(live.as_ref(), expected.as_deref(), &self.metrics) {
            return false;
        }
        // Pin only when on-chain is Some — otherwise we'd cache an unverified
        // key from /info during the gap before `publish-guardian-btc-pubkey`.
        if let (Some(_), Some(live)) = (expected, live) {
            let _ = self.guardian_btc_pubkey.set(Some(live));
        }
        true
    }

    /// Snap the local limiter to the guardian's authoritative state.
    fn apply_limiter_reconcile(
        &self,
        limiter: &guardian_limiter::LocalLimiter,
        state: hashi_types::guardian::LimiterState,
    ) {
        limiter.reconcile_to(state);
        // Back in lockstep with the guardian; clear the sticky drift flag.
        self.metrics.guardian_limiter_drifted.set(0);
        self.record_limiter_reconcile(limiter, state);
    }

    /// Bump the reconcile counter and refresh the exported limiter gauges.
    fn record_limiter_reconcile(
        &self,
        limiter: &guardian_limiter::LocalLimiter,
        state: hashi_types::guardian::LimiterState,
    ) {
        self.metrics.guardian_limiter_reconciled_total.inc();
        self.metrics.record_limiter_state(&state, &limiter.config());
    }

    /// Snap the local limiter to the guardian once `tracker` confirms the
    /// drift has persisted past ordinary in-flight lag.
    async fn reconcile_guardian_limiter(
        &self,
        tracker: &mut guardian_limiter::LimiterStallTracker,
    ) {
        let finalize_refused = {
            let state = self.onchain_state().state();
            let hashi = state.hashi();
            hashi.config.paused() || hashi.committees.pending_epoch_change().is_some()
        };
        tracker.set_finalize_refused(finalize_refused);
        let Some((limiter, config, state)) = self.guardian_limiter_and_state().await else {
            return;
        };
        // Before the state comparison below, which projects through this policy.
        self.adopt_guardian_limiter_config(&limiter, config);
        let local_seq = limiter.next_seq();
        if tracker.observe(local_seq, state.next_seq) {
            tracing::warn!(
                local_seq,
                guardian_seq = state.next_seq,
                "Local guardian limiter stalled away from the guardian; reconciled to authoritative state",
            );
            self.apply_limiter_reconcile(&limiter, state);
        } else if limiter.reconcile_token_drift(state) {
            // Equal seq, drifted bucket: the mirror debits at sign-time, the
            // guardian at finalize-time — invisible to the seq-only tracker above.
            self.record_limiter_reconcile(&limiter, state);
            tracing::debug!(
                seq = state.next_seq,
                "Local guardian limiter token-drifted from the guardian; reconciled",
            );
        }
    }

    /// Reconcile after a mirror re-bootstrap. A re-bootstrap can't tell a
    /// dropped fully-signed transition (real drift) from an in-flight
    /// withdrawal (consumed by the guardian, transition pending), so
    /// forward-snapping `next_seq` would double-count the in-flight ones
    /// (the snap counts them, then their fully-signed transition counts them
    /// again). So only re-align the bucket at a matching seq; seq drift is
    /// left to the stall tick.
    async fn reconcile_guardian_limiter_on_rebootstrap(&self) {
        let Some((limiter, config, state)) = self.guardian_limiter_and_state().await else {
            return;
        };
        self.adopt_guardian_limiter_config(&limiter, config);
        if limiter.reconcile_token_drift(state) {
            self.record_limiter_reconcile(&limiter, state);
            tracing::debug!(
                seq = state.next_seq,
                "Local guardian limiter bucket reconciled after a mirror re-bootstrap",
            );
        }
    }

    async fn sample_utxo_pool_ages(&self) -> anyhow::Result<(i64, i64)> {
        // Snapshot both maps under one state lock so promotion of confirmed
        // withdrawal change cannot race the pool membership calculation.
        let (withdrawal_txns, utxo_records) = {
            let state = self.onchain_state().state();
            (
                state
                    .hashi()
                    .bitcoin()
                    .withdrawal_queue
                    .withdrawal_txns()
                    .clone(),
                state.hashi().bitcoin().utxo_pool.utxo_records().clone(),
            )
        };
        let confirmed_unlocked_ids =
            withdrawals::confirmed_unlocked_utxo_ids(&utxo_records, &withdrawal_txns);
        if confirmed_unlocked_ids.is_empty() {
            return Ok((0, 0));
        }

        let txids = confirmed_unlocked_ids
            .iter()
            .map(|id| id.txid.into())
            .collect();
        let height_snapshot = self
            .btc_monitor()
            .resolve_utxo_confirmation_heights(txids)
            .await?;

        metrics::calculate_utxo_pool_ages(
            height_snapshot.tip.height,
            confirmed_unlocked_ids.iter().map(|id| {
                let txid: bitcoin::Txid = id.txid.into();
                height_snapshot
                    .confirmation_height_by_txid
                    .get(&txid)
                    .copied()
                    .ok_or_else(|| {
                        anyhow!(
                            "Bitcoin confirmation-height snapshot omitted UTXO {id:?} transaction {txid}"
                        )
                    })
            }),
        )
    }

    fn start_utxo_age_metrics(self: Arc<Self>) -> Service {
        /// Retry cadence after a failed sample (unsynced monitor, a block
        /// arriving mid-lookup), instead of holding the -1 sentinel until
        /// the next Bitcoin block triggers a resample.
        const SAMPLE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

        // Subscribe synchronously before the startup sample so a block arriving
        // during that sample makes `changed()` immediately trigger a resample.
        let mut block_height_rx = self.btc_monitor().subscribe_block_height();
        // The startup sample accounts for the value present at subscription;
        // only notifications published after this point should trigger another.
        drop(block_height_rx.borrow_and_update());
        Service::new().spawn_aborting(async move {
            loop {
                let failed = match self.sample_utxo_pool_ages().await {
                    Ok((average_age_blocks, oldest_age_blocks)) => {
                        self.metrics
                            .set_utxo_pool_ages(average_age_blocks, oldest_age_blocks);
                        false
                    }
                    Err(error) => {
                        tracing::error!(
                            ?error,
                            "Failed to sample confirmed unlocked UTXO pool ages"
                        );
                        self.metrics.set_utxo_pool_ages(-1, -1);
                        true
                    }
                };

                if failed {
                    tokio::select! {
                        changed = block_height_rx.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                        }
                        _ = tokio::time::sleep(SAMPLE_RETRY_INTERVAL) => {}
                    }
                } else if block_height_rx.changed().await.is_err() {
                    return Ok(());
                }
            }
        })
    }

    /// Poll the operator gas wallet's total SUI balance (owned coins plus
    /// address balance — `sui client gas` misses the latter) into
    /// `hashi_sui_balance`, and its coins' share into `hashi_sui_coin_balance`,
    /// so operators can alert on drain before transactions start failing gas
    /// selection, and on coins the sweeps leave out of a short address balance.
    fn start_sui_balance_metric(self: Arc<Self>) -> Service {
        const BALANCE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
        Service::new().spawn_aborting(async move {
            let owner = match self.config.operator_private_key() {
                Ok(key) => key.verifying_key().derive_address(),
                Err(e) => {
                    tracing::info!("SUI balance metric disabled; operator key unavailable: {e}");
                    return Ok(());
                }
            };
            // The address labels the series, so the gauge can only be
            // published once the operator key resolves.
            let balance = self
                .metrics
                .sui_balance
                .with_label_values(&[&owner.to_string()]);
            let coins = self
                .metrics
                .sui_coin_balance
                .with_label_values(&[&owner.to_string()]);
            // -1 = never sampled; keeps a `0 <= balance < threshold` alert
            // from firing before the first poll succeeds (the gauge would
            // otherwise read a false 0).
            balance.set(-1);
            coins.set(-1);
            let request = sui_rpc::proto::sui::rpc::v2::GetBalanceRequest::default()
                .with_owner(owner)
                .with_coin_type(sui_sdk_types::StructTag::sui());
            let mut client = self.onchain_state().client();
            let mut interval = tokio::time::interval(BALANCE_POLL_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                match client.state_client().get_balance(request.clone()).await {
                    Ok(response) => {
                        if let Some((total, coin)) = response
                            .into_inner()
                            .balance
                            .as_ref()
                            .and_then(sui_balance_gauges)
                        {
                            balance.set(total);
                            coins.set(coin);
                        }
                    }
                    Err(e) => tracing::debug!("failed to fetch operator SUI balance: {e}"),
                }
            }
        })
    }

    fn start_db_metrics(self: Arc<Self>) -> Service {
        const SAMPLE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

        Service::new().spawn_aborting(async move {
            let mut interval = tokio::time::interval(SAMPLE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                self.metrics.update_db(&self.db);
            }
        })
    }

    fn start_sui_address_balance_sweeper(self: Arc<Self>) -> Service {
        const SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10 * 60);

        Service::new().spawn_aborting(async move {
            let mut client = self.onchain_state().client();
            let wake = self.onchain_state().sweep_notify();
            let mut interval = tokio::time::interval(SWEEP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            tokio::time::sleep(sui_tx_executor::SWEEP_GAP).await;
            loop {
                // Tokio's first interval tick completes immediately.
                tokio::select! {
                    _ = interval.tick() => {}
                    _ = wake.notified() => {}
                }
                self.sweep_coins(&mut client, sui_tx_executor::SweepOccasion::Routine)
                    .await;
                tokio::time::sleep(sui_tx_executor::SWEEP_GAP).await;
            }
        })
    }

    async fn sweep_coins(
        &self,
        client: &mut sui_rpc::Client,
        occasion: sui_tx_executor::SweepOccasion,
    ) {
        match sui_tx_executor::sweep_to_address_balance(
            client,
            &self.config,
            self.onchain_state(),
            Some(&self.metrics),
            occasion,
        )
        .await
        {
            Ok(0) => {}
            Ok(coin_objects) => {
                self.metrics.record_sui_address_balance_sweep(coin_objects);
                tracing::info!(
                    coin_objects,
                    ?occasion,
                    "Swept SUI coin objects into address balance"
                );
            }
            Err(e) => {
                tracing::warn!(
                    ?occasion,
                    "Failed to sweep SUI coin objects into address balance: {e}"
                )
            }
        }
    }

    fn start_guardian_bootstrap(self: Arc<Self>) -> Service {
        use backon::Retryable;
        // Cadence for the limiter reconciliation safety net below.
        const RECONCILE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
        Service::new().spawn_aborting(async move {
            // The guardian may be set up after this node boots: on a
            // pre-launch boot the on-chain guardian_node_url only lands with
            // finish_publish, and an external guardian can be provisioned
            // later still. `guardian_client()` re-resolves from on-chain
            // config on every call, so wait for it rather than giving up —
            // returning here would permanently skip limiter seeding and the
            // reconcile loop for this process lifetime.
            while self.guardian_client().is_none() {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
            let policy = backon::ExponentialBuilder::default()
                .with_min_delay(std::time::Duration::from_secs(1))
                .with_max_delay(std::time::Duration::from_secs(30))
                .without_max_times();
            let _ = (|| async {
                if self.try_seed_guardian_state().await {
                    Ok::<(), ()>(())
                } else {
                    Err(())
                }
            })
            .retry(policy)
            .await;
            tracing::info!("Guardian bootstrap complete");

            // Safety net for the transition path: the periodic tick catches slow
            // seq drift (stall-gated) + bucket drift; a re-bootstrap notify
            // re-aligns the bucket.
            let reconcile_notify = self.onchain_state().limiter_reconcile_notify();
            // Pinned + re-armed so a notify can't be lost to `select!` cancellation.
            let rebootstrapped = reconcile_notify.notified();
            tokio::pin!(rebootstrapped);
            let mut interval = tokio::time::interval(RECONCILE_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut tracker = guardian_limiter::LimiterStallTracker::default();
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        self.reconcile_guardian_limiter(&mut tracker).await;
                    }
                    _ = &mut rebootstrapped => {
                        // Re-arm first so a re-bootstrap during the reconcile isn't lost.
                        rebootstrapped.set(reconcile_notify.notified());
                        self.reconcile_guardian_limiter_on_rebootstrap().await;
                    }
                }
            }
        })
    }

    pub(crate) fn committee_for_epoch(
        &self,
        epoch: u64,
    ) -> anyhow::Result<hashi_types::committee::RuntimeCommittee> {
        self.onchain_state()
            .state()
            .hashi()
            .committees
            .committees()
            .get(&epoch)
            .cloned()
            .ok_or_else(|| anyhow!("no committee found for epoch {epoch}"))
    }

    pub(crate) fn is_in_committee_for(&self, epoch: u64) -> bool {
        let address = match self.config.validator_address() {
            Ok(a) => a,
            Err(_) => return false,
        };
        let state = self.onchain_state().state();
        state
            .hashi()
            .committees
            .committees()
            .get(&epoch)
            .is_some_and(|c| c.index_of(&address).is_some())
    }

    pub(crate) fn is_in_current_committee(&self) -> bool {
        let address = match self.config.validator_address() {
            Ok(a) => a,
            Err(_) => return false,
        };
        self.onchain_state()
            .current_committee()
            .is_some_and(|c| c.index_of(&address).is_some())
    }

    pub(crate) fn is_awaiting_genesis(&self) -> bool {
        let state = self.onchain_state().state();
        let committees = &state.hashi().committees;
        committees.epoch() == 0 && committees.current_committee().is_none()
    }
}

#[derive(Clone)]
pub struct ServerVersion {
    pub bin: &'static str,
    pub version: &'static str,
}

impl ServerVersion {
    pub fn new(bin: &'static str, version: &'static str) -> Self {
        Self { bin, version }
    }
}

impl std::fmt::Display for ServerVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.bin)?;
        f.write_str("/")?;
        f.write_str(self.version)
    }
}

fn sui_balance_gauges(sui: &sui_rpc::proto::sui::rpc::v2::Balance) -> Option<(i64, i64)> {
    let clamp = |mist: u64| mist.min(i64::MAX as u64) as i64;
    Some((clamp(sui.balance?), clamp(sui.coin_balance())))
}

fn assert_test_only_config(sui_chain_id: &str, bitcoin_chain_id: &str, field_name: &str) {
    assert!(
        sui_chain_id != constants::SUI_MAINNET_CHAIN_ID
            && sui_chain_id != constants::SUI_TESTNET_CHAIN_ID
            && bitcoin_chain_id == constants::BITCOIN_REGTEST_CHAIN_ID,
        "{field_name} is only allowed on regtest"
    );
}

/// Cross-check the live guardian's BTC pubkey against the on-chain pin.
/// `expected = None` skips the check (the pin may be bound later via
/// governance). Extra fatal case: when the on-chain key is `Some` but the live
/// guardian doesn't return one — the deploy must have come from a guardian that
/// did.
fn verify_btc_pub_key_matches(
    live: Option<&hashi_types::bitcoin::BitcoinPubkey>,
    expected: Option<&[u8]>,
    metrics: &metrics::Metrics,
) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(live) = live else {
        metrics.record_guardian_bootstrap_outcome(
            metrics::GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISSING_FROM_INFO,
        );
        tracing::error!(
            on_chain = %hex::encode(expected),
            "FATAL: on-chain guardian_btc_public_key is set but guardian \
             /info did not return enclave_btc_pubkey; refusing to seed \
             or reconcile local limiter",
        );
        return false;
    };
    if live.serialize().as_slice() == expected {
        return true;
    }
    metrics.record_guardian_bootstrap_outcome(metrics::GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISMATCH);
    tracing::error!(
        on_chain = %hex::encode(expected),
        from_info = %hex::encode(live.serialize()),
        "FATAL: guardian /info enclave_btc_pubkey does not match on-chain \
         guardian_btc_public_key; refusing to seed or reconcile local limiter",
    );
    false
}

#[cfg(test)]
mod test {
    use fastcrypto::serde_helpers::ToFromByteArray;
    use hashi_types::committee::Bls12381PrivateKey;
    use hashi_types::committee::Committee;
    use hashi_types::committee::CommitteeMember;
    use hashi_types::committee::EncryptionPrivateKey;
    use hashi_types::committee::EncryptionPublicKey;
    use hashi_types::committee::RuntimeCommittee;
    use hashi_types::pgp::test_utils::mock_pgp_cert;
    use sui_sdk_types::Address;

    use crate::Hashi;
    use crate::ServerVersion;
    use crate::backup;

    use crate::config::Config;
    use crate::grpc::Client;

    #[test]
    fn an_unset_coin_balance_reads_as_zero() {
        use sui_rpc::proto::sui::rpc::v2::Balance;

        assert_eq!(
            crate::sui_balance_gauges(&Balance::default().with_balance(5)),
            Some((5, 0))
        );
        assert_eq!(
            crate::sui_balance_gauges(&Balance::default().with_balance(5).with_coin_balance(3)),
            Some((5, 3))
        );
        assert_eq!(
            crate::sui_balance_gauges(&Balance::default().with_coin_balance(3)),
            None
        );
    }

    fn new_hashi_for_test() -> (std::sync::Arc<Hashi>, tempfile::TempDir) {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let mut config = Config::new_for_testing();
        config.db = Some(tmpdir.path().into());
        let server_version = ServerVersion::new("unknown", "unknown");
        let registry = prometheus::Registry::new();
        let hashi = Hashi::new_with_registry(server_version, None, config, &registry).unwrap();
        (hashi, tmpdir)
    }

    #[test]
    fn constructors_reject_missing_db() {
        let error = Hashi::new(
            ServerVersion::new("unknown", "unknown"),
            None,
            Config::new_for_testing(),
        )
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "missing required `db` in node config");

        let error = Hashi::new_with_registry(
            ServerVersion::new("unknown", "unknown"),
            None,
            Config::new_for_testing(),
            &prometheus::Registry::new(),
        )
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "missing required `db` in node config");
    }

    #[test]
    fn prepare_encryption_key_is_idempotent() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let pk1 = hashi.prepare_encryption_key(1).unwrap();
        let pk2 = hashi.prepare_encryption_key(1).unwrap();
        assert_eq!(
            pk1.as_element().to_byte_array(),
            pk2.as_element().to_byte_array(),
            "second call should return the same public key"
        );
    }

    #[test]
    fn prepare_encryption_key_persists_private_key() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let pk = hashi.prepare_encryption_key(7).unwrap();
        let stored = hashi
            .db
            .get_encryption_key(7)
            .unwrap()
            .expect("private key should be in DB");
        assert_eq!(
            pk.as_element().to_byte_array(),
            stored.public_key().as_element().to_byte_array(),
            "returned public key should match the public key derived from the stored private key"
        );
    }

    #[test]
    fn prepare_encryption_key_generates_distinct_keys_per_epoch() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let pk1 = hashi.prepare_encryption_key(1).unwrap();
        let pk2 = hashi.prepare_encryption_key(2).unwrap();
        assert_ne!(
            pk1.as_element().to_byte_array(),
            pk2.as_element().to_byte_array(),
            "different epochs should yield different keys"
        );
    }

    fn archive_name_days_ago(days: i64) -> String {
        jiff::Timestamp::now()
            .checked_sub(jiff::SignedDuration::from_hours(days * 24))
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("hashi-backup-%Y%m%dT%H%M%SZ.tar.asc")
            .to_string()
    }

    #[test]
    fn automatic_backup_expires_the_last_archive_when_no_save_can_follow() {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let backup_dir = tmpdir.path().join("backups");
        let mut config = Config::new_for_testing();
        config.db = Some(tmpdir.path().join("db"));
        config.backup_pgp_cert = mock_pgp_cert();
        config.backup_dir = backup_dir.clone();
        let hashi = Hashi::new_with_registry(
            ServerVersion::new("unknown", "unknown"),
            None,
            config,
            &prometheus::Registry::new(),
        )
        .unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();
        let stale = backup_dir.join("hashi-backup-20000101T000000Z.tar.asc");
        std::fs::write(&stale, b"stale archive").unwrap();

        assert_eq!(
            hashi
                .maintain_backups_after_epoch_change(6, &backup::BackupAction::SaveNodeState)
                .unwrap(),
            None
        );

        assert!(!stale.exists());
    }

    #[test]
    fn automatic_backup_spares_the_last_archive_when_the_save_that_follows_fails() {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let backup_dir = tmpdir.path().join("backups");
        let config_path = tmpdir.path().join("config.toml");
        let mut config = Config::new_for_testing();
        config.db = Some(tmpdir.path().join("db"));
        config.backup_pgp_cert = mock_pgp_cert();
        config.backup_dir = backup_dir.clone();
        config.save(&config_path).unwrap();
        let hashi = Hashi::new_with_registry(
            ServerVersion::new("unknown", "unknown"),
            Some(config_path.clone()),
            config,
            &prometheus::Registry::new(),
        )
        .unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();
        let stale = backup_dir.join("hashi-backup-20000101T000000Z.tar.asc");
        std::fs::write(&stale, b"stale archive").unwrap();
        std::fs::remove_file(&config_path).unwrap();

        assert!(
            hashi
                .maintain_backups_after_epoch_change(6, &backup::BackupAction::SaveNodeState)
                .is_err()
        );

        assert_eq!(std::fs::read(&stale).unwrap(), b"stale archive");
    }

    #[test]
    fn automatic_backup_expires_archives_without_losing_recovery_after_failed_save() {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let db_path = tmpdir.path().join("db");
        let backup_dir = tmpdir.path().join("backups");
        let config_path = tmpdir.path().join("config.toml");

        let mut config = Config::new_for_testing();
        config.db = Some(db_path);
        config.backup_pgp_cert = mock_pgp_cert();
        config.backup_dir = backup_dir.clone();
        config.save(&config_path).unwrap();

        let server_version = ServerVersion::new("unknown", "unknown");
        let hashi = Hashi::new_with_registry(
            server_version,
            Some(config_path.clone()),
            config,
            &prometheus::Registry::new(),
        )
        .unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();
        let expired = backup_dir.join(archive_name_days_ago(20));
        std::fs::write(&expired, b"old archive").unwrap();
        let older = backup_dir.join(archive_name_days_ago(25));
        std::fs::write(&older, b"older archive").unwrap();
        std::fs::remove_file(&config_path).unwrap();

        assert!(
            hashi
                .maintain_backups_after_epoch_change(6, &backup::BackupAction::SaveNodeState)
                .is_err()
        );
        assert_eq!(std::fs::read(&expired).unwrap(), b"old archive");
        assert!(!older.exists());
        hashi.config.save(&config_path).unwrap();

        let output = hashi
            .maintain_backups_after_epoch_change(7, &backup::BackupAction::SaveNodeState)
            .unwrap()
            .expect("backup should run");

        assert!(output.is_file());
        assert_eq!(std::fs::read(&expired).unwrap(), b"old archive");

        std::fs::remove_file(config_path).unwrap();
        assert!(
            hashi
                .maintain_backups_after_epoch_change(8, &backup::BackupAction::SaveNodeState)
                .is_err()
        );
        assert!(!expired.exists());
        assert!(output.is_file());
    }

    #[test]
    fn automatic_backup_cleanup_expires_the_last_archive_once_it_is_stale() {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let config_path = tmpdir.path().join("config.toml");
        let backup_dir = tmpdir.path().join("backups");
        let mut config = Config::new_for_testing();
        config.db = Some(tmpdir.path().join("db"));
        config.backup_pgp_cert = mock_pgp_cert();
        config.backup_dir = backup_dir.clone();
        config.save(&config_path).unwrap();
        let hashi = Hashi::new_with_registry(
            ServerVersion::new("unknown", "unknown"),
            Some(config_path),
            config,
            &prometheus::Registry::new(),
        )
        .unwrap();
        std::fs::create_dir_all(&backup_dir).unwrap();
        let older = backup_dir.join("hashi-backup-19990101T000000Z.tar.asc");
        let newest = backup_dir.join("hashi-backup-20000101T000000Z.tar.asc");
        std::fs::write(&older, b"older archive").unwrap();
        std::fs::write(&newest, b"last recovery archive").unwrap();

        assert_eq!(
            hashi
                .maintain_backups_after_epoch_change(7, &backup::BackupAction::CleanupOnly)
                .unwrap(),
            None
        );

        assert!(!older.exists());
        assert!(!newest.exists());
        let remaining = std::fs::read_dir(&backup_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert!(remaining.is_empty(), "{remaining:?}");
    }

    #[test]
    fn automatic_backup_attempts_save_after_cleanup_error() {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let config_path = tmpdir.path().join("missing-config.toml");
        let backup_dir = tmpdir.path().join("not-a-directory");
        std::fs::write(&backup_dir, b"not a directory").unwrap();

        let mut config = Config::new_for_testing();
        config.db = Some(tmpdir.path().join("db"));
        config.backup_dir = backup_dir;
        let hashi = Hashi::new_with_registry(
            ServerVersion::new("unknown", "unknown"),
            Some(config_path.clone()),
            config,
            &prometheus::Registry::new(),
        )
        .unwrap();

        let error = hashi
            .maintain_backups_after_epoch_change(7, &backup::BackupAction::SaveNodeState)
            .unwrap_err();
        assert!(
            error.to_string().contains(config_path.to_str().unwrap()),
            "backup should attempt to read its input after cleanup fails: {error:#}",
        );
    }

    #[test]
    fn prepare_signing_key_is_idempotent() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let k1 = hashi.prepare_signing_key(1).unwrap();
        let k2 = hashi.prepare_signing_key(1).unwrap();
        assert_eq!(
            k1.public_key().as_ref(),
            k2.public_key().as_ref(),
            "second call should return the same key"
        );
    }

    #[test]
    fn prepare_signing_key_persists_private_key() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let returned = hashi.prepare_signing_key(7).unwrap();
        let stored = hashi
            .db
            .get_signing_key(7)
            .unwrap()
            .expect("private key should be in DB");
        assert_eq!(
            returned.public_key().as_ref(),
            stored.public_key().as_ref(),
            "returned key should match the stored private key"
        );
    }

    #[test]
    fn prepare_signing_key_generates_distinct_keys_per_epoch() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let k1 = hashi.prepare_signing_key(1).unwrap();
        let k2 = hashi.prepare_signing_key(2).unwrap();
        assert_ne!(
            k1.public_key().as_ref(),
            k2.public_key().as_ref(),
            "different epochs should yield different keys"
        );
    }

    fn one_member_committee(
        epoch: u64,
        address: Address,
        bls_pub: hashi_types::committee::BLS12381PublicKey,
        enc_pub: EncryptionPublicKey,
    ) -> Committee {
        Committee::new(
            vec![CommitteeMember::new(address, bls_pub, enc_pub, 1)],
            epoch,
            0,
            5_000,
        )
    }

    #[test]
    fn find_signing_key_for_committee_errors_when_db_has_no_match() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);

        // Committee records a BLS pub key the DB knows nothing about.
        let unknown_bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let enc_pub = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
        let committee = RuntimeCommittee::from(one_member_committee(
            5,
            validator_address,
            unknown_bls_pub,
            enc_pub,
        ));

        let err = hashi
            .find_signing_key_for_committee(&committee, validator_address, 5)
            .expect_err("lookup must fail when DB has no matching signing key");
        let msg = err.to_string();
        assert!(
            msg.contains("no DB signing key matches committee record for epoch 5"),
            "expected operator-intervention error, got: {msg}"
        );
    }

    #[test]
    fn find_encryption_key_for_committee_errors_when_db_has_no_match() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);

        // Committee records an encryption pub key the DB knows nothing about.
        let bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let unknown_enc_pub = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
        let committee = RuntimeCommittee::from(one_member_committee(
            5,
            validator_address,
            bls_pub,
            unknown_enc_pub,
        ));

        let err = hashi
            .find_encryption_key_for_committee(&committee, validator_address, 5)
            .expect_err("lookup must fail when DB has no matching encryption key");
        let msg = err.to_string();
        assert!(
            msg.contains("no DB encryption key matches committee record for epoch 5"),
            "expected operator-intervention error, got: {msg}"
        );
    }

    #[test]
    fn committee_encryption_key_lost_detects_missing_key() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);
        let bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let unknown_enc_pub = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
        let committee = RuntimeCommittee::from(one_member_committee(
            5,
            validator_address,
            bls_pub,
            unknown_enc_pub,
        ));
        assert!(hashi.committee_encryption_key_lost(&committee, validator_address));
    }

    #[test]
    fn committee_encryption_key_lost_false_when_key_present() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);
        let bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let enc_pub = hashi.prepare_encryption_key(5).unwrap();
        let committee =
            RuntimeCommittee::from(one_member_committee(5, validator_address, bls_pub, enc_pub));
        assert!(!hashi.committee_encryption_key_lost(&committee, validator_address));
    }

    #[test]
    fn committee_signing_key_lost_detects_missing_key() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);
        let unknown_bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let enc_pub = hashi.prepare_encryption_key(5).unwrap();
        let committee = RuntimeCommittee::from(one_member_committee(
            5,
            validator_address,
            unknown_bls_pub,
            enc_pub,
        ));
        assert!(hashi.committee_signing_key_lost(&committee, validator_address));
        assert!(hashi.committee_key_lost(&committee, validator_address));
        assert!(!hashi.committee_encryption_key_lost(&committee, validator_address));
    }

    #[test]
    fn committee_signing_key_lost_false_when_key_present() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);
        let bls_pub = hashi.prepare_signing_key(5).unwrap().public_key();
        let enc_pub = hashi.prepare_encryption_key(5).unwrap();
        let committee =
            RuntimeCommittee::from(one_member_committee(5, validator_address, bls_pub, enc_pub));
        assert!(!hashi.committee_signing_key_lost(&committee, validator_address));
        assert!(!hashi.committee_key_lost(&committee, validator_address));
    }

    #[test]
    fn committee_encryption_key_lost_false_when_not_in_committee() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let enc_pub = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
        let committee = RuntimeCommittee::from(one_member_committee(
            5,
            Address::new([2u8; 32]),
            bls_pub,
            enc_pub,
        ));
        assert!(!hashi.committee_encryption_key_lost(&committee, Address::new([1u8; 32])));
    }

    #[test]
    fn resolve_previous_encryption_key_at_late_genesis_returns_none() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);
        let bls_pub = Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key();
        let enc_pub = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
        let target_epoch = 3;
        let new_committee = one_member_committee(target_epoch, validator_address, bls_pub, enc_pub);

        let mut committee_set =
            crate::onchain::types::CommitteeSet::new(Address::ZERO, Address::ZERO);
        committee_set
            .set_epoch(0)
            .set_pending_epoch_change(Some(target_epoch));
        committee_set.set_committees(std::iter::once((target_epoch, new_committee)).collect());

        let result = hashi
            .resolve_previous_encryption_key(&committee_set, target_epoch, validator_address)
            .expect("late-genesis lookup must not error; previous_encryption_key is None");
        assert!(
            result.is_none(),
            "previous_encryption_key must be None at late genesis (no prior epoch exists)"
        );
    }

    #[test]
    fn resolve_previous_encryption_key_lost_key_returns_none() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let validator_address = Address::new([1u8; 32]);
        let unknown_enc_pub = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
        let target_epoch = 3;
        let previous_committee = one_member_committee(
            2,
            validator_address,
            Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key(),
            unknown_enc_pub,
        );
        let new_committee = one_member_committee(
            target_epoch,
            validator_address,
            Bls12381PrivateKey::generate(&mut rand::thread_rng()).public_key(),
            hashi.prepare_encryption_key(target_epoch).unwrap(),
        );

        let mut committee_set =
            crate::onchain::types::CommitteeSet::new(Address::ZERO, Address::ZERO);
        committee_set
            .set_epoch(2)
            .set_pending_epoch_change(Some(target_epoch));
        committee_set.set_committees(
            [(2, previous_committee), (target_epoch, new_committee)]
                .into_iter()
                .collect(),
        );

        let result = hashi
            .resolve_previous_encryption_key(&committee_set, target_epoch, validator_address)
            .expect("definitive previous-key loss must relax to None, not error");
        assert!(
            result.is_none(),
            "lost previous key must yield None (fresh-member path)"
        );
    }

    #[allow(clippy::field_reassign_with_default)]
    #[tokio::test]
    async fn tls() {
        let tmpdir = tempfile::Builder::new().tempdir().unwrap();
        let server_version = ServerVersion::new("unknown", "unknown");
        let mut config = Config::new_for_testing();
        config.db = Some(tmpdir.path().into());
        let decode_limit = 64 * 1024;
        config.grpc_max_decoding_message_size = Some(decode_limit);
        let tls_public_key = config.tls_public_key().unwrap();
        let tls_private_key = config.tls_private_key().unwrap();

        let registry = prometheus::Registry::new();
        let hashi = Hashi::new_with_registry(server_version, None, config, &registry).unwrap();

        let (local_addr, _http_service) =
            crate::grpc::HttpService::new(hashi.clone()).start().await;

        let address = format!("https://{}", local_addr);
        dbg!(&address);

        let client_tls_config = crate::tls::make_client_config(&tls_public_key);
        let client_auth_server = Client::new(&address, client_tls_config).unwrap();
        let client_no_auth = Client::new_no_auth(&address).unwrap();

        let status = client_auth_server
            .get_service_info()
            .await
            .expect_err("no gRPC method is served when no validator resolves");
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");

        let status = client_no_auth
            .get_service_info()
            .await
            .expect_err("no gRPC method is served when no validator resolves");
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");

        let oversized = hashi_types::proto::SendMessagesRequest {
            epoch: Some(0),
            messages: Some(
                hashi_types::proto::send_messages_request::Messages::DkgMessage(
                    sui_rpc::proto::sui::rpc::v2::Bcs::serialize(&vec![0u8; decode_limit * 4])
                        .unwrap(),
                ),
            ),
        };
        let status = client_no_auth
            .mpc_service_client()
            .send_messages(oversized)
            .await
            .expect_err("a caller that resolves to no validator must be refused");
        assert_eq!(
            status.code(),
            tonic::Code::PermissionDenied,
            "refusal must precede decoding; OutOfRange here would mean the body was read first: {status:?}"
        );

        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        for (path, expected) in [
            ("/health", reqwest::StatusCode::OK),
            ("/ready", reqwest::StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let resp = probe
                .get(format!("{address}{path}"))
                .send()
                .await
                .unwrap_or_else(|e| panic!("{path} must be reachable without a cert: {e}"));
            assert_eq!(resp.status(), expected, "{path} must stay anonymous");
        }

        let client_with_cert = Client::new(
            &address,
            crate::tls::make_client_config_with_client_auth(&tls_private_key, &tls_public_key),
        )
        .unwrap();
        let status = client_with_cert
            .get_service_info()
            .await
            .expect_err("a certificate that resolves to no member must be refused");
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");

        let status =
            tonic_health::pb::health_client::HealthClient::new(client_no_auth.boxed_channel())
                .check(tonic_health::pb::HealthCheckRequest::default())
                .await
                .expect_err("health must not be served when no validator resolves");
        assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status:?}");

        let refusals = |reason: &str| {
            hashi
                .metrics
                .unknown_caller_refused_total
                .with_label_values(&[reason])
                .get()
        };
        assert_eq!(refusals("no_client_cert"), 4, "certless callers");
        assert_eq!(
            refusals("state_unavailable"),
            1,
            "a cert is resolved before the registry is consulted, and this node has no on-chain state"
        );

        //         loop {
        //             let resp = client
        //                 .get_service_info(GetServiceInfoRequest::default())
        //                 .await;
        //             dbg!(resp);
        //             tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        //         }
    }

    #[tokio::test]
    async fn a_peer_that_cancels_every_open_rpc_at_once_keeps_its_connection() {
        let (hashi, _tmpdir) = new_hashi_for_test();
        let (address, _http_service) = crate::grpc::HttpService::new(hashi).start().await;

        let mut tls_config = crate::tls::make_client_config_no_verification();
        tls_config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = tokio::net::TcpStream::connect(address).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_config))
            .connect(address.ip().into(), tcp)
            .await
            .unwrap();
        let (client, connection) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(connection);
        let health = format!("https://{address}/health");

        let mut client = client.ready().await.unwrap();
        let (response, _) = client
            .send_request(http::Request::get(&health).body(()).unwrap(), true)
            .unwrap();
        assert_eq!(response.await.unwrap().status(), http::StatusCode::OK);

        // The runtime is single-threaded and nothing here yields, so the server reads
        // every HEADERS and RST_STREAM before it accepts any of these streams.
        let mut cancelled = Vec::new();
        for _ in 0..crate::config::DEFAULT_GRPC_PER_PEER_INFLIGHT_LIMIT {
            client = client.ready().await.unwrap();
            let (_, stream) = client
                .send_request(http::Request::post(&health).body(()).unwrap(), false)
                .unwrap();
            cancelled.push(stream);
        }
        for stream in &mut cancelled {
            stream.send_reset(h2::Reason::CANCEL);
        }

        client = client.ready().await.unwrap();
        let (response, _) = client
            .send_request(http::Request::get(&health).body(()).unwrap(), true)
            .unwrap();
        let response = response
            .await
            .expect("the server must keep the connection after the cancellations");
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    // --- guardian /info pubkey verification ---

    fn fresh_metrics() -> std::sync::Arc<crate::metrics::Metrics> {
        let registry = prometheus::Registry::new();
        std::sync::Arc::new(crate::metrics::Metrics::new(&registry))
    }

    // --- guardian /info BTC pubkey verification ---

    fn random_btc_pubkey() -> hashi_types::bitcoin::BitcoinPubkey {
        let kp = hashi_types::bitcoin::BitcoinKeypair::from_seckey_slice(
            &hashi_types::bitcoin::BTC_LIB,
            &[42u8; 32],
        )
        .expect("valid test secret key");
        kp.x_only_public_key().0
    }

    fn btc_key_mismatch_count(metrics: &crate::metrics::Metrics) -> u64 {
        metrics
            .guardian_bootstrap_outcomes_total
            .with_label_values(&[crate::metrics::GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISMATCH])
            .get()
    }

    fn btc_key_missing_count(metrics: &crate::metrics::Metrics) -> u64 {
        metrics
            .guardian_bootstrap_outcomes_total
            .with_label_values(&[
                crate::metrics::GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISSING_FROM_INFO,
            ])
            .get()
    }

    #[test]
    fn verify_btc_pub_key_matches_passes_when_equal() {
        let pk = random_btc_pubkey();
        let expected = pk.serialize().to_vec();
        let metrics = fresh_metrics();
        assert!(crate::verify_btc_pub_key_matches(
            Some(&pk),
            Some(&expected),
            &metrics
        ));
        assert_eq!(btc_key_mismatch_count(&metrics), 0);
        assert_eq!(btc_key_missing_count(&metrics), 0);
    }

    #[test]
    fn verify_btc_pub_key_matches_skips_when_expected_absent() {
        let pk = random_btc_pubkey();
        let metrics = fresh_metrics();
        assert!(crate::verify_btc_pub_key_matches(Some(&pk), None, &metrics));
        assert!(crate::verify_btc_pub_key_matches(None, None, &metrics));
        assert_eq!(btc_key_mismatch_count(&metrics), 0);
        assert_eq!(btc_key_missing_count(&metrics), 0);
    }

    #[test]
    fn verify_btc_pub_key_matches_fails_on_mismatch() {
        let live = random_btc_pubkey();
        let mut wrong = live.serialize().to_vec();
        wrong[0] ^= 0xff;
        let metrics = fresh_metrics();
        assert!(!crate::verify_btc_pub_key_matches(
            Some(&live),
            Some(&wrong),
            &metrics
        ));
        assert_eq!(btc_key_mismatch_count(&metrics), 1);
        assert_eq!(btc_key_missing_count(&metrics), 0);
    }

    #[test]
    fn verify_btc_pub_key_matches_fails_when_live_absent_but_expected_present() {
        let expected = random_btc_pubkey().serialize().to_vec();
        let metrics = fresh_metrics();
        assert!(!crate::verify_btc_pub_key_matches(
            None,
            Some(&expected),
            &metrics
        ));
        assert_eq!(btc_key_missing_count(&metrics), 1);
        assert_eq!(btc_key_mismatch_count(&metrics), 0);
    }
}
