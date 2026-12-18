// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The auditor monitors bridge events and reports findings.
//!
//! Why it exists:
//! - The monitor checks deposits, withdrawals, and unspent transaction outputs (UTXOs).
//! - Metrics provide findings and source progress for alerts.
//!
//! How it works:
//! 1. Restore the source positions, flow machines, and UTXO pool from a snapshot.
//! 2. Without a snapshot, start at the bridge genesis with an empty pool.
//!    Fail at startup on the snapshot of another deployment.
//! 3. Fail at startup if the Sui node has pruned the start checkpoint.
//! 4. Read Sui events and guardian logs into the flow machines.
//!    At startup, catch up Sui, then the guardian, then Bitcoin. Retry a failed source
//!    until it is current, but once the snapshot records a full Bitcoin pass, stop retrying
//!    the guardian and Bitcoin `CATCH_UP_SOURCE_LIMIT` after Sui is current, so one that
//!    stays down does not hold up the checks of new approvals. Then remove the closed machines,
//!    save the snapshot, and start the loop, which retries a source that still fails.
//! 5. Check Bitcoin confirmations from each withdrawal's Sui approval on.
//!    Check each deposit approval against Bitcoin. See `approval_checks`.
//!    Before each Bitcoin tick, re-read Hashi's deposit settings. See `settings`.
//! 6. Every `MAINTENANCE_INTERVAL`, run one maintenance tick in this order:
//!    1. Remove the closed machines and add their flows to the pool. Log the open flows.
//!       Re-read the acknowledgement file, then report the unknown types. Locate and judge the
//!       waiting version read, then report the version findings.
//!       This step is first, so each later step sees only open machines, a current pool and the
//!       current acknowledgements.
//!    2. Check Bitcoin when the pool check is due.
//!    3. Check that the UTXO pool backs the hBTC supply.
//!    4. Report timing violations and stalled deposit approvals, and judge suspect spends. These have no order rule.
//!    5. Report a source, the pool check, or the hBTC supply, settings or version read that
//!       is behind its limit.
//!       This step comes after steps 2 and 3, so a check that succeeds in this tick is not stale.
//!    6. Save the snapshot once `SNAPSHOT_SAVE_INTERVAL` seconds have passed since the last save,
//!       or sooner after a finding the file doesn't list first shows, a shown one is forgotten, or a
//!       pool check reads a waiting suspect spend's outpoint unspent.
//!       Then report a save that is behind its limit. This step is last.
//! 7. Check Bitcoin at the first maintenance tick. Repeat successful pool checks after `pool_check_interval_secs`.
//! 8. Judge suspect spends after the Sui cursor passes the Bitcoin lookup time.
//! 9. In the loop, log a failed source tick. The next tick of that source retries it.
//!
//! Assumptions:
//! - Every tick runs on one task. The first catch-up blocks the maintenance tick,
//!   so a first run reports no stale source while it catches up.
//! - A source that stays down at startup blocks the loop, except the guardian or Bitcoin
//!   failing in the catch-up once the snapshot records a full Bitcoin pass. A try that
//!   hangs blocks it too. The Sui `checked_through` gauge then stops, and its lag alert
//!   pages. Only the Sui gauge has a lag alert. The loop reports a source that stays down
//!   as `SourceStale`.

use crate::config::Config;
use crate::domain::MonitorEvent;
use crate::domain::MonitorWithdrawalEvent;
use crate::domain::SuiDepositApprovedEvent;
use crate::domain::SuiDepositRequestedEvent;
use crate::domain::utxo_pool::SuspectSpend;
use crate::domain::utxo_pool::UtxoPool;
use crate::findings::AlertMode;
use crate::findings::FindingIdentity;
use crate::findings::MonitorFinding;
use crate::findings::UnknownTypeUse;
use crate::metrics::MonitorMetrics;
use crate::metrics::SOURCE_BTC;
use crate::metrics::SOURCE_GUARDIAN;
use crate::metrics::SOURCE_SNAPSHOT;
use crate::metrics::SOURCE_SUI;
use crate::rpc::PollCursor;
use crate::rpc::guardian::GuardianCursor;
use crate::rpc::sui::knows_later_type;
use crate::rpc::sui::package_genesis;
use crate::rpc::sui::versions::ExecutedUpgrade;
use crate::state_machine::DepositStateMachine;
use crate::state_machine::WithdrawalStateMachine;
use crate::store::AuditState;
use crate::store::Snapshot;
use crate::store::SnapshotStore;
use crate::time::utc_timestamp;
use anyhow::Context;
use bitcoin::OutPoint;
use hashi_types::guardian::WithdrawalID;
use hashi_types::guardian::s3::S3HourDirectory;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use rpc_pollers::RpcPollers;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::time::Duration;
use sui_sdk_types::Address;
use versions::VersionReads;

mod acknowledgements;
mod approval_checks;
mod autopause;
mod hbtc_supply;
mod pool_checks;
mod pool_maintenance;
mod rpc_pollers;
mod settings;
mod unknown_types;
mod versions;

pub(crate) use rpc_pollers::SOURCE_STALE_LIMIT;

/// How often Sui is polled. A deposit approval must reach the monitor
/// early in Move's delay before the mint, ten minutes by default, so
/// autopause can land first.
const SUI_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// How often Bitcoin is asked about the pending transactions. An approval
/// is reported unbacked at the second empty lookup after it, so with
/// `SUI_POLL_INTERVAL` the alert comes within about three minutes of it.
const BTC_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// How often the guardian's log is polled. Each poll lists the current
/// directory and reads only its new logs. The withdrawal bounds are hours.
const GUARDIAN_POLL_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often the maintenance tick runs.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// How often the snapshot is saved, in seconds. A restart replays the
/// history since the last save and reports its findings again.
const SNAPSHOT_SAVE_INTERVAL: u64 = 60 * 60;

/// How long snapshot saves may fail before a `SnapshotStale` finding, in
/// seconds. A failed save costs only a longer replay at the next restart.
const SNAPSHOT_STALE_LIMIT: u64 = 12 * 60 * 60;

/// Log each finding: an ERROR line if it alerts in `mode`, else a WARN line.
pub fn log_findings(
    source: &'static str,
    phase: &'static str,
    findings: &[MonitorFinding],
    mode: AlertMode,
) {
    for finding in findings.iter() {
        if finding.alerts_in(mode) {
            tracing::error!(
                source,
                phase,
                total = findings.len(),
                finding = %finding,
                acknowledgement = finding.identity().map(tracing::field::display),
                "monitor finding"
            );
        } else {
            tracing::warn!(
                source,
                phase,
                total = findings.len(),
                finding = %finding,
                acknowledgement = finding.identity().map(tracing::field::display),
                "monitor finding"
            );
        }
    }
}

pub struct Auditor {
    cfg: Config,
    pending_withdrawals: HashMap<WithdrawalID, WithdrawalStateMachine>,
    /// Deposit requests Bitcoin is still asked about. Keyed by the Sui
    /// request id, so a repeated event is ignored and each request has its
    /// own.
    pending_deposits: HashMap<Address, DepositStateMachine>,
    /// The UTXOs the bridge holds, by Bitcoin's account. See `crate::domain::utxo_pool`. The
    /// snapshot keeps it between runs.
    utxo_pool: UtxoPool,
    /// Spends waiting for the Sui cursor, by outpoint.
    suspect_spends: HashMap<OutPoint, SuspectSpend>,
    /// Deposit approvals awaiting verification, by Sui request ID, with their
    /// deadline once their first check has set it.
    unsettled_approvals: HashMap<Address, (SuiDepositApprovedEvent, Option<UnixSeconds>)>,
    rpc_pollers: RpcPollers,
    metrics: Arc<MonitorMetrics>,
    /// Where the snapshot is kept between runs.
    store: SnapshotStore,
    /// When the last successful pool check finished. `None` until one
    /// succeeds in this run.
    last_successful_pool_check: Option<UnixSeconds>,
    /// When the audit loop started, after the first catch-up. Staleness of a
    /// check that has not succeeded yet counts from here.
    started_at: UnixSeconds,
    /// When the last snapshot save succeeded.
    last_snapshot_save: UnixSeconds,
    /// Since when the hBTC supply has exceeded the pool value, if it does.
    hbtc_supply_above_pool_since: Option<UnixSeconds>,
    /// When the hBTC supply was last read. Startup reads it.
    last_hbtc_supply_read: UnixSeconds,
    /// Move's time of the latest Sui `DepositApproved`.
    last_deposit_approval: Option<UnixSeconds>,
    /// The running or last autopause. See `autopause`.
    pause_task: Option<tokio::task::JoinHandle<()>>,
    acknowledged: BTreeSet<FindingIdentity>,
    /// Types of later package versions the acknowledgement file lists.
    ignored_types: BTreeSet<String>,
    /// Types of later package versions this release does not know, kept
    /// across restarts.
    unknown_types: BTreeSet<(String, UnknownTypeUse)>,
    listed_upgrades: BTreeSet<(u64, String, bool)>,
    executed_upgrades: BTreeMap<u64, ExecutedUpgrade>,
    upgrades_without_proposal: BTreeMap<u64, Address>,
    enabling_proposals: BTreeSet<(Address, u64)>,
    version_reads: VersionReads,
    shown_findings: BTreeSet<FindingIdentity>,
    suppression_save_due: bool,
}

impl Auditor {
    /// Restore the snapshot, or start at the bridge genesis.
    /// Fail if the store cannot be read or written, or Sui has removed the required history.
    pub async fn new(
        cfg: &Config,
        metrics: Arc<MonitorMetrics>,
        store: SnapshotStore,
    ) -> anyhow::Result<Self> {
        let (state, pool) = match this_deployments(cfg, store.load().await?)? {
            Some(snapshot) => {
                tracing::info!(
                    sui_next_checkpoint = snapshot.state.sui_next_checkpoint,
                    guardian_cursor = %utc_timestamp(snapshot.state.guardian_cursor.read_until()),
                    withdrawals = snapshot.state.withdrawals.len(),
                    deposits = snapshot.state.deposits.len(),
                    suspect_spends = snapshot.state.suspect_spends.len(),
                    unsettled_approvals = snapshot.state.unsettled_approvals.len(),
                    btc_checked_through = %snapshot
                        .state
                        .btc_checked_through
                        .map_or_else(|| "none".to_string(), |t| utc_timestamp(t).to_string()),
                    utxos_held = snapshot.pool.len(),
                    "loaded the snapshot; resuming where it stopped"
                );
                (Some(snapshot.state), snapshot.pool)
            }
            None => (None, UtxoPool::default()),
        };
        let (guardian_start, sui_start) = match &state {
            Some(state) => (state.guardian_cursor.clone(), state.sui_next_checkpoint),
            None => {
                let genesis = package_genesis(&cfg.sui).await?;
                tracing::info!(
                    genesis = %utc_timestamp(genesis.timestamp),
                    genesis_checkpoint = genesis.checkpoint,
                    "first run: starting at the bridge's genesis with an empty UTXO pool"
                );
                (
                    GuardianCursor::new(S3HourDirectory::withdraw(genesis.timestamp)?),
                    genesis.checkpoint,
                )
            }
        };
        let rpc_pollers = RpcPollers::new(cfg, guardian_start, sui_start).await?;
        metrics.set_deposit_settings(rpc_pollers.settings, rpc_pollers.onchain_settings);
        let mut auditor = Self {
            cfg: cfg.clone(),
            pending_withdrawals: HashMap::new(),
            pending_deposits: HashMap::new(),
            utxo_pool: pool,
            suspect_spends: HashMap::new(),
            unsettled_approvals: HashMap::new(),
            rpc_pollers,
            metrics,
            store,
            last_successful_pool_check: None,
            started_at: now_timestamp_secs(),
            last_snapshot_save: 0,
            hbtc_supply_above_pool_since: None,
            last_hbtc_supply_read: 0,
            last_deposit_approval: None,
            pause_task: None,
            acknowledged: BTreeSet::new(),
            ignored_types: BTreeSet::new(),
            unknown_types: BTreeSet::new(),
            listed_upgrades: BTreeSet::new(),
            executed_upgrades: BTreeMap::new(),
            upgrades_without_proposal: BTreeMap::new(),
            enabling_proposals: BTreeSet::new(),
            version_reads: VersionReads::default(),
            shown_findings: BTreeSet::new(),
            suppression_save_due: false,
        };
        auditor.resume(state);
        let startup_read = std::mem::take(&mut auditor.rpc_pollers.startup_read);
        if let Some(newest) = startup_read.upgrade_cap {
            auditor
                .rpc_pollers
                .sui_poller
                .seed_package_versions(newest)
                .await?;
        }
        let changed_by = auditor.rpc_pollers.startup_changed_by.take();
        auditor.offer_version_read(startup_read, changed_by);
        auditor.reload_acknowledgements().await;
        auditor.report_unknown_types();
        // A pruned start leaves the pool incomplete.
        auditor.rpc_pollers.ensure_sui_serves_start().await?;
        // A setup that cannot read the supply fails here, not silently later.
        let supply = auditor
            .read_hbtc_supply()
            .await
            .context("failed to read the hBTC supply")?;
        tracing::info!(hbtc_supply = supply, "read the hBTC supply");
        auditor
            .metrics
            .set_checked_through(SOURCE_SUI, auditor.rpc_pollers.sui_read_until());
        auditor
            .metrics
            .set_checked_through(SOURCE_GUARDIAN, auditor.rpc_pollers.guardian_read_until());
        auditor
            .metrics
            .set_checked_through(SOURCE_BTC, auditor.rpc_pollers.btc_read_until());
        // Check write access at startup. A missing bucket loads as empty.
        auditor
            .store
            .save(&auditor.cfg, auditor.state(), auditor.utxo_pool())
            .await?;
        let now = now_timestamp_secs();
        auditor.last_snapshot_save = now;
        auditor.metrics.set_checked_through(SOURCE_SNAPSHOT, now);
        Ok(auditor)
    }

    /// The audit state the snapshot keeps.
    fn state(&self) -> AuditState {
        AuditState {
            sui_next_checkpoint: self.rpc_pollers.sui_poller.next_item_to_poll(),
            guardian_cursor: self.rpc_pollers.guardian_poller.next_item_to_poll(),
            withdrawals: self.pending_withdrawals.values().cloned().collect(),
            deposits: self.pending_deposits.values().cloned().collect(),
            suspect_spends: self.suspect_spends.clone().into_iter().collect(),
            hbtc_supply_above_pool_since: self.hbtc_supply_above_pool_since,
            last_deposit_approval: self.last_deposit_approval,
            unsettled_approvals: self
                .unsettled_approvals
                .values()
                .map(|(event, _)| event.clone())
                .collect(),
            btc_checked_through: self.rpc_pollers.btc_checked_through,
            shown_findings: self.shown_findings.clone(),
            package_versions: self
                .rpc_pollers
                .sui_poller
                .package_versions()
                .iter()
                .filter(|(version, _)| **version != 1)
                .map(|(version, id)| (*version, *id))
                .collect(),
            unknown_types: self.unknown_types.iter().cloned().collect(),
            executed_upgrades: self
                .executed_upgrades
                .iter()
                .map(|(version, upgrade)| (*version, upgrade.clone()))
                .collect(),
            upgrades_without_proposal: self
                .upgrades_without_proposal
                .iter()
                .map(|(version, package)| (*version, *package))
                .collect(),
            enabling_proposals: self.enabling_proposals.iter().copied().collect(),
            judged_version_read: self.version_reads.judged.clone(),
            unjudged_version_events: self.version_reads.unjudged_events.clone(),
            unexplained_version_changes: self.version_reads.unexplained.values().cloned().collect(),
            judged_upgrade_caps: self
                .version_reads
                .judged_caps
                .iter()
                .map(|(version, package)| (*version, *package))
                .collect(),
        }
    }

    fn resume(&mut self, state: Option<AuditState>) {
        match state {
            Some(state) => self.restore(state),
            None => self.version_reads.judged = Some(versions::published()),
        }
    }

    /// Hold the state a snapshot saved. Each approval's deadline starts again at its next
    /// first check, so time the monitor was down cannot make it `Unverified`.
    fn restore(&mut self, state: AuditState) {
        self.rpc_pollers
            .sui_poller
            .learn_package_versions(&state.package_versions);
        for sm in state.withdrawals {
            self.pending_withdrawals.insert(sm.wid(), sm);
        }
        for sm in state.deposits {
            self.pending_deposits.insert(sm.request_id(), sm);
        }
        self.suspect_spends.extend(state.suspect_spends);
        self.hbtc_supply_above_pool_since = state.hbtc_supply_above_pool_since;
        self.last_deposit_approval = state.last_deposit_approval;
        for event in state.unsettled_approvals {
            self.unsettled_approvals
                .insert(event.request_id, (event, None));
        }
        self.rpc_pollers.btc_checked_through = state.btc_checked_through;
        self.shown_findings = state.shown_findings;
        self.unknown_types.extend(
            state
                .unknown_types
                .into_iter()
                .filter(|(type_name, _)| !knows_later_type(type_name)),
        );
        self.executed_upgrades.extend(state.executed_upgrades);
        self.upgrades_without_proposal
            .extend(state.upgrades_without_proposal);
        self.enabling_proposals.extend(state.enabling_proposals);
        self.version_reads.judged = state.judged_version_read;
        self.version_reads.unjudged_events = state.unjudged_version_events;
        self.version_reads
            .judged_caps
            .extend(state.judged_upgrade_caps);
        self.version_reads.unexplained.extend(
            state
                .unexplained_version_changes
                .into_iter()
                .map(|change| (change.1.hashi_version, change)),
        );
    }

    fn ingest(&mut self, event: MonitorEvent) -> Vec<MonitorFinding> {
        match event {
            MonitorEvent::Withdrawal(event) => self.ingest_withdrawal(event),
            MonitorEvent::DepositApproved(event) => self.ingest_deposit_approved(event),
            MonitorEvent::DepositRequested(event) => self.ingest_deposit_request(event),
        }
    }

    fn ingest_deposit_request(&mut self, event: SuiDepositRequestedEvent) -> Vec<MonitorFinding> {
        match self.pending_deposits.entry(event.request_id) {
            Entry::Occupied(entry) => entry.get().add_sui_request(&event).into_iter().collect(),
            Entry::Vacant(entry) => {
                entry.insert(DepositStateMachine::new(event));
                Vec::new()
            }
        }
    }

    fn ingest_withdrawal(&mut self, event: MonitorWithdrawalEvent) -> Vec<MonitorFinding> {
        let wid = event.wid;
        match self.pending_withdrawals.entry(wid) {
            Entry::Occupied(mut entry) => entry.get_mut().add_event(event, &self.cfg.timing),
            Entry::Vacant(entry) => {
                entry.insert(WithdrawalStateMachine::new(event, &self.cfg.timing));
                Vec::new()
            }
        }
    }

    /// The Sui `DepositApproved`. Move approves only a request it holds, so
    /// the request came first. While its machine is open, the machine keeps
    /// the approval. Once it closed, the pool has its answer.
    fn ingest_deposit_approved(&mut self, event: SuiDepositApprovedEvent) -> Vec<MonitorFinding> {
        self.note_approval(&event);
        self.last_deposit_approval = self.last_deposit_approval.max(Some(event.timestamp_secs));
        match self.pending_deposits.get_mut(&event.request_id) {
            Some(sm) => sm.add_sui_approval(event, &self.cfg.timing),
            None => self
                .utxo_pool
                .check_sui_approval(&event, self.cfg.timing.deposit_approval_skew),
        }
    }

    pub fn ingest_batch(&mut self, events: Vec<MonitorEvent>) -> Vec<MonitorFinding> {
        let mut findings = Vec::new();
        for event in events {
            findings.extend(self.ingest(event));
        }
        self.report_findings("ingest", &findings);
        findings
    }

    fn detect_timing_violations(&self) -> Vec<MonitorFinding> {
        let mut findings = Vec::new();
        for sm in self.pending_withdrawals.values() {
            findings.extend(sm.timing_violations(&self.rpc_pollers.cursors()));
        }
        findings
    }

    /// The open withdrawals whose first event is the earliest, for the
    /// GC log. An operator sees what the audit still waits for.
    fn oldest_open_withdrawals(&self) -> String {
        let earliest = self
            .pending_withdrawals
            .values()
            .map(WithdrawalStateMachine::earliest_event_at)
            .min();
        let oldest = self
            .pending_withdrawals
            .values()
            .filter(|sm| Some(sm.earliest_event_at()) == earliest)
            .map(|sm| {
                format!(
                    "wid={}, btc_txid={}, earliest_event_at={}, waiting_for={:?}",
                    sm.wid(),
                    sm.btc_txid(),
                    utc_timestamp(sm.earliest_event_at()),
                    sm.expected_event_types(),
                )
            })
            .collect::<Vec<_>>();
        if oldest.is_empty() {
            "none".to_string()
        } else {
            oldest.join("; ")
        }
    }

    /// Return the deposits with the earliest request timestamp for the GC log.
    fn oldest_open_deposits(&self) -> String {
        let earliest = self
            .pending_deposits
            .values()
            .map(DepositStateMachine::requested_at)
            .min();
        let oldest = self
            .pending_deposits
            .values()
            .filter(|sm| Some(sm.requested_at()) == earliest)
            .map(|sm| {
                format!(
                    "request_id={}, deposit_id={}, requested_at={}",
                    sm.request_id(),
                    sm.deposit_id(),
                    utc_timestamp(sm.requested_at()),
                )
            })
            .collect::<Vec<_>>();
        if oldest.is_empty() {
            "none".to_string()
        } else {
            oldest.join("; ")
        }
    }

    /// The number of open withdrawal and deposit machines.
    fn open_flows(&self) -> (usize, usize) {
        (self.pending_withdrawals.len(), self.pending_deposits.len())
    }

    pub fn utxo_pool(&self) -> &UtxoPool {
        &self.utxo_pool
    }

    /// Save the snapshot. A failed save is logged and does not stop the
    /// audit; the next maintenance tick saves again. Alerting watches the
    /// time of the last good save.
    async fn save_snapshot(&mut self) {
        let saved = self
            .store
            .save(&self.cfg, self.state(), self.utxo_pool())
            .await;
        match saved {
            Ok(()) => {
                self.suppression_save_due = false;
                self.last_snapshot_save = now_timestamp_secs();
                self.metrics
                    .set_checked_through(SOURCE_SNAPSHOT, self.last_snapshot_save);
            }
            Err(error) => tracing::error!(?error, "failed to save the snapshot; continuing"),
        }
    }

    /// A `SnapshotStale` finding if no save has succeeded within the limit.
    fn stale_snapshot(&self, now: UnixSeconds) -> Option<MonitorFinding> {
        (now.saturating_sub(self.last_snapshot_save) > SNAPSHOT_STALE_LIMIT).then_some(
            MonitorFinding::SnapshotStale {
                last_saved: self.last_snapshot_save,
                limit_secs: SNAPSHOT_STALE_LIMIT,
            },
        )
    }

    /// Drop acknowledged repeats, then log the findings, record the alerting
    /// ones, and autopause on them.
    fn report_findings(&mut self, phase: &'static str, findings: &[MonitorFinding]) {
        let findings = self.unacknowledged(phase, findings);
        let mode = self.cfg.alert_mode;
        log_findings("continuous", phase, &findings, mode);
        let alerts = findings.iter().filter(|finding| finding.alerts_in(mode));
        self.metrics.record_findings(alerts, now_timestamp_secs());
        self.autopause(&findings);
    }

    /// Report the open withdrawals that missed a timing bound.
    fn check_timing(&mut self) {
        let violations = self.detect_timing_violations();
        self.report_findings("timing", &violations);
    }

    /// Report a stall of deposit approvals.
    fn check_deposit_approvals(&mut self) {
        let stall = self.utxo_pool.approval_stall(
            self.last_deposit_approval,
            self.rpc_pollers.sui_read_until(),
            &self.cfg.timing,
        );
        self.report_findings("deposits", stall.as_slice());
    }

    /// Report a source, the pool check, or the hBTC supply, settings or version read that is
    /// behind its limit.
    fn check_staleness(&mut self) {
        let now = now_timestamp_secs();
        let mut stale = self.rpc_pollers.stale_sources(now);
        stale.extend(self.stale_pool_check(now));
        stale.extend(self.stale_hbtc_supply(now));
        stale.extend(self.stale_settings(now));
        stale.extend(self.stale_version_read(now));
        self.report_findings("progress", &stale);
    }

    /// Save once `SNAPSHOT_SAVE_INTERVAL` has passed or a change to the suppression
    /// state is due, then report a stale save.
    async fn save_snapshot_if_due(&mut self) {
        if self.suppression_save_due
            || now_timestamp_secs().saturating_sub(self.last_snapshot_save)
                >= SNAPSHOT_SAVE_INTERVAL
        {
            self.save_snapshot().await;
        }
        // After the save, so a save that succeeds now is not reported.
        let stale = self.stale_snapshot(now_timestamp_secs());
        self.report_findings("progress", stale.as_slice());
    }

    /// Run the maintenance steps in order.
    async fn tick_maintenance(&mut self) {
        // First, so every later step sees only open machines and a current pool.
        self.gc_and_update_pool();
        self.reload_acknowledgements().await;
        self.report_unknown_types();
        self.report_versions().await;
        self.check_utxo_pool_if_due();
        self.check_hbtc_supply().await;
        // These have no order rule.
        self.check_timing();
        self.check_deposit_approvals();
        self.check_suspect_spends();
        // After the checks, so a check that succeeds in this tick is not stale.
        self.check_staleness();
        // Last, so the snapshot holds the result of every step.
        self.save_snapshot_if_due().await;
    }

    pub async fn run(&mut self) -> anyhow::Result<()> {
        tracing::info!(
            "starting continuous audit:\n  sui_start={}\n  guardian_start={}",
            utc_timestamp(self.rpc_pollers.sui_read_until()),
            utc_timestamp(self.rpc_pollers.guardian_read_until()),
        );
        self.persistent_catch_up().await;
        // After the catch-up, so the snapshot holds only the open machines.
        self.gc_and_update_pool();
        self.save_snapshot().await;
        // A first run can catch up for hours. That time is not a stale check.
        self.started_at = now_timestamp_secs();
        tracing::info!(
            sui_cursor = %utc_timestamp(self.rpc_pollers.sui_read_until()),
            guardian_cursor = %utc_timestamp(self.rpc_pollers.guardian_read_until()),
            btc_checked_through = %utc_timestamp(self.rpc_pollers.btc_read_until()),
            "finished the initial catch-up; starting the audit loop"
        );

        let mut sui_ticker = tokio::time::interval(SUI_POLL_INTERVAL);
        let mut guardian_ticker = tokio::time::interval(GUARDIAN_POLL_INTERVAL);
        let mut btc_ticker = tokio::time::interval(BTC_POLL_INTERVAL);
        let mut maintenance_ticker = tokio::time::interval(MAINTENANCE_INTERVAL);

        sui_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        guardian_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        btc_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        maintenance_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Consume each immediate tick so scheduled work starts after its interval.
        sui_ticker.tick().await;
        guardian_ticker.tick().await;
        btc_ticker.tick().await;
        maintenance_ticker.tick().await;

        loop {
            tokio::select! {
                _ = sui_ticker.tick() => {
                    if let Err(error) = self.tick_sui().await {
                        tracing::warn!(source = "sui", ?error, "poll failed; continuing");
                    }
                }
                _ = guardian_ticker.tick() => {
                    if let Err(error) = self.tick_guardian().await {
                        tracing::warn!(source = "guardian", ?error, "poll failed; continuing");
                    }
                }
                _ = btc_ticker.tick() => {
                    self.tick_btc_with_settings().await;
                }
                _ = maintenance_ticker.tick() => {
                    self.tick_maintenance().await;
                }
            }
        }
    }
}

/// The snapshot, if this deployment saved it, or `None` for a first run.
/// Fail on the snapshot of another deployment, so a config mistake does not
/// overwrite it.
fn this_deployments(cfg: &Config, snapshot: Option<Snapshot>) -> anyhow::Result<Option<Snapshot>> {
    match snapshot {
        Some(snapshot) if snapshot.is_for(cfg) => Ok(Some(snapshot)),
        Some(snapshot) => anyhow::bail!(
            "the snapshot is for another deployment (guardian bucket {}, package {}); \
             check the config, or delete snapshot.json to start again from genesis",
            snapshot.guardian_bucket,
            snapshot.package_id,
        ),
        None => {
            tracing::info!("no snapshot");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::BtcConfirmation;
    use crate::domain::BtcConfirmedDeposit;
    use crate::domain::DepositId;
    use crate::domain::UtxoOrigin;
    use crate::domain::WithdrawalEventType;
    use crate::findings::DepositMismatchReason;
    use crate::findings::EventTiming;
    use crate::findings::Tier;
    use crate::rpc::sui::tests::hashi_approval;
    use crate::test_utils::approval_of;
    use crate::test_utils::deposit_request;
    use crate::test_utils::p2wpkh;
    use crate::test_utils::txid;
    use crate::test_utils::unapproved;
    use crate::test_utils::withdrawal_tx;
    use crate::timing::Timing;
    use bitcoin::Amount;
    use bitcoin::ScriptBuf;
    use bitcoin::TxOut;
    use hashi_types::guardian::SessionID;
    use std::collections::HashMap;

    #[tokio::test]
    async fn a_repeated_deposit_request_is_ingested_once() {
        let approval = hashi_approval();
        let mut auditor = auditor_with_pool().await;
        let request = SuiDepositRequestedEvent {
            timestamp_secs: approval.timestamp_secs,
            deposit_id: DepositId::new(approval.btc_txid, 0),
            ..deposit_request()
        };

        assert!(
            auditor
                .ingest(MonitorEvent::DepositRequested(request.clone()))
                .is_empty()
        );
        assert!(
            auditor
                .ingest(MonitorEvent::DepositRequested(request.clone()))
                .is_empty()
        );
        assert_eq!(auditor.pending_deposits.len(), 1);

        // The same request id with other contents is a contradiction.
        let contradiction = SuiDepositRequestedEvent {
            amount: request.amount + 1,
            ..request.clone()
        };
        assert!(matches!(
            &auditor.ingest(MonitorEvent::DepositRequested(contradiction))[..],
            [MonitorFinding::DepositMismatch {
                reason: DepositMismatchReason::RequestDiffers { .. },
                ..
            }]
        ));
        assert_eq!(auditor.pending_deposits.len(), 1);

        // Another request for the same UTXO has its own machine.
        let again = SuiDepositRequestedEvent {
            request_id: Address::new([0x62; 32]),
            ..request
        };
        assert!(
            auditor
                .ingest(MonitorEvent::DepositRequested(again))
                .is_empty()
        );
        assert_eq!(auditor.pending_deposits.len(), 2);
    }

    /// An auditor with an empty UTXO pool and no flows.
    pub async fn auditor_with_pool() -> Auditor {
        let cfg = Config::for_tests();
        let approved_at = hashi_approval().timestamp_secs;
        Auditor {
            pending_withdrawals: HashMap::new(),
            pending_deposits: HashMap::new(),
            utxo_pool: UtxoPool::default(),
            suspect_spends: HashMap::new(),
            unsettled_approvals: HashMap::new(),
            rpc_pollers: RpcPollers::for_tests(&cfg, approved_at),
            cfg,
            metrics: Arc::new(MonitorMetrics::new()),
            store: SnapshotStore::in_memory(),
            last_successful_pool_check: None,
            started_at: approved_at,
            last_snapshot_save: approved_at,
            hbtc_supply_above_pool_since: None,
            last_hbtc_supply_read: approved_at,
            last_deposit_approval: None,
            pause_task: None,
            acknowledged: BTreeSet::new(),
            ignored_types: BTreeSet::new(),
            unknown_types: BTreeSet::new(),
            listed_upgrades: BTreeSet::new(),
            executed_upgrades: BTreeMap::new(),
            upgrades_without_proposal: BTreeMap::new(),
            enabling_proposals: BTreeSet::new(),
            version_reads: VersionReads::default(),
            shown_findings: BTreeSet::new(),
            suppression_save_due: false,
        }
    }

    /// A deposit request for `txid(9):1` of `amount` to `p2wpkh(0x54)`, and
    /// its Sui approval at time 200.
    fn deposit_request_and_approval(
        amount: u64,
    ) -> (SuiDepositRequestedEvent, SuiDepositApprovedEvent) {
        let request = SuiDepositRequestedEvent {
            amount,
            ..deposit_request()
        };
        let approval = approval_of(&request, 200);
        (request, approval)
    }

    #[tokio::test]
    async fn a_sui_approval_after_its_request_closed_is_checked_against_the_pool() {
        let mut auditor = auditor_with_pool().await;
        let (_, sui) = deposit_request_and_approval(50_000);
        let unbacked = auditor.ingest(MonitorEvent::DepositApproved(sui.clone()));
        assert!(matches!(
            &unbacked[..],
            [MonitorFinding::DepositUnbacked { sui: unbacked, .. }] if *unbacked == sui
        ));

        assert!(
            auditor
                .utxo_pool
                .add_deposit(&unapproved(BtcConfirmedDeposit {
                    deposit_id: sui.deposit_id,
                    amount: 50_000,
                    script_pubkey: sui.script_pubkey.clone(),
                    block_time: 150,
                }))
                .is_empty()
        );
        assert_eq!(auditor.utxo_pool.value(), 0);
        let outpoint = OutPoint::from(sui.deposit_id);
        assert!(
            auditor
                .ingest(MonitorEvent::DepositApproved(sui))
                .is_empty()
        );
        // The approval marks the held deposit approved, so it counts.
        assert_eq!(
            auditor.utxo_pool.get(&outpoint).unwrap().origin,
            UtxoOrigin::Deposit
        );
        assert_eq!(auditor.utxo_pool.value(), 50_000);
    }

    #[tokio::test]
    async fn an_open_request_keeps_its_sui_approval_until_bitcoin_answers() {
        let mut auditor = auditor_with_pool().await;
        // The request claims more than Bitcoin pays, and Hashi approves it.
        let (request, sui) = deposit_request_and_approval(60_000);
        let request_id = request.request_id;
        assert!(
            auditor
                .ingest_batch(vec![
                    MonitorEvent::DepositRequested(request),
                    MonitorEvent::DepositApproved(sui.clone()),
                ])
                .is_empty()
        );
        assert!(auditor.gc_and_update_pool().is_empty());

        // Bitcoin answers: the machine judges the held approval.
        let findings = auditor
            .pending_deposits
            .get_mut(&request_id)
            .unwrap()
            .record_lookup(
                &Timing::for_tests(),
                0,
                Some(&crate::test_utils::confirmation(50_000, p2wpkh(0x54))),
            );
        assert!(matches!(&findings[..], [MonitorFinding::DepositMismatch {
                reason: DepositMismatchReason::PaymentDiffers { sui: claimed, btc },
                ..
            }] if *claimed == sui && btc.amount == 50_000));

        assert!(auditor.gc_and_update_pool().is_empty());
        assert!(auditor.pending_deposits.is_empty());
        // Move mints on the approval, so the deposit counts.
        assert_eq!(
            auditor
                .utxo_pool
                .get(&OutPoint::from(sui.deposit_id))
                .unwrap()
                .origin,
            UtxoOrigin::Deposit
        );
        assert_eq!(auditor.utxo_pool.value(), 50_000);
    }

    #[tokio::test]
    async fn a_request_bitcoin_pays_without_an_approval_enters_as_an_unapproved_deposit() {
        let mut auditor = auditor_with_pool().await;
        let (request, _) = deposit_request_and_approval(50_000);
        let request_id = request.request_id;
        let requested_at = request.timestamp_secs;
        let outpoint = OutPoint::from(request.deposit_id);
        assert!(
            auditor
                .ingest(MonitorEvent::DepositRequested(request))
                .is_empty()
        );
        auditor
            .pending_deposits
            .get_mut(&request_id)
            .unwrap()
            .record_lookup(
                &Timing::for_tests(),
                0,
                // Another amount, so the origin must keep the request's.
                Some(&crate::test_utils::confirmation(40_000, p2wpkh(0x54))),
            );

        assert!(auditor.gc_and_update_pool().is_empty());

        let utxo = auditor.utxo_pool.get(&outpoint).unwrap();
        assert_eq!(utxo.amount, 40_000);
        assert_eq!(
            utxo.origin,
            UtxoOrigin::UnapprovedDeposit {
                requested_at,
                requested_amount: 50_000,
            }
        );
        assert_eq!(auditor.utxo_pool.value(), 0);
    }

    #[tokio::test]
    async fn a_sui_approval_of_a_request_bitcoin_did_not_back_is_unbacked() {
        let mut auditor = auditor_with_pool().await;
        let (request, sui) = deposit_request_and_approval(50_000);
        let request_id = request.request_id;
        auditor.ingest_batch(vec![
            MonitorEvent::DepositRequested(request),
            MonitorEvent::DepositApproved(sui.clone()),
        ]);

        // The output pays another script.
        let findings = auditor
            .pending_deposits
            .get_mut(&request_id)
            .unwrap()
            .record_lookup(
                &Timing::for_tests(),
                0,
                Some(&crate::test_utils::confirmation(50_000, p2wpkh(0x55))),
            );

        assert!(matches!(
            &findings[..],
            [MonitorFinding::DepositUnbacked { sui: unbacked, .. }] if *unbacked == sui
        ));
        assert!(auditor.gc_and_update_pool().is_empty());
        assert!(auditor.utxo_pool.is_empty());
    }

    /// A complete withdrawal `txid(fill)` for `wid_seed`, spending `inputs`,
    /// with one user payout and one change output at vout 1.
    pub fn complete_withdrawal(
        wid_seed: u8,
        fill: u8,
        inputs: Vec<OutPoint>,
        timing: &Timing,
    ) -> WithdrawalStateMachine {
        let approval = MonitorWithdrawalEvent {
            event_type: WithdrawalEventType::E1HashiApproved,
            wid: WithdrawalID::new([wid_seed; 32]),
            timestamp_secs: 1_000,
            btc_txid: txid(fill),
            tx: withdrawal_tx(vec![0x55; 20]),
        };
        let confirmation = BtcConfirmation {
            block_time: 1_120,
            confirmed_time: 1_180,
            inputs,
            outputs: vec![
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: p2wpkh(0x53),
                },
                TxOut {
                    value: Amount::from_sat(19_000),
                    script_pubkey: p2wpkh(0x55),
                },
            ],
        };
        WithdrawalStateMachine::complete_for_tests(approval, confirmation, timing)
    }

    /// An auditor over an in-memory store, with both cursors two hours past
    /// `hashi_approval`.
    pub fn auditor_with(cfg: &Config, metrics: Arc<MonitorMetrics>) -> Auditor {
        let cursor = hashi_approval().timestamp_secs + 7_200;
        Auditor {
            cfg: cfg.clone(),
            pending_withdrawals: HashMap::new(),
            pending_deposits: HashMap::new(),
            utxo_pool: UtxoPool::default(),
            suspect_spends: HashMap::new(),
            unsettled_approvals: HashMap::new(),
            rpc_pollers: RpcPollers::for_tests(cfg, cursor),
            metrics,
            store: SnapshotStore::in_memory(),
            last_successful_pool_check: None,
            started_at: cursor,
            last_snapshot_save: cursor,
            hbtc_supply_above_pool_since: None,
            last_hbtc_supply_read: cursor,
            last_deposit_approval: None,
            pause_task: None,
            acknowledged: BTreeSet::new(),
            ignored_types: BTreeSet::new(),
            unknown_types: BTreeSet::new(),
            listed_upgrades: BTreeSet::new(),
            executed_upgrades: BTreeMap::new(),
            upgrades_without_proposal: BTreeMap::new(),
            enabling_proposals: BTreeSet::new(),
            version_reads: VersionReads::default(),
            shown_findings: BTreeSet::new(),
            suppression_save_due: false,
        }
    }

    /// A guardian clock skew and a stale snapshot, reported in `mode`.
    /// Returns the kinds that set the finding metric.
    fn alerted_kinds(mode: AlertMode) -> Vec<&'static str> {
        let mut cfg = Config::for_tests();
        cfg.alert_mode = mode;
        let metrics = Arc::new(MonitorMetrics::new());
        let mut auditor = auditor_with(&cfg, metrics.clone());
        let skew = MonitorFinding::GuardianClockSkew {
            session_id: SessionID::from("session"),
            object_key: "log".to_string(),
            logged_at_ms: 0,
            stored_at_ms: 60_000,
        };
        let stale = MonitorFinding::SnapshotStale {
            last_saved: 0,
            limit_secs: 3_600,
        };
        auditor.report_findings("test", &[skew, stale]);

        let rendered = metrics.render();
        ["GuardianClockSkew", "SnapshotStale"]
            .into_iter()
            .filter(|kind| rendered.contains(&format!("kind=\"{kind}\"")))
            .collect()
    }

    #[tokio::test]
    async fn only_essential_findings_alert_in_essential_mode() {
        assert_eq!(
            alerted_kinds(AlertMode::Strict),
            vec!["GuardianClockSkew", "SnapshotStale"]
        );
        assert_eq!(alerted_kinds(AlertMode::Essential), vec!["SnapshotStale"]);
    }

    #[test]
    fn a_late_deposit_is_essential_and_a_stall_is_not() {
        let sui = approval_of(&deposit_request(), 200);
        let stalled = MonitorFinding::DepositApprovalStalled {
            outpoints: vec![sui.deposit_id.into()],
            last_approval: None,
        };
        let late = MonitorFinding::DepositLate {
            sui: sui.clone(),
            deadline: 300,
            block_time: 400,
        };

        assert_eq!(late.tier(), Tier::Essential);
        assert_eq!(stalled.tier(), Tier::Warning);
        assert_eq!(
            MonitorFinding::DepositUnbacked {
                sui,
                reason: crate::findings::DepositUnbackedReason::NotFound
            }
            .tier(),
            Tier::Essential
        );
    }

    #[tokio::test]
    async fn a_restart_resumes_the_open_flows_and_the_pool() {
        let cfg = Config::for_tests();
        let mut auditor = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        let deposit = BtcConfirmedDeposit {
            deposit_id: DepositId::new(txid(1), 0),
            amount: 1_000,
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            block_time: 1_700_000_000,
        };
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&unapproved(deposit))
                .is_empty()
        );
        // An approval the guardian never signed: its E2 is overdue.
        auditor.ingest_batch(vec![MonitorEvent::Withdrawal(hashi_approval())]);
        auditor.save_snapshot().await;
        let missing = auditor.detect_timing_violations();
        assert!(matches!(
            missing[..],
            [MonitorFinding::WithdrawalStuck {
                event_type: WithdrawalEventType::E2GuardianApproved,
                timing: EventTiming::Missing { .. },
                ..
            }]
        ));

        let snapshot = auditor.store.load().await.unwrap().unwrap();
        assert_eq!(snapshot.pool, *auditor.utxo_pool());
        let mut resumed = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        resumed.restore(snapshot.state);

        assert_eq!(resumed.detect_timing_violations(), missing);
    }

    #[tokio::test]
    async fn a_snapshot_not_saved_within_its_limit_is_stale() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.last_snapshot_save = 1_000;

        assert_eq!(auditor.stale_snapshot(1_000 + SNAPSHOT_STALE_LIMIT), None);
        assert_eq!(
            auditor.stale_snapshot(1_000 + SNAPSHOT_STALE_LIMIT + 1),
            Some(MonitorFinding::SnapshotStale {
                last_saved: 1_000,
                limit_secs: SNAPSHOT_STALE_LIMIT,
            })
        );
    }

    #[tokio::test]
    async fn a_snapshot_is_saved_only_after_the_save_interval() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.last_snapshot_save = now_timestamp_secs();
        auditor.save_snapshot_if_due().await;
        assert!(auditor.store.load().await.unwrap().is_none());

        auditor.last_snapshot_save = now_timestamp_secs() - SNAPSHOT_SAVE_INTERVAL;
        auditor.save_snapshot_if_due().await;
        assert!(auditor.store.load().await.unwrap().is_some());
    }

    #[tokio::test]
    async fn only_this_deployments_snapshot_is_resumed() {
        let cfg = Config::for_tests();
        let auditor = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        let ours = Snapshot::new(&cfg, auditor.state(), UtxoPool::default());

        assert_eq!(this_deployments(&cfg, None).unwrap(), None);

        let mut other = ours.clone();
        other.package_id = format!("0x{}", "22".repeat(32));
        let error = this_deployments(&cfg, Some(other)).unwrap_err();
        assert!(error.to_string().contains("another deployment"), "{error}");

        assert_eq!(
            this_deployments(&cfg, Some(ours.clone())).unwrap(),
            Some(ours)
        );
    }
}
