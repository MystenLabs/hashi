// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::Instrument;

use super::VerificationMode;
use super::range::ClockEpoch;
use super::range::CommitteeRange;
use super::ratchet::SummarySource;
use super::ratchet::verify_next_epoch;
use crate::metrics::Metrics;

const FETCH_RETRY: Duration = Duration::from_secs(30);
const FETCH_DEADLINE: Duration = Duration::from_secs(60);
const BOUNDARY_LAG: Duration = Duration::from_secs(120);
const LOG_EVERY: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EpochRead {
    WindowStart,
    NextReconfigEpoch,
    ValidatorTx,
}

impl EpochRead {
    fn label(self) -> &'static str {
        match self {
            Self::WindowStart => "window_start",
            Self::NextReconfigEpoch => "next_reconfig_epoch",
            Self::ValidatorTx => "validator_tx",
        }
    }
}

pub struct VerifiedEpochs<S = sui_rpc::Client> {
    range: Arc<CommitteeRange>,
    mode: VerificationMode,
    metrics: Option<Arc<Metrics>>,
    on_demand: Mutex<OnDemand<S>>,
    logged: parking_lot::Mutex<HashMap<&'static str, Instant>>,
}

struct OnDemand<S> {
    sources: Vec<S>,
    failed: Option<(u64, Instant)>,
}

impl<S: SummarySource + 'static> VerifiedEpochs<S> {
    pub fn new(
        range: Arc<CommitteeRange>,
        mode: VerificationMode,
        sources: Vec<S>,
        metrics: Option<Arc<Metrics>>,
    ) -> Self {
        Self {
            range,
            mode,
            metrics,
            on_demand: Mutex::new(OnDemand {
                sources,
                failed: None,
            }),
            logged: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    pub async fn window_start(self: &Arc<Self>, start: u64, described: String) -> Result<(), u64> {
        if start <= self.range.newest_epoch() {
            return Ok(());
        }
        let deadline = Instant::now() + BOUNDARY_LAG;
        match self.mode {
            VerificationMode::Enforce => {
                if self.covers(start).await {
                    return Ok(());
                }
                self.count_late_window();
                let this = Arc::clone(self);
                tokio::spawn(
                    async move { this.settle_window(start, deadline, &described).await }
                        .in_current_span(),
                );
                Err(self.range.newest_epoch())
            }
            VerificationMode::Shadow => {
                if self.range.clock_epoch().is_some() {
                    let this = Arc::clone(self);
                    tokio::spawn(
                        async move {
                            if !this.covers(start).await {
                                this.count_late_window();
                                this.settle_window(start, deadline, &described).await;
                            }
                        }
                        .in_current_span(),
                    );
                }
                Ok(())
            }
        }
    }

    pub fn epoch(self: &Arc<Self>, read: EpochRead, endpoint: u64) -> anyhow::Result<u64> {
        let clock = self.range.clock_epoch();
        if let Some(clock) = clock
            && !(clock.epoch..=self.range.newest_epoch()).contains(&endpoint)
        {
            let this = Arc::clone(self);
            tokio::spawn(
                async move { this.compare(read, endpoint, clock).await }.in_current_span(),
            );
        }
        match self.mode {
            VerificationMode::Shadow => Ok(endpoint),
            VerificationMode::Enforce => clock
                .map(|clock| clock.epoch)
                .context("no verified Sui epoch yet"),
        }
    }

    async fn compare(&self, read: EpochRead, endpoint: u64, clock: ClockEpoch) {
        if !self.agrees(endpoint, clock).await {
            let reader = self.range.newest_epoch();
            self.disagreed(read, || {
                format!(
                    "the endpoint says epoch {endpoint}; verified checkpoints are in epoch {} and \
                     committees reach epoch {reader}",
                    clock.epoch
                )
            });
        }
    }

    async fn agrees(&self, endpoint: u64, clock: ClockEpoch) -> bool {
        if endpoint.saturating_add(1) == clock.epoch {
            return clock.since.elapsed() < BOUNDARY_LAG;
        }
        endpoint >= clock.epoch && self.settles(endpoint, Instant::now() + BOUNDARY_LAG).await
    }

    async fn covers(&self, start: u64) -> bool {
        let held = self.range.newest_epoch();
        if start == held.saturating_add(1) {
            self.fetch_next(held).await;
        }
        start <= self.range.newest_epoch()
    }

    async fn settle_window(&self, start: u64, deadline: Instant, described: &str) {
        if !self.settles(start, deadline).await {
            self.late(start, self.range.newest_epoch(), described);
        }
    }

    async fn settles(&self, epoch: u64, deadline: Instant) -> bool {
        loop {
            let held = self.range.newest_epoch();
            if epoch <= held || self.range.clock_epoch().is_none() {
                return true;
            }
            if epoch > held.saturating_add(1) || Instant::now() >= deadline {
                return false;
            }
            self.fetch_next(held).await;
            if epoch <= self.range.newest_epoch() {
                return true;
            }
            tokio::time::sleep_until(deadline.min(Instant::now() + FETCH_RETRY)).await;
        }
    }

    fn count_late_window(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.sui_late_window_starts_total.inc();
        }
    }

    fn late(&self, start: u64, epoch: u64, described: &str) {
        self.disagreed(EpochRead::WindowStart, || {
            format!(
                "{described} has a window starting at epoch {start}, after the newest committee's \
                 epoch {epoch}"
            )
        });
    }

    async fn fetch_next(&self, ended: u64) {
        let mut on_demand = self.on_demand.lock().await;
        if self.range.newest_epoch() != ended
            || on_demand
                .failed
                .is_some_and(|(epoch, at)| epoch == ended && at.elapsed() < FETCH_RETRY)
        {
            return;
        }
        let OnDemand { sources, failed } = &mut *on_demand;
        let fetched = tokio::time::timeout(
            FETCH_DEADLINE,
            verify_next_epoch(sources, &self.range, ended),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("no answer in {FETCH_DEADLINE:?}")));
        if let Some(metrics) = &self.metrics {
            metrics
                .sui_next_epoch_fetches_total
                .with_label_values(&[if fetched.is_ok() {
                    "verified"
                } else {
                    "failed"
                }])
                .inc();
        }
        match fetched {
            Ok(epoch) => {
                *failed = None;
                tracing::info!(epoch, "Verified the next Sui epoch's committee on demand");
            }
            Err(error) => {
                *failed = Some((ended, Instant::now()));
                self.warn_at_most_every("fetch", || {
                    format!(
                        "No verified committee for the Sui epoch after {ended}: {error:#}. Further \
                         failed fetches are logged at most every {} minutes",
                        LOG_EVERY.as_secs() / 60
                    )
                });
            }
        }
    }

    fn disagreed(&self, read: EpochRead, detail: impl FnOnce() -> String) {
        if let Some(metrics) = &self.metrics {
            metrics
                .sui_verified_epoch_disagreements_total
                .with_label_values(&[read.label()])
                .inc();
        }
        self.warn_at_most_every(read.label(), || {
            format!(
                "Sui epoch not supported by verified checkpoints: {}. Further {} disagreements \
                 are logged at most every {} minutes",
                detail(),
                read.label(),
                LOG_EVERY.as_secs() / 60
            )
        });
    }

    fn warn_at_most_every(&self, key: &'static str, message: impl FnOnce() -> String) {
        let mut logged = self.logged.lock();
        if logged.get(key).is_none_or(|at| at.elapsed() >= LOG_EVERY) {
            logged.insert(key, Instant::now());
            tracing::warn!("{}", message());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::CheckpointVerifier;
    use super::super::range::committee_verifier;
    use super::super::test_support::Source;
    use super::super::test_support::committee;
    use super::super::test_support::key;
    use super::super::test_support::signed;
    use super::super::test_support::summary_bcs;
    use super::*;

    fn epochs(
        mode: VerificationMode,
        sources: Vec<Source>,
    ) -> (
        Arc<CommitteeRange>,
        Arc<VerifiedEpochs<Source>>,
        Arc<Metrics>,
    ) {
        let range = Arc::new(CommitteeRange::new(committee(5, &key(1))).unwrap());
        range.advance_clock(5);
        let metrics = Arc::new(Metrics::new(&prometheus::Registry::new()));
        let epochs = Arc::new(VerifiedEpochs::new(
            Arc::clone(&range),
            mode,
            sources,
            Some(Arc::clone(&metrics)),
        ));
        (range, epochs, metrics)
    }

    fn ending_epoch_5() -> Source {
        Source {
            last_checkpoints: BTreeMap::from([(5, 100)]),
            summaries: BTreeMap::from([(
                100,
                signed(summary_bcs(5, 100, Some(committee(6, &key(2)))), 5, &key(1)),
            )]),
            ..Source::default()
        }
    }

    fn disagreements(metrics: &Metrics, read: EpochRead) -> u64 {
        metrics
            .sui_verified_epoch_disagreements_total
            .with_label_values(&[read.label()])
            .get()
    }

    async fn let_spawned_tasks_run() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn a_window_at_the_next_epoch_verifies_its_committee_without_moving_the_clock() {
        let (range, epochs, metrics) = epochs(VerificationMode::Enforce, vec![ending_epoch_5()]);

        assert_eq!(epochs.window_start(6, "a transaction".into()).await, Ok(()));
        assert_eq!(epochs.window_start(8, "a transaction".into()).await, Err(6));
        let_spawned_tasks_run().await;
        assert_eq!(range.clock_epoch().map(|clock| clock.epoch), Some(5));
        assert_eq!(range.newest_epoch(), 6);
        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 1);
        assert_eq!(metrics.sui_late_window_starts_total.get(), 1);
    }

    #[tokio::test]
    async fn shadow_mode_counts_without_refusing_or_replacing_the_endpoints_epoch() {
        let (_, epochs, metrics) = epochs(VerificationMode::Shadow, vec![]);

        assert_eq!(epochs.window_start(9, "a transaction".into()).await, Ok(()));
        assert_eq!(epochs.epoch(EpochRead::ValidatorTx, 9).unwrap(), 9);
        let_spawned_tasks_run().await;

        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 1);
        assert_eq!(disagreements(&metrics, EpochRead::ValidatorTx), 1);
    }

    #[tokio::test]
    async fn enforcing_reads_take_the_verified_clock_epoch() {
        let (_, epochs, metrics) = epochs(VerificationMode::Enforce, vec![]);

        assert_eq!(epochs.epoch(EpochRead::NextReconfigEpoch, 9).unwrap(), 5);
        let_spawned_tasks_run().await;
        assert_eq!(disagreements(&metrics, EpochRead::NextReconfigEpoch), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_next_epoch_verified_within_a_boundarys_lag_is_not_counted() {
        let (range, epochs, metrics) = epochs(VerificationMode::Shadow, vec![]);

        assert_eq!(epochs.window_start(6, "a transaction".into()).await, Ok(()));
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(metrics.sui_late_window_starts_total.get(), 1);
        range.insert(committee_verifier(committee(6, &key(2))).unwrap());
        tokio::time::sleep(BOUNDARY_LAG).await;
        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 0);

        assert_eq!(epochs.window_start(7, "a transaction".into()).await, Ok(()));
        tokio::time::sleep(BOUNDARY_LAG * 2).await;
        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn an_enforced_refusal_within_a_boundarys_lag_is_not_counted() {
        let (range, epochs, metrics) = epochs(VerificationMode::Enforce, vec![]);

        assert_eq!(epochs.window_start(6, "a transaction".into()).await, Err(5));
        assert_eq!(metrics.sui_late_window_starts_total.get(), 1);
        tokio::time::sleep(Duration::from_secs(10)).await;
        range.insert(committee_verifier(committee(6, &key(2))).unwrap());
        tokio::time::sleep(BOUNDARY_LAG).await;

        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_endpoint_one_epoch_behind_agrees_only_within_a_boundarys_lag() {
        let (range, epochs, _) = epochs(VerificationMode::Enforce, vec![]);
        let clock = range.clock_epoch().unwrap();

        assert!(epochs.agrees(4, clock).await);
        assert!(epochs.agrees(5, clock).await);
        assert!(!epochs.agrees(7, clock).await);
        assert!(!epochs.agrees(6, clock).await);
        tokio::time::sleep(BOUNDARY_LAG).await;
        assert!(!epochs.agrees(4, clock).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_settling_count_ends_when_the_verifier_stops() {
        let (range, epochs, metrics) = epochs(VerificationMode::Shadow, vec![]);
        let verifier = CheckpointVerifier::<Source>::with_range(Arc::clone(&range), vec![]);

        assert_eq!(epochs.window_start(6, "a transaction".into()).await, Ok(()));
        tokio::time::sleep(Duration::from_secs(10)).await;
        drop(verifier);
        tokio::time::sleep(BOUNDARY_LAG * 2).await;

        assert_eq!(metrics.sui_late_window_starts_total.get(), 1);
        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 0);
    }

    #[tokio::test]
    async fn a_stopped_verifier_stops_the_shadow_counts() {
        let (range, epochs, metrics) = epochs(VerificationMode::Shadow, vec![]);
        drop(CheckpointVerifier::<Source>::with_range(
            Arc::clone(&range),
            vec![],
        ));

        assert_eq!(epochs.window_start(9, "a transaction".into()).await, Ok(()));
        assert_eq!(epochs.epoch(EpochRead::ValidatorTx, 9).unwrap(), 9);
        let_spawned_tasks_run().await;

        assert_eq!(range.clock_epoch(), None);
        assert_eq!(disagreements(&metrics, EpochRead::WindowStart), 0);
        assert_eq!(disagreements(&metrics, EpochRead::ValidatorTx), 0);
    }
}
