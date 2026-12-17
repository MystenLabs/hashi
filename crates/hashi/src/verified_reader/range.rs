// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Arc;
use std::sync::Weak;

use fastcrypto::hash::Blake2b256;
use fastcrypto::hash::HashFunction;
use parking_lot::Mutex;
use parking_lot::RwLock;
use sui_crypto::bls12381::ValidatorCommitteeSignatureVerifier;
use sui_sdk_types::ValidatorCommittee;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::db::Database;
use crate::metrics::Metrics;

const TOTAL_VOTING_POWER: u64 = 10_000;
const COMMITTEE_CACHE_VERSION: u8 = 1;

pub struct CommitteeRange {
    committees: RwLock<BTreeMap<u64, Arc<ValidatorCommitteeSignatureVerifier>>>,
    clock: Mutex<ClockState>,
    changed: watch::Sender<()>,
    store: Option<Store>,
    metrics: Option<Arc<Metrics>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockState {
    Starting,
    Running(ClockEpoch),
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockEpoch {
    pub epoch: u64,
    pub since: Instant,
}

struct Store {
    db: Weak<Database>,
    cache_id: [u8; 32],
}

impl CommitteeRange {
    pub fn new(anchor: ValidatorCommittee) -> anyhow::Result<Self> {
        Self::build(anchor, BTreeMap::new(), None)
    }

    pub fn persisted(
        anchor: ValidatorCommittee,
        chain_id: &str,
        db: Arc<Database>,
    ) -> anyhow::Result<Self> {
        let id = Blake2b256::digest(bcs::to_bytes(&(
            COMMITTEE_CACHE_VERSION,
            chain_id,
            &anchor,
        ))?)
        .digest;
        let store = Store {
            db: Arc::downgrade(&db),
            cache_id: id,
        };
        let stored = store.load(&db, anchor.epoch);
        Self::build(anchor, stored, Some(store))
    }

    fn build(
        anchor: ValidatorCommittee,
        stored: BTreeMap<u64, Arc<ValidatorCommitteeSignatureVerifier>>,
        store: Option<Store>,
    ) -> anyhow::Result<Self> {
        check_anchor(&anchor)?;
        let anchor_epoch = anchor.epoch;
        let anchor = committee_verifier(anchor)?;
        let committees = match stored.keys().next_back().copied() {
            Some(newest) => {
                tracing::info!(
                    newest,
                    anchor = anchor_epoch,
                    "Resuming Sui checkpoint verification from stored committees"
                );
                let mut stored = stored;
                if newest == anchor_epoch.saturating_add(1) {
                    stored.insert(anchor_epoch, Arc::new(anchor));
                }
                stored
            }
            None => BTreeMap::from([(anchor_epoch, Arc::new(anchor))]),
        };
        Ok(Self {
            committees: RwLock::new(committees),
            clock: Mutex::new(ClockState::Starting),
            changed: watch::Sender::new(()),
            store,
            metrics: None,
        })
    }

    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn newest_epoch(&self) -> u64 {
        self.committees
            .read()
            .last_key_value()
            .map_or(0, |(epoch, _)| *epoch)
    }

    pub fn get(&self, epoch: u64) -> Option<Arc<ValidatorCommitteeSignatureVerifier>> {
        self.committees.read().get(&epoch).cloned()
    }

    pub fn committee(&self, epoch: u64) -> Option<ValidatorCommittee> {
        self.get(epoch).map(|verifier| verifier.committee().clone())
    }

    pub fn clock_epoch(&self) -> Option<ClockEpoch> {
        match *self.clock.lock() {
            ClockState::Running(clock) => Some(clock),
            ClockState::Starting | ClockState::Stopped => None,
        }
    }

    pub(super) fn clock_state(&self) -> ClockState {
        *self.clock.lock()
    }

    pub(super) fn clear_clock(&self) {
        *self.clock.lock() = ClockState::Stopped;
        self.changed.send_replace(());
    }

    pub(super) fn advance_clock(&self, epoch: u64) {
        let mut clock = self.clock.lock();
        if !matches!(*clock, ClockState::Running(running) if running.epoch == epoch) {
            *clock = ClockState::Running(ClockEpoch {
                epoch,
                since: Instant::now(),
            });
            drop(clock);
            self.changed.send_replace(());
        }
    }

    pub(super) async fn wait_until(&self, ready: impl Fn(&Self) -> bool) {
        let mut changed = self.changed.subscribe();
        while !ready(self) {
            if changed.changed().await.is_err() {
                return;
            }
        }
    }

    pub(super) fn insert(&self, verifier: ValidatorCommitteeSignatureVerifier) {
        let added = match self.committees.write().entry(verifier.committee().epoch) {
            Entry::Occupied(_) => None,
            Entry::Vacant(slot) => Some(slot.insert(Arc::new(verifier)).clone()),
        };
        if added.is_some() {
            if let Some(metrics) = &self.metrics {
                metrics
                    .sui_verified_committee_epoch
                    .set(self.newest_epoch() as i64);
            }
            self.changed.send_replace(());
        }
        if let (Some(added), Some(store)) = (added, &self.store)
            && let Some(db) = store.db.upgrade()
            && let Err(error) = db.store_sui_committee(&store.cache_id, added.committee())
        {
            tracing::warn!(
                epoch = added.committee().epoch,
                "Not storing a verified Sui committee: {error}"
            );
        }
    }

    pub(super) fn retain_from(&self, floor: u64) {
        let pruned = {
            let mut committees = self.committees.write();
            let held = committees.len();
            committees.retain(|epoch, _| *epoch >= floor);
            committees.len() < held
        };
        if pruned
            && let Some(store) = &self.store
            && let Some(db) = store.db.upgrade()
            && let Err(error) = db.retain_sui_committees(&store.cache_id, floor)
        {
            tracing::warn!(floor, "Not pruning stored Sui committees: {error}");
        }
    }
}

impl Store {
    fn load(
        &self,
        db: &Database,
        anchor_epoch: u64,
    ) -> BTreeMap<u64, Arc<ValidatorCommitteeSignatureVerifier>> {
        match db.retain_sui_committees(&self.cache_id, 0) {
            Ok(0) => {}
            Ok(dropped) => tracing::info!(
                dropped,
                "Dropped Sui committees stored for another chain, anchor or cache version"
            ),
            Err(error) => {
                tracing::warn!("Not dropping stale stored Sui committees: {error}")
            }
        }
        let stored = db
            .list_sui_committees(&self.cache_id)
            .unwrap_or_else(|error| {
                tracing::warn!("Not resuming from stored Sui committees: {error}");
                vec![]
            });
        stored
            .into_iter()
            .filter(|committee| committee.epoch > anchor_epoch)
            .filter_map(|committee| {
                let epoch = committee.epoch;
                committee_verifier(committee)
                    .inspect_err(|error| {
                        tracing::warn!(epoch, "Skipping a stored Sui committee: {error:#}")
                    })
                    .ok()
                    .map(|verifier| (epoch, Arc::new(verifier)))
            })
            .collect()
    }
}

fn check_anchor(anchor: &ValidatorCommittee) -> anyhow::Result<()> {
    let stake: u128 = anchor
        .members
        .iter()
        .map(|member| u128::from(member.stake))
        .sum();
    anyhow::ensure!(
        stake == u128::from(TOTAL_VOTING_POWER),
        "the epoch {} anchor committee has {stake} voting power, not Sui's {TOTAL_VOTING_POWER}",
        anchor.epoch
    );
    anyhow::ensure!(
        anchor
            .members
            .windows(2)
            .all(|pair| pair[0].public_key < pair[1].public_key),
        "the epoch {} anchor committee doesn't list distinct keys in ascending order",
        anchor.epoch
    );
    Ok(())
}

pub(super) fn committee_verifier(
    committee: ValidatorCommittee,
) -> anyhow::Result<ValidatorCommitteeSignatureVerifier> {
    let stake = committee
        .members
        .iter()
        .try_fold(0u64, |total, member| total.checked_add(member.stake));
    anyhow::ensure!(
        stake.is_some_and(|stake| stake > 0),
        "epoch {}'s committee has no stake, or more than a u64 holds",
        committee.epoch
    );
    Ok(ValidatorCommitteeSignatureVerifier::new(committee)?)
}

#[cfg(test)]
mod tests {
    use sui_crypto::bls12381::Bls12381PrivateKey;

    use super::super::Checked;
    use super::super::CheckpointVerifier;
    use super::super::test_support::Source;
    use super::super::test_support::committee;
    use super::super::test_support::key;
    use super::super::test_support::signed;
    use super::super::test_support::summary_bcs;
    use super::*;

    fn database() -> (tempfile::TempDir, Arc<Database>) {
        let dir = tempfile::Builder::new().tempdir().unwrap();
        let db = Arc::new(Database::open(dir.path()).unwrap());
        (dir, db)
    }

    fn persisted(
        anchor: &Bls12381PrivateKey,
        chain: &str,
        db: &Arc<Database>,
    ) -> Arc<CommitteeRange> {
        Arc::new(CommitteeRange::persisted(committee(5, anchor), chain, Arc::clone(db)).unwrap())
    }

    async fn end_epoch(
        range: &Arc<CommitteeRange>,
        epoch: u64,
        signer: &Bls12381PrivateKey,
        next: &Bls12381PrivateKey,
    ) {
        let checked = CheckpointVerifier::<Source>::with_range(Arc::clone(range), vec![])
            .check(&signed(
                summary_bcs(epoch, epoch * 100, Some(committee(epoch + 1, next))),
                epoch,
                signer,
            ))
            .await;
        assert!(matches!(checked, Ok(Checked::Advanced(_))), "{checked:?}");
    }

    #[tokio::test]
    async fn a_restart_resumes_from_the_committees_it_stored() {
        let (_dir, db) = database();
        let keys = [key(1), key(2), key(3)];
        let range = persisted(&keys[0], "chain", &db);
        end_epoch(&range, 5, &keys[0], &keys[1]).await;
        end_epoch(&range, 6, &keys[1], &keys[2]).await;
        drop(range);

        let resumed = persisted(&keys[0], "chain", &db);
        assert!(resumed.get(5).is_none());
        let checked = CheckpointVerifier::<Source>::with_range(Arc::clone(&resumed), vec![])
            .check(&signed(summary_bcs(7, 750, None), 7, &keys[2]))
            .await;

        assert_eq!(resumed.newest_epoch(), 7);
        assert!(
            matches!(checked, Ok(Checked::Advanced(header)) if header.epoch == 7),
            "{checked:?}"
        );
    }

    #[tokio::test]
    async fn a_restart_one_epoch_past_the_anchor_still_verifies_the_anchors_last_checkpoint() {
        let (_dir, db) = database();
        let (anchor, next) = (key(1), key(2));
        let range = persisted(&anchor, "chain", &db);
        end_epoch(&range, 5, &anchor, &next).await;
        drop(range);

        let resumed = persisted(&anchor, "chain", &db);
        let checked = CheckpointVerifier::<Source>::with_range(Arc::clone(&resumed), vec![])
            .check(&signed(
                summary_bcs(5, 500, Some(committee(6, &next))),
                5,
                &anchor,
            ))
            .await;

        assert!(
            matches!(checked, Ok(Checked::Advanced(header)) if header.epoch == 5),
            "{checked:?}"
        );
    }

    #[tokio::test]
    async fn another_chain_drops_the_stored_committees() {
        let (_dir, db) = database();
        let (signer, next) = (key(1), key(2));
        let range = persisted(&signer, "chain", &db);
        end_epoch(&range, 5, &signer, &next).await;
        drop(range);

        let elsewhere = persisted(&signer, "another chain", &db);
        let back = persisted(&signer, "chain", &db);

        assert_eq!(elsewhere.newest_epoch(), 5);
        assert_eq!(back.newest_epoch(), 5);
    }

    #[tokio::test]
    async fn the_stored_range_follows_the_clock() {
        let (_dir, db) = database();
        let keys = [key(1), key(2), key(3), key(4), key(5)];
        let range = persisted(&keys[0], "chain", &db);
        for (epoch, signer) in (5..9).zip(keys.windows(2)) {
            end_epoch(&range, epoch, &signer[0], &signer[1]).await;
        }
        drop(range);

        let resumed = persisted(&keys[0], "chain", &db);

        assert_eq!(
            (6..=9)
                .map(|epoch| resumed.get(epoch).is_some())
                .collect::<Vec<_>>(),
            [false, true, true, true]
        );
    }
}
