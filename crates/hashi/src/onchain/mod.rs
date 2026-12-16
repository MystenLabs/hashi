// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use fastcrypto::bls12381::min_pk::BLS12381PublicKey;
use fastcrypto::serde_helpers::ToFromByteArray;
use futures::TryStreamExt;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::RwLock;
use std::sync::RwLockReadGuard;
use std::sync::RwLockWriteGuard;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use sui_futures::service::Service;
use sui_rpc::Client;
use sui_rpc::client::ResponseExt;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::BatchGetObjectsRequest;
use sui_rpc::proto::sui::rpc::v2::Bcs;
use sui_rpc::proto::sui::rpc::v2::Checkpoint;
use sui_rpc::proto::sui::rpc::v2::DynamicField;
use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
use sui_rpc::proto::sui::rpc::v2::ListDynamicFieldsRequest;
use sui_rpc::proto::sui::rpc::v2::ListPackageVersionsRequest;
use sui_rpc::proto::sui::rpc::v2::Object;
use sui_rpc::proto::sui::rpc::v2::SubscribeCheckpointsRequest;
use sui_rpc::proto::sui::rpc::v2::get_object_result;
use sui_sdk_types::Address;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;
use sui_sdk_types::TypeTag;
use sui_sdk_types::bcs::ToBcs;
use tap::Pipe;
use tokio::sync::broadcast;
use tokio::sync::watch;

use crate::config::HashiIds;
use crate::verified_reader::VerificationMode;
use fastcrypto_threshold::threshold_schnorr::G as HashiMasterG;
use hashi_types::committee::CommitteeMember;
use hashi_types::committee::RuntimeCommittee;
use hashi_types::committee::SignedMessage;
use hashi_types::guardian::CommitteeTransitionRequest;
use hashi_types::move_types;

const BROADCAST_CHANNEL_CAPACITY: usize = 100;

/// Bounded so a huge queue isn't returned as one oversized page that overflows
/// the gRPC decode limit.
const SCRAPE_PAGE_SIZE: u32 = 1000;

const SCRAPE_PAGE_RETRIES: u32 = 3;
const SCRAPE_PAGE_MIN_BACKOFF: Duration = Duration::from_millis(250);
const SCRAPE_PAGE_RETRY_WINDOW: Duration = Duration::from_secs(10);

/// The server's `BatchGetObjects` limit.
const TOB_READ_CHUNK: u32 = 1_000;
const TOB_READ_CAP: u32 = 100_000;

const BOOT_SCRAPE_RETRY_WINDOW: Duration = Duration::from_secs(5 * 60);
const BOOT_SCRAPE_MIN_BACKOFF: Duration = Duration::from_secs(1);
const BOOT_SCRAPE_MAX_BACKOFF: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct InconsistentListing(String);

pub(crate) fn inconsistent_listing(message: String) -> anyhow::Error {
    anyhow::Error::new(InconsistentListing(message))
}

pub fn is_inconsistent_listing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<InconsistentListing>().is_some()
}

/// How much of the on-chain state a scrape loads. The Bitcoin collections are
/// paged `SCRAPE_PAGE_SIZE` at a time and dominate the cost — a 70k-entry
/// withdrawal queue is ~70 extra round-trips, enough to draw a 429.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrapeScope {
    Full,
    /// `Full` minus the Bitcoin collections, which are left `None`.
    GovernanceOnly,
}

#[derive(Clone, Copy, Debug)]
enum ScrapeFor {
    Mirror,
    Reader(ScrapeScope),
}

struct MirrorStart {
    seed: route::MirrorSeed,
    asks: tokio::sync::mpsc::Receiver<tob_fetch::TobAsk>,
}

mod apply;
mod mirror;
mod route;
mod spent_utxos;
mod tob_fetch;
pub mod types;
pub mod version;
mod versioned_decode;
mod watcher;

pub use watcher::ClockVerification;

fn parse_encryption_public_key(bytes: &[u8]) -> Option<crate::mpc::EncryptionGroupElement> {
    let array: [u8; 32] = bytes.try_into().ok()?;
    crate::mpc::EncryptionGroupElement::from_byte_array(&array).ok()
}

/// Why a node must not initiate autonomous on-chain mutations right now.
#[derive(Debug, Clone, Copy)]
pub enum HaltReason {
    /// The bridge is governance-paused (`config.paused()`).
    Paused,
    /// This binary supports no live on-chain package version — typically the
    /// chain has upgraded past this build. Fields are for diagnostics/logging.
    BinaryUnsupported { supported_max: u64, live_max: u64 },
}

#[derive(Clone)]
pub struct OnchainState(Arc<Inner>);

impl std::fmt::Debug for OnchainState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnchainState").finish_non_exhaustive()
    }
}

//TODO should we just send a HashiEvent here?
#[derive(Clone, Debug)]
pub enum Notification {
    ValidatorInfoUpdated(Address),
    /// Reconfig started, transitioning to the given epoch.
    StartReconfig(u64),
    /// The pending reconfig to the given epoch was torn down by
    /// `abort_reconfig` (by this node, another node, or an operator).
    ReconfigAborted(u64),
    SuiEpochChanged(u64),
}

/// Information about the latest processed checkpoint
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckpointInfo {
    /// The checkpoint height
    pub height: u64,
    /// The checkpoint timestamp in milliseconds since Unix epoch
    pub timestamp_ms: u64,
    /// The Sui epoch this checkpoint belongs to
    pub epoch: u64,
}

struct Inner {
    #[allow(unused)]
    ids: HashiIds,
    client: Client,
    sender: broadcast::Sender<Notification>,
    /// The clock position: the latest checkpoint the unfiltered clock
    /// stream has applied. Drives the leader tick, timestamps, and Sui
    /// epoch-change detection; advances regardless of Hashi activity.
    checkpoint: watch::Sender<CheckpointInfo>,
    /// The state watermark: the checkpoint through which the object
    /// mirror has applied every Hashi transaction. Never reported ahead
    /// of what has been applied; drives `wait_until_checkpoint`.
    /// `None` when no mirror runs, which is not the same as covering
    /// nothing yet — there is no claim to make at all.
    state_watermark: watch::Sender<Option<u64>>,
    scrape_ceiling: ScrapeCeiling,
    state: RwLock<State>,
    tls_private_key: Option<ed25519_dalek::SigningKey>,
    grpc_max_decoding_message_size: Option<usize>,
    metrics: Option<Arc<crate::metrics::Metrics>>,
    deposit_tracker: crate::deposit_tracker::DepositTracker,
    /// Set once after guardian bootstrap; advanced by the watcher.
    /// `LocalLimiter` carries its own `RwLock<LimiterState>`, so we just
    /// need set-once semantics for the slot itself.
    local_limiter: OnceLock<Arc<crate::guardian_limiter::LocalLimiter>>,
    verified_epochs: OnceLock<Arc<crate::verified_reader::VerifiedEpochs>>,
    /// Pinged by the watcher after a mirror re-bootstrap (the replay
    /// failure fallback), so the reconcile loop can re-align the local
    /// limiter immediately — a re-bootstrap can swallow the fully-signed
    /// transitions that advance it.
    guardian_reconcile_notify: Arc<tokio::sync::Notify>,
    sweep_notify: Arc<tokio::sync::Notify>,
    /// `None` on a reader.
    tob_fetch: Option<tob_fetch::TobFetch>,
}

const SCRAPE_CEILING_MARGIN: u64 = 25;

const EXECUTED_CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct ScrapeCeiling(AtomicU64);

impl ScrapeCeiling {
    fn new(ceiling: u64) -> Self {
        Self(AtomicU64::new(ceiling))
    }

    fn closed() -> Self {
        Self::new(u64::MAX)
    }

    fn close(&self) {
        self.0.store(u64::MAX, Ordering::Release);
    }

    fn set(&self, ceiling: u64) {
        self.0.store(ceiling, Ordering::Release);
    }

    fn reached(&self, watermark: impl FnOnce() -> Option<u64>) -> bool {
        let ceiling = self.0.load(Ordering::Acquire);
        watermark()
            .is_none_or(|watermark| watermark >= ceiling.saturating_add(SCRAPE_CEILING_MARGIN))
    }
}

#[derive(Debug)]
pub struct State {
    package_versions: move_types::PackageVersions,
    hashi: types::Hashi,
    withdrawal_signed_at_ms: BTreeMap<Address, u64>,
}

pub use hashi_types::move_types::TobKey;

/// One TOB bucket the leader's GC has selected for on-chain destruction.
/// `KeyGen` covers both the Dkg and KeyRotation buckets of an epoch — the
/// Move entry (`cert_submission::destroy_key_gen_certs`) probes both keys, so
/// the caller never needs to know whether the epoch was genesis or a
/// rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TobPruneTarget {
    KeyGen { epoch: u64 },
    NonceBatch { epoch: u64, batch_index: u32 },
}

impl OnchainState {
    pub async fn new(
        sui_rpc_url: &str,
        ids: HashiIds,
        tls_private_key: Option<ed25519_dalek::SigningKey>,
        grpc_max_decoding_message_size: Option<usize>,
        metrics: Option<Arc<crate::metrics::Metrics>>,
        mut clock_verification: Option<ClockVerification>,
    ) -> Result<(Self, Service)> {
        let (state, start) = retry_boot_scrape(BOOT_SCRAPE_RETRY_WINDOW, || {
            Self::scrape_into_state(
                sui_rpc_url,
                ids,
                ScrapeFor::Mirror,
                tls_private_key.clone(),
                grpc_max_decoding_message_size,
                metrics.clone(),
            )
        })
        .await?;
        let MirrorStart { mut seed, asks } =
            start.context("a mirror scrape must produce a seed")?;
        seed.heights
            .raise_ceiling(executed_checkpoint(&state.client()).await?);
        state.set_scrape_ceiling(seed.heights.ceiling);
        tracing::info!(
            floor = seed.heights.floor,
            ceiling = seed.heights.ceiling,
            objects = seed.index.len(),
            "object mirror bootstrapped from scrape"
        );
        if let Some(ClockVerification {
            mode: VerificationMode::Enforce,
            verifier,
            ..
        }) = clock_verification.as_mut()
        {
            let mut client = state.client();
            let clock_start = verifier
                .start(&mut client, BOOT_SCRAPE_RETRY_WINDOW)
                .await
                .context("no verified Sui checkpoint to start the clock at")?;
            tracing::info!(
                checkpoint = clock_start.sequence_number,
                epoch = clock_start.epoch,
                "The Sui clock starts at a verified checkpoint"
            );
            state.update_latest_checkpoint_info(CheckpointInfo {
                height: clock_start.sequence_number,
                timestamp_ms: clock_start.timestamp_ms,
                epoch: clock_start.epoch,
            });
        }

        if let Some(verification) = &clock_verification {
            let _ = state
                .0
                .verified_epochs
                .set(Arc::clone(&verification.epochs));
        }
        let watcher_state = state.clone();
        // The watcher rebuilds its client on every reconnect, so hand it the URL.
        let sui_rpc_url = sui_rpc_url.to_owned();
        let service = Service::new().spawn_aborting(async move {
            watcher::watcher(
                sui_rpc_url,
                watcher_state,
                seed,
                asks,
                metrics,
                clock_verification,
            )
            .await;
            Ok(())
        });

        Ok((state, service))
    }

    /// One-shot reader: scrapes once and starts no watcher, so the state
    /// never refreshes. Live state needs [`OnchainState::new`]. Readers load
    /// no TOB buckets, even under [`ScrapeScope::Full`]: `tob_certs` fails, and
    /// `tob_bucket_keys` and `presig_seals` panic.
    pub async fn new_reader(
        sui_rpc_url: &str,
        ids: HashiIds,
        grpc_max_decoding_message_size: Option<usize>,
        scope: ScrapeScope,
    ) -> Result<Self> {
        let (state, _) = Self::scrape_into_state(
            sui_rpc_url,
            ids,
            ScrapeFor::Reader(scope),
            None,
            grpc_max_decoding_message_size,
            None,
        )
        .await?;
        Ok(state)
    }

    /// Shared by both constructors; only [`OnchainState::new`] goes on to
    /// start a watcher, and only it needs the seed.
    async fn scrape_into_state(
        sui_rpc_url: &str,
        ids: HashiIds,
        scrape_for: ScrapeFor,
        tls_private_key: Option<ed25519_dalek::SigningKey>,
        grpc_max_decoding_message_size: Option<usize>,
        metrics: Option<Arc<crate::metrics::Metrics>>,
    ) -> Result<(Self, Option<MirrorStart>)> {
        let deposit_tracker = metrics.as_ref().map_or_else(
            crate::deposit_tracker::DepositTracker::new_uninstrumented,
            |metrics| crate::deposit_tracker::DepositTracker::new(metrics.clone()),
        );
        let mut client = crate::sui_rpc_client::new_sui_rpc_client(sui_rpc_url)?;
        // The scrape client reads the full on-chain state (the largest
        // responses), so it needs the decode limit too — not just `committees`.
        if let Some(limit) = grpc_max_decoding_message_size {
            client = client.with_max_decoding_message_size(limit);
        }

        let (mut state, checkpoint, seed) =
            State::scrape(client.clone(), ids, scrape_for, metrics.as_deref()).await?;
        state.hashi.committees.configure_clients(
            tls_private_key.clone(),
            grpc_max_decoding_message_size,
            metrics.clone(),
            None,
        );

        let (sender, _) = broadcast::channel(BROADCAST_CHANNEL_CAPACITY);
        let (checkpoint, _) = watch::channel(checkpoint);
        // No seed means no mirror, so there is no floor to claim.
        let (state_watermark, _) = watch::channel(seed.as_ref().map(|seed| seed.heights.floor));
        let scrape_ceiling = if seed.is_some() {
            ScrapeCeiling::closed()
        } else {
            ScrapeCeiling::new(0)
        };
        let (tob_fetch, start) = match seed {
            Some(seed) => {
                let (fetch, asks) = tob_fetch::TobFetch::new();
                (Some(fetch), Some(MirrorStart { seed, asks }))
            }
            None => (None, None),
        };
        let state = Inner {
            ids,
            client,
            sender,
            checkpoint,
            state_watermark,
            scrape_ceiling,
            state: RwLock::new(state),
            tls_private_key,
            grpc_max_decoding_message_size,
            metrics: metrics.clone(),
            deposit_tracker,
            local_limiter: OnceLock::new(),
            verified_epochs: OnceLock::new(),
            guardian_reconcile_notify: Arc::new(tokio::sync::Notify::new()),
            sweep_notify: Arc::new(tokio::sync::Notify::new()),
            tob_fetch,
        }
        .pipe(Arc::new)
        .pipe(Self);

        state.reconcile_deposit_tracker();
        Ok((state, start))
    }

    fn tob_fetch(&self) -> Option<&tob_fetch::TobFetch> {
        self.0.tob_fetch.as_ref()
    }

    pub(crate) fn tob_fetch_pending(&self, epoch: u64, batch_index: u32) -> bool {
        self.tob_fetch()
            .is_some_and(|fetch| fetch.pending(&tob_fetch::nonce_key(epoch, batch_index)))
    }

    pub(crate) fn ask_tob_missing_batch(&self, epoch: u64, batch_index: u32, avid_ceiling: u32) {
        let Some(fetch) = self.tob_fetch() else {
            return;
        };
        let window = {
            let state = self.state();
            if state.hashi.committees.epoch() != epoch
                || state
                    .hashi
                    .tob
                    .buckets()
                    .contains_key(&tob_fetch::nonce_key(epoch, batch_index))
            {
                return;
            }
            types::tob_window(&state.hashi.config)
        };
        fetch.ask(
            epoch,
            tob_fetch::missing_batch_run(batch_index, window, avid_ceiling),
            tokio::time::Instant::now(),
        );
    }

    /// Ask for the unsealed batches whose bucket the mirror lacks.
    pub(crate) fn ask_tob_unsealed_batches(&self, epoch: u64, batches: &BTreeSet<u32>) {
        let Some(fetch) = self.tob_fetch().filter(|_| !batches.is_empty()) else {
            return;
        };
        let absent = {
            let state = self.state();
            if state.hashi.committees.epoch() != epoch {
                return;
            }
            let buckets = state.hashi.tob.buckets();
            batches
                .iter()
                .copied()
                .filter(|&batch| !buckets.contains_key(&tob_fetch::nonce_key(epoch, batch)))
                .collect::<Vec<_>>()
        };
        let now = tokio::time::Instant::now();
        for batch in absent {
            fetch.ask(epoch, batch..=batch, now);
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Notification> {
        self.0.sender.subscribe()
    }

    pub(crate) fn grpc_max_decoding_message_size(&self) -> Option<usize> {
        self.0.grpc_max_decoding_message_size
    }

    fn notify(&self, notification: Notification) {
        let _ = self.0.sender.send(notification);
    }

    pub fn state(&self) -> RwLockReadGuard<'_, State> {
        self.0.state.read().unwrap()
    }

    pub(crate) fn try_state(&self) -> Option<RwLockReadGuard<'_, State>> {
        self.0.state.try_read().ok()
    }

    /// How this binary's [`crate::constants::SUPPORTED_PACKAGE_VERSIONS`]
    /// relate to the current on-chain enabled+published versions.
    pub fn version_support(&self) -> version::VersionSupport {
        self.state()
            .version_support(crate::constants::SUPPORTED_PACKAGE_VERSIONS)
    }

    /// The on-chain package version this binary should operate at, or `None`
    /// when the chain is ahead of / incompatible with this build.
    pub fn active_package_version(&self) -> Option<u64> {
        self.version_support().active_version()
    }

    /// Resolved from a single read guard: a torn read could pair a version with
    /// an id from a different snapshot, which is the drift this pairing exists
    /// to prevent.
    pub fn active_package(&self) -> Option<(Address, u64)> {
        let state = self.state();
        let version = state
            .version_support(crate::constants::SUPPORTED_PACKAGE_VERSIONS)
            .active_version()?;
        let id = state.package_versions.get(version)?;
        Some((id, version))
    }

    /// Reason autonomous on-chain work must halt (governance pause, or an
    /// unsupported on-chain version), or `None` to proceed. Reads state once so
    /// callers get a single consistent snapshot. Mirrors — and subsumes — the
    /// existing `config.paused()` gate.
    pub fn autonomous_halt_reason(&self) -> Option<HaltReason> {
        let state = self.state();
        if state.hashi().config.paused() {
            return Some(HaltReason::Paused);
        }
        match state.version_support(crate::constants::SUPPORTED_PACKAGE_VERSIONS) {
            version::VersionSupport::Unsupported {
                supported_max,
                live_max,
            } => Some(HaltReason::BinaryUnsupported {
                supported_max,
                live_max,
            }),
            version::VersionSupport::Active(_) | version::VersionSupport::NotReady => None,
        }
    }

    // NOTE: This function must remain private to this module so that only this module and its
    // submodules are able to update the state
    fn state_mut(&self) -> RwLockWriteGuard<'_, State> {
        self.0.state.write().unwrap()
    }

    pub fn subscribe_checkpoint(&self) -> watch::Receiver<CheckpointInfo> {
        self.0.checkpoint.subscribe()
    }

    pub fn latest_checkpoint_height(&self) -> u64 {
        self.0.checkpoint.borrow().height
    }

    /// The checkpoint through which the object mirror has applied every
    /// Hashi transaction, or `None` when no mirror runs.
    pub fn state_watermark(&self) -> Option<u64> {
        *self.0.state_watermark.borrow()
    }

    /// Advance the state watermark (monotonic). Only the mirror loop
    /// calls this, from server coverage claims and applied transactions.
    fn advance_state_watermark(&self, covered: u64) {
        self.0.state_watermark.send_if_modified(|current| {
            if current.is_some_and(|current| covered <= current) {
                return false;
            }
            *current = Some(covered);
            true
        });
        self.observe_state_watermark();
    }

    /// Set the state watermark to exactly `covered` after a
    /// re-bootstrap installs a scraped state wholesale. The scrape can
    /// come back below the mirror's previous position (a restarted
    /// fullnode, or a load balancer with uneven backends); keeping the
    /// higher claim would report coverage the just-installed state does
    /// not have, so this is the one deliberately non-monotonic
    /// transition. Replay re-covers the gap with version-guarded,
    /// idempotent applies.
    fn reset_state_watermark(&self, covered: u64) {
        self.0.state_watermark.send_if_modified(|current| {
            if let Some(current) = *current
                && covered < current
            {
                tracing::warn!(
                    from = current,
                    to = covered,
                    "state watermark reset backwards: the re-bootstrap scrape is older than \
                     the mirror was"
                );
            }
            current.replace(covered) != Some(covered)
        });
        self.observe_state_watermark();
    }

    pub fn caught_up_with_scrape(&self) -> bool {
        self.0.scrape_ceiling.reached(|| self.state_watermark())
    }

    pub fn caught_up_state(&self) -> Option<RwLockReadGuard<'_, State>> {
        let state = self.state();
        self.caught_up_with_scrape().then_some(state)
    }

    fn close_scrape_gate(&self) {
        self.0.scrape_ceiling.close();
    }

    fn set_scrape_ceiling(&self, ceiling: u64) {
        self.0.scrape_ceiling.set(ceiling);
    }

    fn observe_state_watermark(&self) {
        if let Some(metrics) = &self.0.metrics
            && let Some(watermark) = self.state_watermark()
        {
            metrics.watcher_state_watermark.set(watermark as i64);
        }
    }

    /// Wait until the object mirror reflects every Hashi transaction
    /// through checkpoint `target_seq`. Caller wraps with
    /// `tokio::time::timeout` for a bound.
    ///
    /// The guarantee is exact: an applied transaction only claims
    /// coverage through its predecessor checkpoint, so a checkpoint
    /// counts as covered once the server's watermark asserts every
    /// matching transaction in it has been delivered (or a later
    /// transaction proves it by arriving). Waiters never observe a
    /// checkpoint whose Hashi transactions are still in flight.
    ///
    /// With no mirror there is nothing to advance the watermark, so this
    /// blocks until the caller's timeout rather than answering from a
    /// coverage claim no one maintains.
    pub async fn wait_until_checkpoint(&self, target_seq: u64) {
        let mut rx = self.0.state_watermark.subscribe();
        loop {
            let covered = *rx.borrow_and_update();
            if covered.is_some_and(|covered| covered >= target_seq) {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn local_limiter(&self) -> Option<Arc<crate::guardian_limiter::LocalLimiter>> {
        self.0.local_limiter.get().cloned()
    }

    pub(crate) fn metrics(&self) -> Option<&Arc<crate::metrics::Metrics>> {
        self.0.metrics.as_ref()
    }

    pub(crate) fn verified_epochs(&self) -> Option<&Arc<crate::verified_reader::VerifiedEpochs>> {
        self.0.verified_epochs.get()
    }

    pub(crate) fn deposit_tracker(&self) -> &crate::deposit_tracker::DepositTracker {
        &self.0.deposit_tracker
    }

    fn reconcile_deposit_tracker(&self) {
        let requests = {
            let state = self.state();
            // A `ScrapeScope::GovernanceOnly` reader (the CLI, `hashi launch`)
            // carries no Bitcoin collections and runs no deposit tracker
            // consumer, so there is nothing to reconcile.
            let Some(bitcoin) = state.hashi.try_bitcoin() else {
                return;
            };
            bitcoin
                .deposit_queue
                .requests()
                .iter()
                .map(|(id, request)| (*id, request.utxo.id.into()))
                .collect::<Vec<_>>()
        };
        self.deposit_tracker().replace_requests(requests);
    }

    /// Called once after guardian bootstrap.
    pub fn set_local_limiter(&self, limiter: Arc<crate::guardian_limiter::LocalLimiter>) {
        if self.0.local_limiter.set(limiter).is_err() {
            tracing::warn!("OnchainState::set_local_limiter called twice; ignoring");
        }
    }

    /// Ask the reconcile loop to re-align the local limiter now.
    pub(crate) fn request_limiter_reconcile(&self) {
        self.0.guardian_reconcile_notify.notify_one();
    }

    /// Handle the reconcile loop awaits on.
    pub(crate) fn limiter_reconcile_notify(&self) -> Arc<tokio::sync::Notify> {
        self.0.guardian_reconcile_notify.clone()
    }

    pub(crate) fn request_sweep(&self) {
        self.0.sweep_notify.notify_one();
    }

    pub(crate) fn sweep_notify(&self) -> Arc<tokio::sync::Notify> {
        self.0.sweep_notify.clone()
    }

    pub fn latest_checkpoint_timestamp_ms(&self) -> u64 {
        self.0.checkpoint.borrow().timestamp_ms
    }

    pub fn latest_checkpoint_epoch(&self) -> u64 {
        self.0.checkpoint.borrow().epoch
    }

    fn update_latest_checkpoint_info(&self, info: CheckpointInfo) {
        self.0.checkpoint.send_replace(info);
    }

    pub fn package_id_original(&self) -> Address {
        self.0.ids.package_id
    }

    /// Apply committee config from `Inner` to the given hashi state and replace the current
    /// state in a single write lock acquisition.
    fn replace_hashi_state(&self, mut hashi: types::Hashi) {
        let mut state = self.state_mut();
        hashi.committees.configure_clients(
            self.0.tls_private_key.clone(),
            self.0.grpc_max_decoding_message_size,
            self.0.metrics.clone(),
            Some(&state.hashi.committees),
        );
        state.hashi = hashi;
    }

    /// Record an on-chain package upgrade. The root's `UpgradeCap`
    /// carries both the new package id and its version — the cap's
    /// counter starts at 1 on publish and increments in lockstep with
    /// the package chain — so the mirror's `PackageUpgraded` effect
    /// extends the map directly, no chain read needed.
    fn add_package_version(&self, version: u64, package_id: Address) {
        self.state_mut()
            .package_versions
            .insert(version, package_id);
    }

    /// Install a freshly scraped package history wholesale; the
    /// re-bootstrap path replaces the state snapshot the same way.
    fn replace_package_versions(&self, package_versions: move_types::PackageVersions) {
        self.state_mut().package_versions = package_versions;
    }

    pub fn client(&self) -> Client {
        self.0.client.clone()
    }

    /// Returns the latest package id (highest version).
    pub fn package_id(&self) -> Option<Address> {
        self.state().package_versions.latest_id()
    }

    pub fn hashi_id(&self) -> Address {
        self.state().hashi.id
    }

    pub fn tob_id(&self) -> Address {
        self.state().hashi.tob.id
    }

    pub fn tob_bucket_field_id(&self, key: &TobKey) -> Address {
        tob_fetch::tob_bucket_field_id(self.tob_id(), self.package_id_original(), key)
    }

    /// Every TOB bucket key the mirror holds, with each bucket's
    /// submission count.
    pub fn tob_bucket_keys(&self) -> Vec<(move_types::TobKey, u64)> {
        self.state()
            .hashi
            .tob
            .buckets()
            .iter()
            .map(|(key, bucket)| (*key, bucket.nodes.len() as u64))
            .collect()
    }

    /// The dealer submissions for one TOB bucket, in on-chain insertion
    /// order (the total order the TOB guarantees), read from the mirror.
    pub fn tob_certs(
        &self,
        epoch: u64,
        batch_index: Option<u32>,
        protocol_type: move_types::ProtocolType,
    ) -> Result<Option<Vec<(Address, move_types::DealerSubmissionV1)>>> {
        let key = move_types::TobKey {
            epoch,
            batch_index,
            protocol_type,
        };
        let state = self.state();
        let buckets = state
            .hashi
            .tob
            .try_buckets()
            .context("TOB buckets are not loaded on a reader")?;
        let walked = buckets
            .get(&key)
            .map(types::TobBucket::complete_certs_in_order);
        if let Some(fetch) = self.tob_fetch()
            && matches!(protocol_type, move_types::ProtocolType::NonceGeneration)
            && epoch == state.hashi.committees.epoch()
        {
            let now = tokio::time::Instant::now();
            match &walked {
                Some(Ok(_)) => fetch.complete(&key),
                None => fetch.unready(key, tob_fetch::Unready::Absent, now),
                Some(Err(_)) if self.caught_up_with_scrape() => {
                    fetch.unready(key, tob_fetch::Unready::Stranded, now)
                }
                Some(Err(_)) => fetch.unready(key, tob_fetch::Unready::Converging, now),
            }
        }
        let Some(walked) = walked else {
            return Ok(None);
        };
        let certs: Vec<(Address, move_types::DealerSubmissionV1)> = walked
            .map_err(|e| inconsistent_listing(format!("mirrored TOB bucket {key:?}: {e}")))?
            .into_iter()
            .map(|(dealer, submission)| (dealer, submission.clone()))
            .collect();
        ensure_tob_read_ordered(protocol_type, &certs)?;
        Ok(Some(certs))
    }

    pub fn presig_seals(&self, epoch: u64) -> BTreeMap<u32, move_types::PresigSealV1> {
        self.state()
            .hashi
            .tob
            .buckets()
            .iter()
            .filter(|(key, _)| {
                key.epoch == epoch && key.protocol_type == move_types::ProtocolType::NonceGeneration
            })
            .filter_map(|(key, bucket)| Some((key.batch_index?, bucket.seal.clone()?)))
            .collect()
    }

    /// Wait until the object mirror has applied every Hashi transaction
    /// through a checkpoint whose timestamp is past `cutoff_ms`: any TOB
    /// submission stamped at or before the cutoff is then either in the
    /// mirror or will never land. The first checkpoint the clock stream
    /// shows past the cutoff is latched and the wait resolves once the
    /// state watermark covers that fixed height — comparing against the
    /// live tip instead would starve a mirror that trails the clock
    /// stream by even one checkpoint, which is its steady state. Caller
    /// wraps with `tokio::time::timeout` for a bound; with no mirror
    /// running this blocks until that timeout.
    pub async fn wait_mirror_past_timestamp_ms(&self, cutoff_ms: u64) {
        let mut clock = self.0.checkpoint.subscribe();
        let target = loop {
            let info = *clock.borrow_and_update();
            if info.timestamp_ms > cutoff_ms {
                break info.height;
            }
            if clock.changed().await.is_err() {
                return;
            }
        };
        self.wait_until_checkpoint(target).await;
    }

    /// Returns the current epoch.
    pub fn epoch(&self) -> u64 {
        self.state().hashi.committees.epoch()
    }

    pub(crate) fn earliest_committee_epoch(&self) -> Option<u64> {
        self.state()
            .hashi
            .committees
            .committees()
            .keys()
            .next()
            .copied()
    }

    pub(crate) fn epoch_after_first_committee(
        earliest_committee_epoch: Option<u64>,
        epoch: u64,
    ) -> bool {
        earliest_committee_epoch.is_some_and(|earliest| earliest < epoch)
    }

    pub fn committee_handoff(
        &self,
        from_epoch: u64,
    ) -> Option<SignedMessage<CommitteeTransitionRequest>> {
        self.state()
            .hashi
            .committees
            .committee_handoffs()
            .get(&from_epoch)
            .cloned()
    }

    /// The committee transition out of `from_epoch`: that epoch's committee
    /// and its on-chain successor. Hashi committee epochs are sparse — each
    /// reconfig only adds an entry when Sui's epoch advances past hashi's and
    /// the MPC reconfig completes — so the successor is generally not
    /// `from_epoch + 1`. Both leader and followers derive the same successor
    /// from on-chain state, so they sign the same transition. Returns owned
    /// clones so no state guard escapes to the caller.
    ///
    /// The successor comes back in its verbatim on-chain form: its only
    /// consumers embed it in a `CommitteeTransitionRequest`, and Move's
    /// `submit_committee_handoff` verifies the cert over a request it
    /// rebuilds from the stored on-chain committee — the signed bytes
    /// must match those exactly (the enriched view may substitute a
    /// fallback encryption key and must never be signed).
    pub fn committee_transition(
        &self,
        from_epoch: u64,
    ) -> Option<(RuntimeCommittee, move_types::Committee)> {
        let state = self.state();
        let committees = &state.hashi().committees;
        let from = committees.committees().get(&from_epoch)?.clone();
        let to_epoch = *committees.committees().range((from_epoch + 1)..).next()?.0;
        let to = committees.raw_committee(to_epoch)?.clone();
        Some((from, to))
    }

    /// Returns the MPC public key bytes.
    pub fn mpc_public_key(&self) -> Vec<u8> {
        self.state().hashi.committees.mpc_public_key().to_vec()
    }

    /// Deserialize the BCS-encoded MPC group element from on-chain state.
    ///
    /// The on-chain key is stored as `bcs::to_bytes(&G)` in the `CommitteeSet`
    /// and is populated atomically with the `end_reconfig` event.
    pub fn onchain_verifying_key_g(&self) -> Result<HashiMasterG> {
        let bytes = self.mpc_public_key();
        anyhow::ensure!(
            !bytes.is_empty(),
            "MPC public key not yet available on-chain"
        );
        bcs::from_bytes(&bytes).context("failed to deserialize on-chain MPC public key")
    }

    /// Returns all active (not-yet-executed) proposals.
    pub fn proposals(&self) -> Vec<types::Proposal> {
        self.state()
            .hashi
            .proposals
            .active()
            .values()
            .cloned()
            .collect()
    }

    /// Returns all executed proposals.
    pub fn executed_proposals(&self) -> Vec<types::Proposal> {
        self.state()
            .hashi
            .proposals
            .executed()
            .values()
            .cloned()
            .collect()
    }

    /// Returns a specific proposal by ID, looking in active first then
    /// executed.
    pub fn proposal(&self, id: &Address) -> Option<types::Proposal> {
        let state = self.state();
        state
            .hashi
            .proposals
            .active()
            .get(id)
            .or_else(|| state.hashi.proposals.executed().get(id))
            .cloned()
    }

    /// Returns all committee members for the current epoch.
    pub fn committee_members(&self) -> Vec<types::MemberInfo> {
        self.state()
            .hashi
            .committees
            .members()
            .values()
            .cloned()
            .collect()
    }

    /// Returns a specific committee member by validator address, if it exists.
    pub fn committee_member(&self, validator: &Address) -> Option<types::MemberInfo> {
        self.state()
            .hashi
            .committees
            .members()
            .get(validator)
            .cloned()
    }

    pub fn current_committee(&self) -> Option<RuntimeCommittee> {
        self.state().hashi.committees.current_committee().cloned()
    }

    /// The current committee as stored on chain, for records that must match its bytes.
    pub fn current_raw_committee(&self) -> Option<move_types::Committee> {
        let state = self.state();
        let committees = &state.hashi.committees;
        committees.raw_committee(committees.epoch()).cloned()
    }

    /// The next epoch a reconfiguration is currently transitioning to, if
    /// one is in flight.
    pub fn pending_epoch_change(&self) -> Option<u64> {
        self.state().hashi.committees.pending_epoch_change()
    }

    pub fn current_committee_members(&self) -> Option<Vec<CommitteeMember>> {
        self.state()
            .hashi()
            .committees
            .current_committee()
            .map(|c| c.members().to_vec())
    }

    pub fn deposit_requests(&self) -> Vec<types::DepositRequest> {
        self.state()
            .hashi()
            .bitcoin()
            .deposit_queue
            .requests()
            .values()
            .cloned()
            .collect()
    }

    pub(crate) fn deposit_requests_by_ids(
        &self,
        deposit_ids: &HashSet<Address>,
    ) -> Vec<types::DepositRequest> {
        let state = self.state();
        let requests = state.hashi().bitcoin().deposit_queue.requests();
        deposit_ids
            .iter()
            .filter_map(|id| requests.get(id).cloned())
            .collect()
    }

    pub fn has_deposit_request(&self, deposit_id: &Address) -> bool {
        self.state()
            .hashi()
            .bitcoin()
            .deposit_queue
            .requests()
            .contains_key(deposit_id)
    }

    pub fn withdrawal_requests(&self) -> Vec<types::WithdrawalRequest> {
        self.state()
            .hashi()
            .bitcoin()
            .withdrawal_queue
            .requests()
            .values()
            .cloned()
            .collect()
    }

    pub fn withdrawal_request(&self, id: &Address) -> Option<types::WithdrawalRequest> {
        self.state()
            .hashi()
            .bitcoin()
            .withdrawal_queue
            .requests()
            .get(id)
            .cloned()
    }

    pub fn withdrawal_txns(&self) -> Vec<types::WithdrawalTransaction> {
        self.state()
            .hashi()
            .bitcoin()
            .withdrawal_queue
            .withdrawal_txns()
            .values()
            .cloned()
            .collect()
    }

    /// True if any `WithdrawalTransaction` is still awaiting witness signatures.
    pub fn has_unsigned_withdrawal_txn(&self) -> bool {
        self.state()
            .hashi()
            .bitcoin()
            .withdrawal_queue
            .has_unsigned_txn()
    }

    pub fn active_utxos(&self) -> Vec<types::Utxo> {
        self.state()
            .hashi()
            .bitcoin()
            .utxo_pool
            .active_utxos()
            .map(|(_, utxo)| utxo.clone())
            .collect()
    }

    /// The subset of `utxo_ids` that have a `utxo_records` entry
    /// (active, locked, or spent but not yet cleaned up), read from the
    /// mirror. Tombstoned ids are not covered; see [`Self::is_utxo_spent`].
    pub fn find_utxo_ids_with_records(
        &self,
        utxo_ids: impl IntoIterator<Item = types::UtxoId>,
    ) -> HashSet<types::UtxoId> {
        let mut utxo_ids: HashSet<_> = utxo_ids.into_iter().collect();
        let state = self.state();
        let utxo_pool = &state.hashi().bitcoin().utxo_pool;
        utxo_ids.retain(|id| utxo_pool.has_record(id));
        utxo_ids
    }

    /// Whether the chain holds a `spent_utxos` tombstone for `utxo_id`.
    ///
    /// The tombstone bag is not mirrored (it only ever grows), so this
    /// is a live read against the fullnode; the `spent_utxos` module
    /// documents the mechanics and the failure semantics.
    pub async fn is_utxo_spent(&self, utxo_id: &types::UtxoId) -> Result<bool> {
        let spent_utxos_id = *self.state().hashi().bitcoin().utxo_pool.spent_utxos_id();
        spent_utxos::lookup_spent_utxo(
            self.client(),
            spent_utxos_id,
            self.package_id_original(),
            utxo_id,
        )
        .await
    }

    pub fn withdrawal_txn(&self, id: &Address) -> Option<types::WithdrawalTransaction> {
        self.state()
            .hashi()
            .bitcoin()
            .withdrawal_queue
            .withdrawal_txns()
            .get(id)
            .cloned()
    }

    pub fn active_utxo(&self, id: &types::UtxoId) -> Option<types::Utxo> {
        self.state()
            .hashi()
            .bitcoin()
            .utxo_pool
            .active_utxos()
            .find(|(utxo_id, _)| *utxo_id == id)
            .map(|(_, utxo)| utxo.clone())
    }

    pub fn utxo_records(&self) -> std::collections::BTreeMap<types::UtxoId, types::UtxoRecord> {
        self.state()
            .hashi()
            .bitcoin()
            .utxo_pool
            .utxo_records()
            .clone()
    }

    pub fn bitcoin_deposit_minimum(&self) -> u64 {
        self.state().hashi().config.bitcoin_deposit_minimum()
    }

    pub fn bitcoin_withdrawal_minimum(&self) -> u64 {
        self.state().hashi().config.bitcoin_withdrawal_minimum()
    }

    pub fn worst_case_network_fee(&self) -> u64 {
        self.state().hashi().config.worst_case_network_fee()
    }

    pub fn bitcoin_confirmation_threshold(&self) -> u32 {
        self.state().hashi().config.bitcoin_confirmation_threshold()
    }

    pub fn bitcoin_deposit_time_delay_ms(&self) -> u64 {
        self.state().hashi().config.bitcoin_deposit_time_delay_ms()
    }

    /// The governed MPC parameters from the epoch config: what the NEXT
    /// committee will be formed with. The active committee reads its own
    /// pinned copy via [`RuntimeCommittee::config`].
    pub fn mpc_weight_reduction_allowed_delta(&self) -> u16 {
        self.state()
            .hashi()
            .epoch_config
            .mpc_weight_reduction_allowed_delta()
    }

    pub fn mpc_max_faulty_in_basis_points(&self) -> u16 {
        self.state()
            .hashi()
            .epoch_config
            .mpc_max_faulty_in_basis_points()
    }

    pub fn guardian_url(&self) -> Option<String> {
        self.state()
            .hashi()
            .config
            .guardian_url()
            .map(str::to_string)
    }

    pub fn guardian_btc_public_key(&self) -> Option<Vec<u8>> {
        self.state()
            .hashi()
            .config
            .guardian_btc_public_key()
            .map(<[u8]>::to_vec)
    }

    pub fn bridge_service_client(
        &self,
        validator: &Address,
    ) -> Option<
        hashi_types::proto::bridge_service_client::BridgeServiceClient<crate::grpc::BoxedChannel>,
    > {
        self.state()
            .hashi()
            .committees
            .client(validator)
            .map(|c| c.bridge_service_client())
    }

    pub fn mpc_service_client(
        &self,
        validator: &Address,
    ) -> Option<hashi_types::proto::mpc_service_client::MpcServiceClient<crate::grpc::BoxedChannel>>
    {
        self.state()
            .hashi()
            .committees
            .client(validator)
            .map(|c| c.mpc_service_client())
    }

    /// List one page of TOB bucket keys, from `page_token` or the bag's start,
    /// for the leader's resumable GC sweep.
    ///
    /// Decodes dynamic-field NAMES only — the `TobKey` layout is frozen — so
    /// bucket VALUE layouts this binary cannot decode never fail the sweep.
    /// Whether a bucket's stored type is supported for removal is decided
    /// on-chain by the destroy entry. A name that fails to decode as a
    /// `TobKey` is skipped with a warning rather than failing the listing.
    pub async fn list_tob_key_page(&self, page_token: Option<bytes::Bytes>) -> Result<TobKeyPage> {
        let mut request = ListDynamicFieldsRequest::default()
            .with_parent(self.tob_id())
            .with_page_size(SCRAPE_PAGE_SIZE)
            // field_id rides along solely for the skip-warning below: a
            // masked-out field would log an empty default.
            .with_read_mask(FieldMask::from_paths([
                DynamicField::path_builder().field_id(),
                DynamicField::path_builder().name().finish(),
            ]));
        if let Some(token) = page_token {
            request = request.with_page_token(token);
        }
        let page = self
            .0
            .client
            .clone()
            .state_client()
            .list_dynamic_fields(request)
            .await?
            .into_inner();
        let keys = page
            .dynamic_fields
            .iter()
            .filter_map(
                |field| match bcs::from_bytes::<TobKey>(field.name().value()) {
                    Ok(key) => Some(key),
                    Err(e) => {
                        tracing::warn!(
                            field_id = %field.field_id(),
                            "Skipping TOB bag entry whose name does not decode as a TobKey: {e}"
                        );
                        None
                    }
                },
            )
            .collect();
        Ok(TobKeyPage {
            keys,
            next_page_token: page.next_page_token,
        })
    }
}

#[derive(Clone, Debug)]
pub struct TobKeyPage {
    pub keys: Vec<TobKey>,
    pub next_page_token: Option<bytes::Bytes>,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "cert table is not timestamp-ordered: {later} stamped {later_ms} follows {earlier} \
     stamped {earlier_ms}"
)]
pub struct UnorderedCertTableRead {
    pub earlier: Address,
    pub earlier_ms: u64,
    pub later: Address,
    pub later_ms: u64,
}

fn ensure_timestamp_ordered(certs: &[(Address, move_types::DealerSubmissionV1)]) -> Result<()> {
    if let Some(bad) = certs
        .windows(2)
        .find(|w| w[1].1.timestamp_ms < w[0].1.timestamp_ms)
    {
        return Err(UnorderedCertTableRead {
            earlier: bad[0].0,
            earlier_ms: bad[0].1.timestamp_ms,
            later: bad[1].0,
            later_ms: bad[1].1.timestamp_ms,
        }
        .into());
    }
    Ok(())
}

/// The order check one TOB bucket read must pass. Only the nonce
/// accumulation window reads the timestamps, and it stops walking at the
/// first one past its cutoff, so a nonce bucket must be monotone in TOB
/// order. Key-generation buckets are accepted as read.
fn ensure_tob_read_ordered(
    protocol_type: move_types::ProtocolType,
    certs: &[(Address, move_types::DealerSubmissionV1)],
) -> Result<()> {
    if protocol_type == move_types::ProtocolType::NonceGeneration {
        ensure_timestamp_ordered(certs)?;
    }
    Ok(())
}

impl State {
    pub fn package_versions(&self) -> &move_types::PackageVersions {
        &self.package_versions
    }

    pub fn hashi(&self) -> &types::Hashi {
        &self.hashi
    }

    /// Resolve version support from this snapshot against `supported` (the
    /// binary's [`crate::constants::SUPPORTED_PACKAGE_VERSIONS`]). Kept on
    /// `State` so callers that already hold a read guard resolve without
    /// re-locking or racing a second snapshot.
    pub fn version_support(&self, supported: &[u64]) -> version::VersionSupport {
        version::resolve_version_support(
            &self.hashi.config.enabled_versions,
            &self.package_versions,
            supported,
        )
    }

    async fn scrape(
        client: Client,
        ids: HashiIds,
        scrape_for: ScrapeFor,
        metrics: Option<&crate::metrics::Metrics>,
    ) -> Result<(Self, CheckpointInfo, Option<route::MirrorSeed>)> {
        // Sequenced before the state scrape rather than joined with it:
        // the TOB scrape identifies each bucket's type from its
        // on-chain value type, which resolves through this history.
        let package_versions = move_types::PackageVersions::new(
            scrape_package_versions(client.clone(), ids.package_id).await?,
        );
        let (checkpoint_info, hashi, seed) = scrape_hashi(
            client,
            ids.hashi_object_id,
            ids.package_id,
            scrape_for,
            &package_versions,
            metrics,
        )
        .await?;

        Ok((
            State {
                package_versions,
                hashi,
                withdrawal_signed_at_ms: BTreeMap::new(),
            },
            checkpoint_info,
            seed,
        ))
    }
}

/// `window` opens at the first retryable failure, since a full scrape can take
/// tens of minutes. It bounds when a retry may start, never a running attempt.
async fn retry_boot_scrape<T, F, Fut>(window: Duration, mut scrape: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut deadline = None;
    let mut backoff = BOOT_SCRAPE_MIN_BACKOFF;
    let mut attempt = 1u32;
    loop {
        let error = match scrape().await {
            Ok(scraped) => return Ok(scraped),
            Err(error) => error,
        };
        if !is_retryable_scrape_error(&error) {
            return Err(error);
        }
        let now = tokio::time::Instant::now();
        if now + backoff >= *deadline.get_or_insert(now + window) {
            return Err(error.context(format!(
                "giving up on the on-chain scrape after attempt {attempt}"
            )));
        }
        tracing::warn!(
            attempt,
            backoff_ms = backoff.as_millis() as u64,
            "On-chain scrape failed: {error:#}; retrying from scratch"
        );
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(BOOT_SCRAPE_MAX_BACKOFF);
        attempt += 1;
    }
}

fn is_retryable_scrape_error(error: &anyhow::Error) -> bool {
    is_inconsistent_listing(error)
        || error
            .downcast_ref::<tonic::Status>()
            .is_some_and(crate::leader::is_retriable_transport)
}

// List out all the package versions for hashi so that we can stay ontop of upgrades
// dynamically
async fn scrape_package_versions(
    client: Client,
    package_id: Address,
) -> Result<BTreeMap<u64, Address>> {
    let package_versions: BTreeMap<u64, Address> = client
        .list_package_versions(
            ListPackageVersionsRequest::new(&package_id).with_page_size(SCRAPE_PAGE_SIZE),
        )
        .and_then(|package_version| async move {
            let storage_id = package_version
                .package_id()
                .parse::<Address>()
                .map_err(|e| tonic::Status::from_error(e.into()))?;
            let version = package_version.version();
            Ok((version, storage_id))
        })
        .try_collect()
        .await?;

    pin_version_one(package_versions, package_id)
}

fn pin_version_one(
    mut package_versions: BTreeMap<u64, Address>,
    package_id: Address,
) -> Result<BTreeMap<u64, Address>> {
    if let Some((version, _)) = package_versions
        .iter()
        .find(|(version, id)| **version != 1 && **id == package_id)
    {
        anyhow::bail!(
            "the Sui endpoint lists the configured package id {package_id} as version \
             {version}; configure the original package id, version 1"
        );
    }
    let listed = package_versions.insert(1, package_id);
    if listed != Some(package_id) && (listed.is_some() || package_versions.len() > 1) {
        tracing::warn!(
            ?listed,
            configured = %package_id,
            "Sui endpoint did not list the configured package as version 1; using the configured id"
        );
    }
    Ok(package_versions)
}

async fn executed_checkpoint(client: &Client) -> Result<u64> {
    let deadline = tokio::time::Instant::now() + BOOT_SCRAPE_RETRY_WINDOW;
    let mut backoff = BOOT_SCRAPE_MIN_BACKOFF;
    loop {
        let error = match first_streamed_checkpoint(client).await {
            Ok(checkpoint) => return Ok(checkpoint),
            Err(error) => error,
        };
        if tokio::time::Instant::now() + backoff >= deadline {
            return Err(error.context("reading the executed checkpoint after a scrape"));
        }
        tracing::warn!(
            backoff_ms = backoff.as_millis() as u64,
            "Reading the executed checkpoint failed: {error:#}; retrying"
        );
        tokio::time::sleep(backoff).await;
        backoff = backoff.saturating_mul(2).min(BOOT_SCRAPE_MAX_BACKOFF);
    }
}

async fn first_streamed_checkpoint(client: &Client) -> Result<u64> {
    let mut subscription = client
        .clone()
        .subscription_client()
        .subscribe_checkpoints(SubscribeCheckpointsRequest::default().with_read_mask(
            FieldMask::from_paths([Checkpoint::path_builder().sequence_number()]),
        ))
        .await?
        .into_inner();
    tokio::time::timeout(EXECUTED_CHECKPOINT_TIMEOUT, subscription.try_next())
        .await
        .context("timed out waiting for the first checkpoint frame")??
        .context("checkpoint stream closed before the first frame")?
        .cursor_opt()
        .context("the first checkpoint frame carried no cursor")
}

/// Page through `list_dynamic_fields` manually, returning the pages'
/// checkpoint heights, which the auto-paginating stream helper cannot
/// surface. Each page is decoded whole before `apply` sees any of it, so a
/// page that fails retryably, in transport or on a field that vanished
/// mid-scrape, is listed again from its token with none of the failed
/// attempt's entries kept.
async fn scrape_dynamic_field_pages<T>(
    client: &Client,
    parent: Address,
    mask: FieldMask,
    container: &'static str,
    metrics: Option<&crate::metrics::Metrics>,
    mut decode: impl FnMut(&DynamicField) -> Result<Option<T>>,
    mut apply: impl FnMut(T),
) -> Result<route::PageHeights> {
    let started = std::time::Instant::now();
    let mut entries = 0u64;
    let mut heights = route::PageHeights::default();
    let mut pages = 0u64;
    let mut page_token: Option<bytes::Bytes> = None;
    loop {
        let first_attempt = tokio::time::Instant::now();
        let mut retries = 0;
        let mut backoff = SCRAPE_PAGE_MIN_BACKOFF;
        let (listed, decoded, next_page_token) = loop {
            let attempt = list_dynamic_field_page(client, parent, &mask, page_token.clone())
                .await
                .and_then(|(height, fields, next_page_token)| {
                    heights.observe(height);
                    if let Some(metrics) = metrics {
                        metrics
                            .scrape_pages_total
                            .with_label_values(&[container])
                            .inc();
                        metrics
                            .scrape_entries_total
                            .with_label_values(&[container])
                            .inc_by(fields.len() as u64);
                    }
                    let decoded = fields
                        .iter()
                        .filter_map(|field| decode(field).transpose())
                        .collect::<Result<Vec<_>>>()?;
                    Ok((fields.len() as u64, decoded, next_page_token))
                });
            match attempt {
                Ok(page) => break page,
                Err(error) if page_retry_due(retries, first_attempt.elapsed(), &error) => {
                    retries += 1;
                    tracing::warn!(
                        container,
                        retries,
                        backoff_ms = backoff.as_millis() as u64,
                        "On-chain scrape page failed: {error:#}; retrying the page"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2);
                }
                Err(error) => {
                    return Err(error.context(format!(
                        "{container}: scrape page failed after {retries} retries in {:.1?}",
                        first_attempt.elapsed()
                    )));
                }
            }
        };
        decoded.into_iter().for_each(&mut apply);
        pages += 1;
        entries += listed;
        // A multi-million-entry container walks thousands of pages; keep a
        // heartbeat so a boot mid-scrape is distinguishable from a hang.
        if pages.is_multiple_of(100) {
            tracing::info!(
                container,
                pages,
                entries,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "On-chain scrape in progress"
            );
        }
        match next_page_token {
            Some(token) => page_token = Some(token),
            None => break,
        }
    }
    if let Some(metrics) = metrics {
        metrics
            .scrape_container_duration_ms
            .with_label_values(&[container])
            .set(started.elapsed().as_millis() as i64);
    }
    tracing::info!(
        container,
        pages,
        entries,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "Scraped on-chain container"
    );
    Ok(heights)
}

fn page_retry_due(retries: u32, since_first_attempt: Duration, error: &anyhow::Error) -> bool {
    retries < SCRAPE_PAGE_RETRIES
        && since_first_attempt < SCRAPE_PAGE_RETRY_WINDOW
        && is_retryable_scrape_error(error)
}

async fn list_dynamic_field_page(
    client: &Client,
    parent: Address,
    mask: &FieldMask,
    page_token: Option<bytes::Bytes>,
) -> Result<(u64, Vec<DynamicField>, Option<bytes::Bytes>)> {
    let mut request = ListDynamicFieldsRequest::default()
        .with_parent(parent)
        .with_page_size(SCRAPE_PAGE_SIZE)
        .with_read_mask(mask.clone());
    if let Some(token) = page_token {
        request = request.with_page_token(token);
    }
    let response = client
        .clone()
        .state_client()
        .list_dynamic_fields(request)
        .await?;
    let height = response
        .checkpoint_height()
        .ok_or_else(|| anyhow!("response missing X_SUI_CHECKPOINT_HEIGHT header"))?;
    let page = response.into_inner();
    Ok((height, page.dynamic_fields, page.next_page_token))
}

/// The fullnode lists fields from its index and loads each object afterwards,
/// so a field deleted in between comes back with only its ids.
fn listed_bcs<'a>(bcs: Option<&'a Bcs>, field: &DynamicField, container: &str) -> Result<&'a Bcs> {
    bcs.filter(|bcs| !bcs.value().is_empty()).ok_or_else(|| {
        inconsistent_listing(format!(
            "{container}: dynamic field {} listed without its object (deleted mid-scrape)",
            field.field_id()
        ))
    })
}

/// The derived object id of the `BitcoinState` dynamic field hanging
/// off the Hashi root.
fn bitcoin_state_field_id(hashi_object_id: Address, package_id: Address) -> Address {
    let bitcoin_state_key = move_types::BitcoinStateKey { dummy_field: false };
    let bitcoin_state_key_type = TypeTag::Struct(Box::new(StructTag::new(
        package_id,
        Identifier::from_static("bitcoin_state"),
        Identifier::from_static("BitcoinStateKey"),
        vec![],
    )));
    hashi_object_id.derive_dynamic_child_id(
        &bitcoin_state_key_type,
        &bitcoin_state_key.to_bcs().unwrap(),
    )
}

/// Fetch the `BitcoinState` dynamic field hanging off the Hashi object.
/// Returns the checkpoint height the response was served at and the
/// field object's version alongside the state, so callers can judge the
/// read's freshness and seed the mirror's object index.
async fn fetch_bitcoin_state(
    mut client: Client,
    hashi_object_id: Address,
    package_id: Address,
) -> Result<(u64, u64, move_types::BitcoinState)> {
    let field_id = bitcoin_state_field_id(hashi_object_id, package_id);
    let bitcoin_state_response = client
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&field_id).with_read_mask(FieldMask::from_paths([
                Object::path_builder().contents().finish(),
                Object::path_builder().version(),
            ])),
        )
        .await?;
    let checkpoint_height = bitcoin_state_response
        .checkpoint_height()
        .ok_or_else(|| anyhow!("response missing X_SUI_CHECKPOINT_HEIGHT header"))?;
    let version = bitcoin_state_response.get_ref().object().version();
    let bitcoin_state_field: move_types::Field<
        move_types::BitcoinStateKey,
        move_types::BitcoinState,
    > = bitcoin_state_response
        .into_inner()
        .object()
        .contents()
        .deserialize()
        .map_err(|e| anyhow!("failed to deserialize BitcoinState: {e}"))?;
    Ok((checkpoint_height, version, bitcoin_state_field.value))
}

/// Clears `scrape_in_progress` even when a scrape errors out mid-walk.
struct ScrapeInProgressReset<'a>(Option<&'a crate::metrics::Metrics>);

impl Drop for ScrapeInProgressReset<'_> {
    fn drop(&mut self) {
        if let Some(metrics) = self.0 {
            metrics.scrape_in_progress.set(0);
        }
    }
}

async fn scrape_hashi(
    mut client: Client,
    hashi_object_id: Address,
    package_id: Address,
    scrape_for: ScrapeFor,
    packages: &move_types::PackageVersions,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(CheckpointInfo, types::Hashi, Option<route::MirrorSeed>)> {
    let started = std::time::Instant::now();
    if let Some(metrics) = metrics {
        metrics.scrape_in_progress.set(1);
    }
    let _in_progress = ScrapeInProgressReset(metrics);
    tracing::info!(?scrape_for, "Scraping on-chain state");
    let response = client
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&hashi_object_id).with_read_mask(FieldMask::from_paths([
                Object::path_builder().owner().finish(),
                Object::path_builder().contents().finish(),
                Object::path_builder().object_id(),
                Object::path_builder().version(),
            ])),
        )
        .await?;
    let checkpoint_info = CheckpointInfo {
        height: response
            .checkpoint_height()
            .ok_or_else(|| anyhow!("response missing X_SUI_CHECKPOINT_HEIGHT header"))?,
        timestamp_ms: response
            .timestamp_ms()
            .ok_or_else(|| anyhow!("response missing X_SUI_TIMESTAMP_MS header"))?,
        epoch: response
            .epoch()
            .ok_or_else(|| anyhow!("response missing X_SUI_EPOCH header"))?,
    };

    let root_version = response.get_ref().object().version();
    let root: move_types::Hashi = response.get_ref().object().contents().deserialize()?;

    let mut seed = route::MirrorSeed::new(
        hashi_object_id,
        bitcoin_state_field_id(hashi_object_id, package_id),
    );
    seed.observe_height(checkpoint_info.height);
    seed.routing.set_root_containers(&root);
    seed.index
        .record(hashi_object_id, root_version, route::TrackedKind::HashiRoot);

    let move_types::Hashi {
        id,
        committees,
        config,
        epoch_config,
        versioning,
        treasury,
        proposals,
        tob,
        num_consumed_presigs,
    } = root;
    let config = convert_move_config(config, versioning);
    let live = types::LiveEpochs {
        current: committees.epoch,
        pending: committees
            .pending_epoch_change
            .as_ref()
            .map(|pending| pending.epoch),
    };

    // Under `GovernanceOnly` this read is skipped along with the
    // collections: the `BitcoinState` exists only to hand them their
    // table ids and the mirror its Bitcoin-side routing.
    let bitcoin_state = match scrape_for {
        ScrapeFor::Mirror | ScrapeFor::Reader(ScrapeScope::Full) => {
            let (bitcoin_state_height, bitcoin_state_version, bitcoin_state) =
                fetch_bitcoin_state(client.clone(), id, package_id).await?;
            seed.observe_height(bitcoin_state_height);
            seed.routing.set_bitcoin_state_containers(&bitcoin_state);
            seed.index.record(
                seed.routing.bitcoin_state_field_id(),
                bitcoin_state_version,
                route::TrackedKind::BitcoinStateField,
            );
            Some(bitcoin_state)
        }
        ScrapeFor::Reader(ScrapeScope::GovernanceOnly) => None,
    };

    let (
        (member_seed, member_info),
        (committee_seed, committees_per_epoch, committee_handoffs, (tob_seed, tob_mirror)),
        (treasury_seed, treasury),
        (proposal_seed, proposals),
        bitcoin,
    ) = tokio::try_join!(
        scrape_all_member_info(client.clone(), committees.members.id, metrics),
        async {
            let (committee_seed, (committees_per_epoch, committee_handoffs)) =
                scrape_committees(client.clone(), committees.committees.id, metrics).await?;
            let tob_scrape = match scrape_for {
                ScrapeFor::Mirror => {
                    let keygen_epochs = committees_per_epoch
                        .keys()
                        .copied()
                        .chain([live.current])
                        .chain(live.pending)
                        .collect();
                    let keyed_epoch =
                        (!committees.mpc_public_key.is_empty()).then_some(committees.epoch);
                    let (seed, mirror) = scrape_tob_by_key(
                        &TobReader {
                            client: &client,
                            tob_id: tob.id,
                            package_original: package_id,
                            packages,
                            metrics,
                        },
                        live,
                        types::tob_window(&config),
                        &keygen_epochs,
                        keyed_epoch,
                    )
                    .await?;
                    (seed, Some(mirror))
                }
                ScrapeFor::Reader(_) => (route::ContainerSeed::default(), None),
            };
            anyhow::Ok((
                committee_seed,
                committees_per_epoch,
                committee_handoffs,
                tob_scrape,
            ))
        },
        scrape_treasury(client.clone(), treasury, metrics),
        scrape_proposals(client.clone(), proposals, metrics),
        scrape_bitcoin_collections(client.clone(), bitcoin_state, metrics),
    )?;
    for container_seed in [
        member_seed,
        committee_seed,
        treasury_seed,
        proposal_seed,
        tob_seed,
    ] {
        seed.absorb(container_seed);
    }

    // Only the mirror's scrape routes every container and folds every serving
    // height into the replay floor; a mirror bootstrapped from a reader's would
    // silently miss writes below the floor.
    let bitcoin = bitcoin.map(|(bitcoin_seed, collections)| {
        seed.absorb(bitcoin_seed);
        collections
    });
    let seed = matches!(scrape_for, ScrapeFor::Mirror).then_some(seed);

    let mut committee_set =
        types::CommitteeSet::new(committees.members.id, committees.committees.id);
    committee_set
        .set_epoch(committees.epoch)
        .set_pending_epoch_change(committees.pending_epoch_change.map(|pending| pending.epoch))
        .set_mpc_public_key(committees.mpc_public_key)
        .set_members(member_info)
        .set_onchain_committees(committees_per_epoch)
        .set_committee_handoffs(committee_handoffs);

    if let Some(metrics) = metrics {
        metrics
            .scrape_duration_ms
            .set(started.elapsed().as_millis() as i64);
    }
    tracing::info!(
        ?scrape_for,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "On-chain state scrape complete"
    );

    Ok((
        checkpoint_info,
        types::Hashi {
            id,
            committees: committee_set,
            config,
            epoch_config,
            treasury,
            bitcoin,
            proposals,
            tob: types::Tob {
                id: tob.id,
                mirror: tob_mirror,
            },
            num_consumed_presigs,
        },
        seed,
    ))
}

/// Read key-gen and current/pending nonce buckets by derived id.
async fn scrape_tob_by_key(
    reader: &TobReader<'_>,
    live: types::LiveEpochs,
    window: u32,
    keygen_epochs: &BTreeSet<u64>,
    keyed_epoch: Option<u64>,
) -> Result<(route::ContainerSeed, types::TobMirror)> {
    let mut seed = route::ContainerSeed::default();
    let keygen_keys = keygen_epochs
        .iter()
        .flat_map(|&epoch| {
            [
                move_types::ProtocolType::Dkg,
                move_types::ProtocolType::KeyRotation,
            ]
            .map(|protocol_type| TobKey {
                epoch,
                batch_index: None,
                protocol_type,
            })
        })
        .collect::<Vec<_>>();
    let mut read = Vec::new();
    for keys in keygen_keys.chunks(TOB_READ_CHUNK as usize) {
        read.extend(reader.read(keys, &mut seed.heights).await?);
    }
    if !keygen_bucket_resolved(keyed_epoch, &read) {
        tracing::error!(
            ?keyed_epoch,
            "no key-generation TOB bucket at the current epoch's derived ids, though the \
             committee has a key"
        );
        if let Some(metrics) = reader.metrics {
            metrics.watcher_tob_bucket_id_mismatch.set(1);
        }
    }
    for epoch in BTreeSet::from_iter(std::iter::once(live.current).chain(live.pending)) {
        read.extend(
            reader
                .scan_nonce(
                    epoch,
                    window,
                    TOB_READ_CHUNK,
                    TOB_READ_CAP,
                    &mut seed.heights,
                )
                .await?,
        );
    }
    let mut mirror = types::TobMirror::default();
    for bucket in &read {
        if bucket.certs.seal.is_some() {
            mirror.fold_seal(&bucket.key);
        }
    }
    let found = read.len();
    read.retain(|bucket| {
        types::in_window(&bucket.key, mirror.frontier(bucket.key.epoch), live, window)
    });
    tracing::info!(found, kept = read.len(), "TOB buckets read by key");
    for TobBucketRead {
        field_id,
        version,
        key,
        certs,
    } in read
    {
        let move_types::EpochCertsV1 { certs, seal, .. } = certs;
        seed.entries
            .push((field_id, version, route::TrackedKind::TobBucket(key)));
        seed.interior.push((certs.id, route::Slot::TobCerts));
        seed.tob_tables.push((certs.id, key));
        let mut nodes = BTreeMap::new();
        let node_heights =
            scrape_tob_nodes(reader.client, certs.id, "tob", reader.metrics, |node| {
                let TobNode {
                    id,
                    version,
                    dealer,
                    node,
                } = node;
                seed.entries
                    .push((id, version, route::TrackedKind::TobCert { key, dealer }));
                nodes.insert(dealer, node);
            })
            .await?;
        seed.heights.merge(node_heights);
        mirror.buckets.insert(
            key,
            types::TobBucket {
                certs_id: certs.id,
                head: certs.head,
                size: certs.size,
                nodes,
                seal,
            },
        );
    }
    Ok((seed, mirror))
}

fn keygen_bucket_resolved(keyed_epoch: Option<u64>, read: &[TobBucketRead]) -> bool {
    keyed_epoch.is_none_or(|epoch| {
        read.iter()
            .any(|bucket| bucket.key.epoch == epoch && bucket.key.batch_index.is_none())
    })
}

struct TobReader<'a> {
    client: &'a Client,
    tob_id: Address,
    package_original: Address,
    packages: &'a move_types::PackageVersions,
    metrics: Option<&'a crate::metrics::Metrics>,
}

#[derive(Debug)]
struct TobBucketRead {
    field_id: Address,
    version: u64,
    key: TobKey,
    certs: move_types::EpochCertsV1,
}

impl TobReader<'_> {
    /// Read `chunk` batches at a time until frontier + window or `cap`.
    async fn scan_nonce(
        &self,
        epoch: u64,
        window: u32,
        chunk: u32,
        cap: u32,
        heights: &mut route::PageHeights,
    ) -> Result<Vec<TobBucketRead>> {
        let mut read = Vec::new();
        let mut frontier = 0u32;
        let mut start = 0u32;
        while start < cap.min(frontier.saturating_add(window)) {
            let end = start.saturating_add(chunk.max(1)).min(cap);
            let keys = (start..end)
                .map(|batch| tob_fetch::nonce_key(epoch, batch))
                .collect::<Vec<_>>();
            for bucket in self.read(&keys, heights).await? {
                if bucket.certs.seal.is_some()
                    && let Some(batch) = bucket.key.batch_index
                {
                    frontier = frontier.max(batch.saturating_add(1));
                }
                read.push(bucket);
            }
            start = end;
        }
        Ok(read)
    }

    /// Halves a call the server refuses as invalid, e.g. over its batch limit.
    async fn read(
        &self,
        keys: &[TobKey],
        heights: &mut route::PageHeights,
    ) -> Result<Vec<TobBucketRead>> {
        let mut read = Vec::new();
        let mut refused = 0usize;
        let mut calls = vec![keys];
        while let Some(call) = calls.pop() {
            match self.read_batch(call, heights).await {
                Ok(batch) => read.extend(batch),
                Err(error)
                    if call.len() > 1
                        && error.downcast_ref::<tonic::Status>().is_some_and(|status| {
                            status.code() == tonic::Code::InvalidArgument
                        }) =>
                {
                    refused += 1;
                    let (head, tail) = call.split_at(call.len() / 2);
                    calls.extend([tail, head]);
                }
                Err(error) => return Err(error),
            }
        }
        if refused > 0 {
            tracing::warn!(
                refused,
                keys = keys.len(),
                "TOB bucket reads refused as invalid were halved; the server's batch limit \
                 may be lower"
            );
        }
        Ok(read)
    }

    /// Only `NotFound` means absent; other per-id errors retry like a failed page.
    async fn read_batch(
        &self,
        keys: &[TobKey],
        heights: &mut route::PageHeights,
    ) -> Result<Vec<TobBucketRead>> {
        let first_attempt = tokio::time::Instant::now();
        let mut retries = 0;
        let mut backoff = SCRAPE_PAGE_MIN_BACKOFF;
        loop {
            match self.read_once(keys, heights).await {
                Ok(read) => {
                    if let Some(metrics) = self.metrics {
                        metrics.scrape_pages_total.with_label_values(&["tob"]).inc();
                        metrics
                            .scrape_entries_total
                            .with_label_values(&["tob"])
                            .inc_by(read.len() as u64);
                    }
                    return Ok(read);
                }
                Err(error) if page_retry_due(retries, first_attempt.elapsed(), &error) => {
                    retries += 1;
                    tracing::warn!(
                        retries,
                        backoff_ms = backoff.as_millis() as u64,
                        "TOB bucket read failed: {error:#}; retrying the read"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2);
                }
                Err(error) => {
                    return Err(error.context(format!(
                        "tob: bucket read failed after {retries} retries in {:.1?}",
                        first_attempt.elapsed()
                    )));
                }
            }
        }
    }

    async fn read_once(
        &self,
        keys: &[TobKey],
        heights: &mut route::PageHeights,
    ) -> Result<Vec<TobBucketRead>> {
        let field_ids = keys
            .iter()
            .map(|key| tob_fetch::tob_bucket_field_id(self.tob_id, self.package_original, key))
            .collect::<Vec<_>>();
        let request = BatchGetObjectsRequest::default()
            .with_requests(field_ids.iter().map(GetObjectRequest::new).collect())
            .with_read_mask(FieldMask::from_paths([
                Object::path_builder().object_id(),
                Object::path_builder().version(),
                Object::path_builder().object_type(),
                Object::path_builder().contents().finish(),
            ]));
        let response = self
            .client
            .clone()
            .ledger_client()
            .batch_get_objects(request)
            .await?;
        heights.observe(
            response
                .checkpoint_height()
                .ok_or_else(|| anyhow!("response missing X_SUI_CHECKPOINT_HEIGHT header"))?,
        );
        let results = response.into_inner().objects;
        anyhow::ensure!(
            results.len() == keys.len(),
            "asked for {} TOB buckets and got {} results",
            keys.len(),
            results.len()
        );
        let mut read = Vec::new();
        for ((key, field_id), result) in keys.iter().zip(field_ids).zip(results) {
            match result.result {
                Some(get_object_result::Result::Object(object)) => {
                    read.push(self.decode(*key, field_id, &object)?)
                }
                Some(get_object_result::Result::Error(status))
                    if status.code == tonic::Code::NotFound as i32 => {}
                Some(get_object_result::Result::Error(status)) => {
                    return Err(inconsistent_listing(format!(
                        "TOB bucket {key:?} read failed: {:?} {}",
                        tonic::Code::from(status.code),
                        status.message
                    )));
                }
                _ => anyhow::bail!("no result for the TOB bucket {key:?}"),
            }
        }
        Ok(read)
    }

    fn decode(&self, key: TobKey, field_id: Address, object: &Object) -> Result<TobBucketRead> {
        let tag: StructTag = object.object_type().parse()?;
        apply::known_tob_bucket(self.packages, &tag)
            .ok_or_else(|| anyhow!("unknown TOB bucket type {tag}"))?;
        let field: move_types::Field<TobKey, move_types::EpochCertsV1> =
            object.contents().deserialize()?;
        anyhow::ensure!(
            field.name == key,
            "the Field at {field_id} holds {:?}, not {key:?}",
            field.name
        );
        Ok(TobBucketRead {
            field_id,
            version: object.version(),
            key,
            certs: field.value,
        })
    }
}

#[derive(Debug)]
struct TobNode {
    id: Address,
    version: u64,
    dealer: Address,
    node: move_types::LinkedTableNode<Address, move_types::DealerSubmissionV1>,
}

async fn scrape_tob_nodes(
    client: &Client,
    certs_id: Address,
    container: &'static str,
    metrics: Option<&crate::metrics::Metrics>,
    apply: impl FnMut(TobNode),
) -> Result<route::PageHeights> {
    let node_mask = FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().value().finish(),
        DynamicField::path_builder().field_object().version(),
    ]);
    scrape_dynamic_field_pages(
        client,
        certs_id,
        node_mask,
        container,
        metrics,
        |node_field| {
            let Some(value) = node_field.value_opt().filter(|bcs| !bcs.value().is_empty()) else {
                tracing::warn!(
                    field_id = node_field.field_id(),
                    "tob node vanished mid-scrape; skipping"
                );
                return Ok(None);
            };
            let dealer: Address = node_field
                .name()
                .deserialize()
                .map_err(|e| anyhow!("failed to deserialize a tob node dealer: {e}"))?;
            let node: move_types::LinkedTableNode<Address, move_types::DealerSubmissionV1> = value
                .deserialize()
                .map_err(|e| anyhow!("failed to deserialize a tob node: {e}"))?;
            Ok(Some(TobNode {
                id: node_field.field_id().parse()?,
                version: node_field.field_object().version(),
                dealer,
                node,
            }))
        },
        apply,
    )
    .await
}

/// `None` when the caller skipped the `BitcoinState` lookup, which exists only
/// to hand these their table ids.
async fn scrape_bitcoin_collections(
    client: Client,
    bitcoin_state: Option<move_types::BitcoinState>,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<Option<(route::ContainerSeed, types::BitcoinCollections)>> {
    let Some(bitcoin_state) = bitcoin_state else {
        return Ok(None);
    };

    let ((mut seed, deposit_queue), (withdrawal_seed, withdrawal_queue), (utxo_seed, utxo_pool)) =
        tokio::try_join!(
            scrape_deposit_requests(client.clone(), bitcoin_state.deposit_queue, metrics),
            scrape_withdrawal_queue(client.clone(), bitcoin_state.withdrawal_queue, metrics),
            scrape_utxo_pool(client.clone(), bitcoin_state.utxo_pool, metrics),
        )?;
    seed.merge(withdrawal_seed);
    seed.merge(utxo_seed);

    Ok(Some((
        seed,
        types::BitcoinCollections {
            deposit_queue,
            withdrawal_queue,
            utxo_pool,
        },
    )))
}

fn convert_move_config(
    config: move_types::Config,
    versioning: move_types::Versioning,
) -> types::Config {
    types::Config {
        config: config.into_entries().into_iter().collect(),
        enabled_versions: versioning.enabled_versions.contents.into_iter().collect(),
        upgrade_cap: versioning.upgrade_cap,
    }
}

async fn scrape_treasury(
    client: Client,
    treasury: move_types::Treasury,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, types::Treasury)> {
    let container = treasury.objects.id;
    let mask = FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().field_object().version(),
        DynamicField::path_builder().child_object().object_id(),
        DynamicField::path_builder().child_object().version(),
        DynamicField::path_builder().child_object().object_type(),
        DynamicField::path_builder()
            .child_object()
            .contents()
            .finish(),
    ]);
    let mut seed = route::ContainerSeed::default();
    let mut treasury_caps: BTreeMap<TypeTag, types::TreasuryCap> = BTreeMap::new();
    let mut metadata_caps: BTreeMap<TypeTag, types::MetadataCap> = BTreeMap::new();

    enum Cap {
        Treasury(types::TreasuryCap),
        Metadata(types::MetadataCap),
    }
    seed.heights = scrape_dynamic_field_pages(
        &client,
        container,
        mask,
        "treasury",
        metrics,
        |field| {
            let object_type = field.child_object().object_type();
            let type_tag: TypeTag = match object_type.parse() {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(
                        "skipping treasury dynamic field with unparseable type \
                         {object_type:?}: {e}"
                    );
                    return Ok(None);
                }
            };
            let contents = field.child_object().contents().value();
            let wrapper_id: Address = field.field_id().parse()?;
            let child_id: Address = field.child_object().object_id().parse()?;
            let cap = if let Some(treasury_cap) =
                types::TreasuryCap::try_from_contents(&type_tag, contents)
            {
                Cap::Treasury(treasury_cap)
            } else if let Some(metadata_cap) =
                types::MetadataCap::try_from_contents(&type_tag, contents)
            {
                Cap::Metadata(metadata_cap)
            } else {
                tracing::warn!("unknown type stored in treasury");
                return Ok(None);
            };
            Ok(Some((
                wrapper_id,
                field.field_object().version(),
                child_id,
                field.child_object().version(),
                cap,
            )))
        },
        |(wrapper_id, wrapper_version, child_id, child_version, cap)| {
            let kind = match cap {
                Cap::Treasury(treasury_cap) => {
                    let coin_type = treasury_cap.coin_type.clone();
                    treasury_caps.insert(coin_type.clone(), treasury_cap);
                    route::TrackedKind::TreasuryCap(coin_type)
                }
                Cap::Metadata(metadata_cap) => {
                    let coin_type = metadata_cap.coin_type.clone();
                    metadata_caps.insert(coin_type.clone(), metadata_cap);
                    route::TrackedKind::MetadataCap(coin_type)
                }
            };
            seed.entries.push((
                wrapper_id,
                wrapper_version,
                route::TrackedKind::DofWrapper { container },
            ));
            seed.entries.push((child_id, child_version, kind));
        },
    )
    .await?;

    Ok((
        seed,
        types::Treasury {
            id: container,
            treasury_caps,
            metadata_caps,
        },
    ))
}

/// Convert the raw Move `MemberInfo` into the enriched mirror shape
/// (parsed BLS key, URI, TLS key, and encryption key).
fn convert_move_member_info(info: move_types::MemberInfo) -> types::MemberInfo {
    let move_types::MemberInfo {
        validator_address,
        operator_address,
        next_epoch_public_key,
        endpoint_url,
        tls_public_key,
        next_epoch_encryption_public_key,
        ignored,
        resigned,
        extra_fields: _,
    } = info;
    types::MemberInfo {
        validator_address,
        operator_address,
        next_epoch_public_key: convert_move_uncompressed_g1_pubkey(&next_epoch_public_key),
        endpoint_url: endpoint_url.try_into().ok(),
        tls_public_key: tls_public_key.as_slice().try_into().ok(),
        next_epoch_encryption_public_key: parse_encryption_public_key(
            next_epoch_encryption_public_key.as_slice(),
        )
        .map(Into::into),
        ignored,
        resigned,
    }
}

async fn scrape_all_member_info(
    client: Client,
    member_info_id: Address,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, BTreeMap<Address, types::MemberInfo>)> {
    let mask = FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().value().finish(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().field_object().version(),
    ]);
    let mut seed = route::ContainerSeed::default();
    let mut member_info = BTreeMap::new();
    seed.heights = scrape_dynamic_field_pages(
        &client,
        member_info_id,
        mask,
        "members",
        metrics,
        |field| {
            let info: move_types::MemberInfo = listed_bcs(field.value_opt(), field, "members")?
                .deserialize()
                .map_err(|e| anyhow!("failed to deserialize MemberInfo: {e}"))?;
            let field_id: Address = field.field_id().parse()?;
            Ok(Some((
                field_id,
                field.field_object().version(),
                convert_move_member_info(info),
            )))
        },
        |(field_id, version, info)| {
            seed.entries.push((
                field_id,
                version,
                route::TrackedKind::Member(info.validator_address),
            ));
            member_info.insert(info.validator_address, info);
        },
    )
    .await?;
    Ok((seed, member_info))
}

/// Fetch a single validator's `MemberInfo` dynamic field. Not part of
/// the watcher: used by transaction building to decide between
/// registering and updating a validator.
pub(crate) async fn scrape_member_info(
    mut client: Client,
    member_info_id: Address,
    validator: Address,
) -> Result<types::MemberInfo> {
    let field_id =
        member_info_id.derive_dynamic_child_id(&TypeTag::Address, &validator.to_bcs().unwrap());

    let response = client
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&field_id).with_read_mask(FieldMask::from_paths([
                Object::path_builder().owner().finish(),
                Object::path_builder().contents().finish(),
                Object::path_builder().object_id(),
                Object::path_builder().version(),
            ])),
        )
        .await?
        .into_inner();

    let field: move_types::Field<Address, move_types::MemberInfo> = response
        .object()
        .contents()
        .deserialize()
        .map_err(|e| tonic::Status::from_error(e.into()))?;

    Ok(convert_move_member_info(field.value))
}

async fn scrape_committees(
    client: Client,
    committees_id: Address,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(
    route::ContainerSeed,
    (
        BTreeMap<u64, move_types::Committee>,
        BTreeMap<u64, SignedMessage<CommitteeTransitionRequest>>,
    ),
)> {
    let mask = FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().value().finish(),
        DynamicField::path_builder().value_type(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().field_object().version(),
    ]);
    let mut seed = route::ContainerSeed::default();
    let mut move_committees = BTreeMap::new();
    let mut raw_handoffs = BTreeMap::new();
    enum Entry {
        Committee(move_types::Committee),
        Handoff(u64, move_types::CommitteeHandoff),
    }
    seed.heights = scrape_dynamic_field_pages(
        &client,
        committees_id,
        mask,
        "committees",
        metrics,
        |field| {
            let value = listed_bcs(field.value_opt(), field, "committees")?;
            let value_type: TypeTag = field
                .value_type_opt()
                .ok_or_else(|| anyhow!("missing dynamic field value_type"))?
                .parse()
                .map_err(|e| anyhow!("invalid value_type: {e}"))?;
            let TypeTag::Struct(struct_tag) = &value_type else {
                anyhow::bail!("unexpected committee bag value type: {value_type:?}");
            };
            let field_id: Address = field.field_id().parse()?;
            let entry = match struct_tag.name().as_str() {
                "Committee" => Entry::Committee(
                    value
                        .deserialize()
                        .map_err(|e| anyhow!("failed to deserialize Committee: {e}"))?,
                ),
                "CommitteeHandoff" => {
                    let key: move_types::CommitteeHandoffKey = field
                        .name()
                        .deserialize()
                        .map_err(|e| anyhow!("failed to deserialize CommitteeHandoffKey: {e}"))?;
                    Entry::Handoff(
                        key.epoch,
                        value
                            .deserialize()
                            .map_err(|e| anyhow!("failed to deserialize CommitteeHandoff: {e}"))?,
                    )
                }
                _ => anyhow::bail!("unexpected committee bag value type: {value_type:?}"),
            };
            Ok(Some((field_id, field.field_object().version(), entry)))
        },
        |(field_id, field_version, entry)| match entry {
            Entry::Committee(committee) => {
                seed.entries.push((
                    field_id,
                    field_version,
                    route::TrackedKind::Committee(committee.epoch),
                ));
                move_committees.insert(committee.epoch, committee);
            }
            Entry::Handoff(epoch, handoff) => {
                seed.entries.push((
                    field_id,
                    field_version,
                    route::TrackedKind::CommitteeHandoff(epoch),
                ));
                raw_handoffs.insert(epoch, handoff);
            }
        },
    )
    .await?;

    let handoffs = raw_handoffs
        .into_iter()
        .map(|(from_epoch, handoff)| {
            // Deliberately the raw decoded committee, never the
            // enriched view: Move's `submit_committee_handoff` verified
            // this cert over the stored on-chain committee's bytes.
            let new_committee = move_committees
                .get(&handoff.next_epoch)
                .ok_or_else(|| {
                    anyhow!(
                        "committee handoff for epoch {from_epoch} references missing committee {}",
                        handoff.next_epoch
                    )
                })?
                .clone();
            let signed = convert_move_committee_handoff(handoff, new_committee)
                .map_err(|e| anyhow!("invalid committee handoff for epoch {from_epoch}: {e}"))?;
            Ok((from_epoch, signed))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;

    Ok((seed, (move_committees, handoffs)))
}

fn convert_move_committee(c: move_types::Committee) -> RuntimeCommittee {
    RuntimeCommittee::from_move_with_encryption_key_fallback(c)
        .expect("onchain committee BLS keys are uncompressed G1")
}

fn convert_move_committee_handoff(
    handoff: move_types::CommitteeHandoff,
    new_committee: move_types::Committee,
) -> Result<SignedMessage<CommitteeTransitionRequest>> {
    let transition = CommitteeTransitionRequest { new_committee };
    SignedMessage::new(
        handoff.cert.epoch,
        transition,
        &handoff.cert.signature,
        &handoff.cert.signers_bitmap,
    )
    .map_err(|e| anyhow!("invalid committee handoff cert: {e}"))
}

fn convert_move_uncompressed_g1_pubkey(uncompressed_g1: &[u8]) -> BLS12381PublicKey {
    use fastcrypto::traits::ToFromBytes;
    let pubkey = blst::min_pk::PublicKey::deserialize(uncompressed_g1)
        .expect("onchain value is uncompressed G1");
    BLS12381PublicKey::from_bytes(pubkey.to_bytes().as_slice()).unwrap()
}

/// Scrape an `ObjectBag` whose children all BCS-decode as `T`, seeding
/// the wrapper and child index entries. `kind_of` names what each child
/// means to the mirror.
async fn scrape_object_bag<T, F>(
    client: &Client,
    container: Address,
    kind_of: F,
    label: &'static str,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, Vec<T>)>
where
    T: serde::de::DeserializeOwned,
    F: Fn(&T) -> route::TrackedKind,
{
    let mask = FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().field_object().version(),
        DynamicField::path_builder().child_object().object_id(),
        DynamicField::path_builder().child_object().version(),
        DynamicField::path_builder()
            .child_object()
            .contents()
            .finish(),
    ]);
    let mut seed = route::ContainerSeed::default();
    let mut values = Vec::new();
    seed.heights = scrape_dynamic_field_pages(
        client,
        container,
        mask,
        label,
        metrics,
        |field| {
            let value: T = listed_bcs(
                field.child_object_opt().and_then(Object::contents_opt),
                field,
                label,
            )?
            .deserialize()
            .map_err(|e| anyhow!("failed to deserialize ObjectBag child: {e}"))?;
            let wrapper_id: Address = field.field_id().parse()?;
            let child_id: Address = field.child_object().object_id().parse()?;
            Ok(Some((
                wrapper_id,
                field.field_object().version(),
                child_id,
                field.child_object().version(),
                value,
            )))
        },
        |(wrapper_id, wrapper_version, child_id, child_version, value)| {
            seed.entries.push((
                wrapper_id,
                wrapper_version,
                route::TrackedKind::DofWrapper { container },
            ));
            seed.entries
                .push((child_id, child_version, kind_of(&value)));
            values.push(value);
        },
    )
    .await?;
    Ok((seed, values))
}

async fn scrape_deposit_requests(
    client: Client,
    deposit_queue: move_types::DepositRequestQueue,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, types::DepositRequestQueue)> {
    let deposit_queue_id = deposit_queue.requests.id;
    let (seed, values) = scrape_object_bag::<types::DepositRequest, _>(
        &client,
        deposit_queue_id,
        |request| route::TrackedKind::DepositRequest(request.id),
        "deposit_requests",
        metrics,
    )
    .await?;
    Ok((
        seed,
        types::DepositRequestQueue {
            id: deposit_queue_id,
            requests: values.into_iter().map(|r| (r.id, r)).collect(),
            processed_id: deposit_queue.processed.id,
        },
    ))
}

async fn scrape_withdrawal_queue(
    client: Client,
    withdrawal_queue: move_types::WithdrawalRequestQueue,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, types::WithdrawalRequestQueue)> {
    let ((mut requests_seed, requests), (txns_seed, withdrawal_txns)) = tokio::try_join!(
        scrape_object_bag::<types::WithdrawalRequest, _>(
            &client,
            withdrawal_queue.requests.id,
            |request| route::TrackedKind::WithdrawalRequest(request.id),
            "withdrawal_requests",
            metrics,
        ),
        scrape_object_bag::<types::WithdrawalTransaction, _>(
            &client,
            withdrawal_queue.withdrawal_txns.id,
            |txn| route::TrackedKind::WithdrawalTxn(txn.id),
            "withdrawal_txns",
            metrics,
        ),
    )?;
    requests_seed.merge(txns_seed);

    Ok((
        requests_seed,
        types::WithdrawalRequestQueue {
            requests_id: withdrawal_queue.requests.id,
            requests: requests.into_iter().map(|r| (r.id, r)).collect(),
            processed_id: withdrawal_queue.processed.id,
            withdrawal_txns_id: withdrawal_queue.withdrawal_txns.id,
            withdrawal_txns: withdrawal_txns.into_iter().map(|t| (t.id, t)).collect(),
            confirmed_txns_id: withdrawal_queue.confirmed_txns.id,
        },
    ))
}

async fn scrape_utxo_pool(
    client: Client,
    utxo_pool: move_types::UtxoPool,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, types::UtxoPool)> {
    // The `spent_utxos` tombstones are deliberately not scraped: the
    // bag is unbounded (see `types::UtxoPool`), and the mirror only
    // needs its id to answer point lookups.
    let (records_seed, utxo_records) =
        scrape_utxo_records(client, utxo_pool.utxo_records.id, metrics).await?;

    Ok((
        records_seed,
        types::UtxoPool {
            utxo_records_id: utxo_pool.utxo_records.id,
            utxo_records,
            spent_utxos_id: utxo_pool.spent_utxos.id,
        },
    ))
}

fn plain_field_mask() -> FieldMask {
    FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().value().finish(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().field_object().version(),
    ])
}

async fn scrape_utxo_records(
    client: Client,
    utxo_records_id: Address,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(
    route::ContainerSeed,
    BTreeMap<types::UtxoId, types::UtxoRecord>,
)> {
    let mut seed = route::ContainerSeed::default();
    let mut utxo_records = BTreeMap::new();
    seed.heights = scrape_dynamic_field_pages(
        &client,
        utxo_records_id,
        plain_field_mask(),
        "utxo_records",
        metrics,
        |field| {
            let record: types::UtxoRecord = listed_bcs(field.value_opt(), field, "utxo_records")?
                .deserialize()
                .map_err(|e| anyhow!("failed to deserialize UtxoRecord: {e}"))?;
            let field_id: Address = field.field_id().parse()?;
            Ok(Some((field_id, field.field_object().version(), record)))
        },
        |(field_id, version, record)| {
            seed.entries.push((
                field_id,
                version,
                route::TrackedKind::UtxoRecord(record.utxo.id),
            ));
            utxo_records.insert(record.utxo.id, record);
        },
    )
    .await?;
    Ok((seed, utxo_records))
}

async fn scrape_proposals(
    client: Client,
    proposals: move_types::Proposals,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, types::Proposals)> {
    let active_id = proposals.active.id;
    let executed_id = proposals.executed.id;
    let ((mut active_seed, mut active), (executed_seed, executed)) = tokio::try_join!(
        scrape_proposal_bag(client.clone(), proposals.active, false, metrics),
        scrape_proposal_bag(client, proposals.executed, true, metrics),
    )?;
    // Raced bag reads can overlap; executed membership is authoritative.
    active.retain(|id, _| !executed.contains_key(id));
    active_seed.merge(executed_seed);
    Ok((
        active_seed,
        types::Proposals {
            active_id,
            executed_id,
            active,
            executed,
        },
    ))
}

async fn scrape_proposal_bag(
    client: Client,
    bag: move_types::ObjectBag,
    executed: bool,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<(route::ContainerSeed, BTreeMap<Address, types::Proposal>)> {
    // Proposals live in a `0x2::object_bag::ObjectBag`, so each entry's
    // payload is a standalone child object. Read `child_object` directly —
    // fullnode gRPC populates `child_object.object_type` + BCS `contents`
    // for dynamic-object-field kinds.
    let mask = FieldMask::from_paths([
        DynamicField::path_builder().name().finish(),
        DynamicField::path_builder().field_id(),
        DynamicField::path_builder().field_object().version(),
        DynamicField::path_builder().child_object().object_id(),
        DynamicField::path_builder().child_object().version(),
        DynamicField::path_builder().child_object().object_type(),
        DynamicField::path_builder()
            .child_object()
            .contents()
            .finish(),
    ]);
    let label = if executed {
        "proposals_executed"
    } else {
        "proposals_active"
    };
    let mut seed = route::ContainerSeed::default();
    let mut proposals: BTreeMap<Address, types::Proposal> = BTreeMap::new();

    seed.heights = scrape_dynamic_field_pages(
        &client,
        bag.id,
        mask,
        label,
        metrics,
        |field| {
            // `child_object.object_type` is the fully-qualified type, e.g.
            //   <package>::proposal::Proposal<<package>::update_config::UpdateConfig>
            let object_type = field.child_object().object_type();
            let type_tag: TypeTag = match object_type.parse() {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!(
                        "skipping proposal dynamic object field with unparseable type \
                             {object_type:?}: {e}"
                    );
                    return Ok(None);
                }
            };
            let Some(proposal) =
                decode_proposal(&type_tag, field.child_object().contents().value())
            else {
                tracing::warn!("Failed to deserialize proposal with type {:?}", type_tag);
                return Ok(None);
            };
            let wrapper_id: Address = field.field_id().parse()?;
            let child_id: Address = field.child_object().object_id().parse()?;
            Ok(Some((
                wrapper_id,
                field.field_object().version(),
                child_id,
                field.child_object().version(),
                proposal,
            )))
        },
        |(wrapper_id, wrapper_version, child_id, child_version, proposal)| {
            seed.entries.push((
                wrapper_id,
                wrapper_version,
                route::TrackedKind::DofWrapper { container: bag.id },
            ));
            seed.entries.push((
                child_id,
                child_version,
                route::TrackedKind::Proposal {
                    executed,
                    id: proposal.id,
                },
            ));
            proposals.insert(proposal.id, proposal);
        },
    )
    .await?;

    Ok((seed, proposals))
}

/// Decode a `Proposal<T>` object into the lightweight mirror shape,
/// dispatching the BCS layout on the type parameter `T`. Returns `None`
/// for unknown proposal types or undecodable contents.
fn decode_proposal(type_tag: &TypeTag, contents: &[u8]) -> Option<types::Proposal> {
    fn parse<T: serde::de::DeserializeOwned>(contents: &[u8]) -> Option<(Address, u64)> {
        bcs::from_bytes::<move_types::Proposal<T>>(contents)
            .ok()
            .map(|p| (p.id, p.created_timestamp_ms))
    }

    let proposal_type = parse_proposal_type(type_tag);
    let (id, timestamp_ms) = match &proposal_type {
        types::ProposalType::UpdateConfig => parse::<move_types::UpdateConfig>(contents),
        types::ProposalType::UpdateEpochConfig => parse::<move_types::UpdateEpochConfig>(contents),
        types::ProposalType::AddConfig => parse::<move_types::AddConfig>(contents),
        types::ProposalType::EnableVersion => parse::<move_types::EnableVersion>(contents),
        types::ProposalType::DisableVersion => parse::<move_types::DisableVersion>(contents),
        types::ProposalType::Upgrade => parse::<move_types::Upgrade>(contents),
        types::ProposalType::EmergencyPause => parse::<move_types::EmergencyPause>(contents),
        types::ProposalType::IgnoreMember => parse::<move_types::IgnoreMember>(contents),
        types::ProposalType::Unknown(_) => None,
    }?;
    Some(types::Proposal {
        id,
        timestamp_ms,
        proposal_type,
    })
}

pub(crate) fn parse_proposal_type(type_tag: &TypeTag) -> types::ProposalType {
    let TypeTag::Struct(struct_tag) = type_tag else {
        return types::ProposalType::Unknown(format!("{:?}", type_tag));
    };

    // The type is Proposal<T>, we need to extract T
    if struct_tag.module() != "proposal" || struct_tag.name() != "Proposal" {
        return types::ProposalType::Unknown(format!("{:?}", type_tag));
    }

    let Some(type_param) = struct_tag.type_params().first() else {
        return types::ProposalType::Unknown(format!("{:?}", type_tag));
    };

    let TypeTag::Struct(inner_tag) = type_param else {
        return types::ProposalType::Unknown(format!("{:?}", type_param));
    };

    match (inner_tag.module().as_str(), inner_tag.name().as_str()) {
        ("update_config", "UpdateConfig") => types::ProposalType::UpdateConfig,
        ("update_epoch_config", "UpdateEpochConfig") => types::ProposalType::UpdateEpochConfig,
        ("add_config", "AddConfig") => types::ProposalType::AddConfig,
        ("enable_version", "EnableVersion") => types::ProposalType::EnableVersion,
        ("disable_version", "DisableVersion") => types::ProposalType::DisableVersion,
        ("upgrade", "Upgrade") => types::ProposalType::Upgrade,
        ("emergency_pause", "EmergencyPause") => types::ProposalType::EmergencyPause,
        ("ignore_member", "IgnoreMember") => types::ProposalType::IgnoreMember,
        _ => types::ProposalType::Unknown(format!("{}::{}", inner_tag.module(), inner_tag.name())),
    }
}

#[cfg(test)]
mod upgrade_proposal_tests {
    use super::*;

    fn proposal_tag(module: &str) -> TypeTag {
        let v1_package = Address::from_static("0x41");
        let payload_package = if module == "upgrade" {
            Address::from_static("0x42")
        } else {
            v1_package
        };
        TypeTag::Struct(Box::new(StructTag::new(
            v1_package,
            Identifier::from_static("proposal"),
            Identifier::from_static("Proposal"),
            vec![TypeTag::Struct(Box::new(StructTag::new(
                payload_package,
                Identifier::new(module).unwrap(),
                Identifier::from_static("Upgrade"),
                vec![],
            )))],
        )))
    }

    #[test]
    fn upgrade_proposal_type_and_layout_decode() {
        let tag = proposal_tag("upgrade");
        assert_eq!(parse_proposal_type(&tag), types::ProposalType::Upgrade);
        assert_eq!(types::ProposalType::Upgrade.package_version(), Some(1));

        let proposal = move_types::Proposal {
            id: Address::from_static("0x11"),
            creator: Address::from_static("0x22"),
            votes: vec![Address::from_static("0x22")],
            quorum_threshold_bps: 6667,
            created_timestamp_ms: 123,
            executed_timestamp_ms: None,
            metadata: move_types::VecMap { contents: vec![] },
            data: move_types::Upgrade {
                digest: vec![1, 2, 3],
                exclusive: true,
            },
        };
        let bytes = bcs::to_bytes(&proposal).unwrap();
        let decoded = decode_proposal(&tag, &bytes).unwrap();

        assert_eq!(decoded.id, proposal.id);
        assert_eq!(decoded.timestamp_ms, 123);
        assert_eq!(decoded.proposal_type, types::ProposalType::Upgrade);
    }
}

#[cfg(test)]
mod tests {
    use fastcrypto::serde_helpers::ToFromByteArray;
    use fastcrypto::traits::KeyPair;
    use fastcrypto::traits::ToFromBytes;

    use crate::mpc::EncryptionGroupElement;
    use hashi_types::committee::Bls12381PrivateKey;
    use hashi_types::committee::Committee;
    use hashi_types::committee::EncryptionPrivateKey;

    use super::*;

    #[test]
    fn version_one_is_the_configured_package() {
        let configured = Address::from_static("0x1");
        let upgraded = Address::from_static("0x2");
        assert_eq!(
            pin_version_one(
                BTreeMap::from([(1, Address::from_static("0xbad")), (2, upgraded)]),
                configured
            )
            .unwrap(),
            BTreeMap::from([(1, configured), (2, upgraded)])
        );
        assert_eq!(
            pin_version_one(BTreeMap::new(), configured).unwrap(),
            BTreeMap::from([(1, configured)])
        );
        assert!(
            pin_version_one(
                BTreeMap::from([(1, Address::from_static("0x5")), (2, configured)]),
                configured
            )
            .is_err()
        );
    }

    #[test]
    fn test_convert_move_member_info_carries_governance_flags() {
        let mut rng = rand::thread_rng();
        let validator_address =
            Address::from_hex("0x1234567890abcdef1234567890abcdef12345678").unwrap();
        let signing_keypair = fastcrypto::bls12381::min_pk::BLS12381KeyPair::generate(&mut rng);
        let uncompressed_pubkey =
            blst::min_pk::PublicKey::uncompress(signing_keypair.public().as_bytes())
                .unwrap()
                .serialize()
                .to_vec();

        let member = |ignored: bool, resigned: bool| move_types::MemberInfo {
            validator_address,
            operator_address: validator_address,
            next_epoch_public_key: uncompressed_pubkey.clone(),
            endpoint_url: String::new(),
            tls_public_key: vec![],
            next_epoch_encryption_public_key: vec![],
            ignored,
            resigned,
            extra_fields: move_types::Config::from_entries(vec![]),
        };

        let converted = convert_move_member_info(member(false, false));
        assert!(!converted.ignored);
        assert!(!converted.resigned);

        let converted = convert_move_member_info(member(true, false));
        assert!(converted.ignored);
        assert!(!converted.resigned);

        let converted = convert_move_member_info(member(false, true));
        assert!(!converted.ignored);
        assert!(converted.resigned);
    }

    #[test]
    fn test_parse_proposal_type_ignore_member() {
        use sui_sdk_types::Identifier;
        use sui_sdk_types::StructTag;

        let package =
            Address::from_hex("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")
                .unwrap();
        let inner = TypeTag::Struct(Box::new(StructTag::new(
            package,
            Identifier::new("ignore_member").unwrap(),
            Identifier::new("IgnoreMember").unwrap(),
            vec![],
        )));
        let tag = TypeTag::Struct(Box::new(StructTag::new(
            package,
            Identifier::new("proposal").unwrap(),
            Identifier::new("Proposal").unwrap(),
            vec![inner],
        )));
        assert_eq!(parse_proposal_type(&tag), types::ProposalType::IgnoreMember);
    }

    #[test]
    fn test_parse_proposal_type_config_stores() {
        use sui_sdk_types::Identifier;
        use sui_sdk_types::StructTag;

        let package =
            Address::from_hex("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef")
                .unwrap();
        for (module, name, expected) in [
            ("add_config", "AddConfig", types::ProposalType::AddConfig),
            (
                "update_epoch_config",
                "UpdateEpochConfig",
                types::ProposalType::UpdateEpochConfig,
            ),
        ] {
            let inner = TypeTag::Struct(Box::new(StructTag::new(
                package,
                Identifier::new(module).unwrap(),
                Identifier::new(name).unwrap(),
                vec![],
            )));
            let tag = TypeTag::Struct(Box::new(StructTag::new(
                package,
                Identifier::new("proposal").unwrap(),
                Identifier::new("Proposal").unwrap(),
                vec![inner],
            )));
            assert_eq!(parse_proposal_type(&tag), expected);
            assert_eq!(expected.package_version(), Some(1));
        }
    }

    fn one_member_committee(member: move_types::CommitteeMember) -> move_types::Committee {
        move_types::Committee {
            epoch: 0,
            total_weight: member.weight,
            members: vec![member],
            config: move_types::Config::from_mpc_params(0, 3333, 0),
        }
    }

    #[test]
    fn test_convert_move_committee() {
        let mut rng = rand::thread_rng();
        let validator_address =
            Address::from_hex("0x1234567890abcdef1234567890abcdef12345678").unwrap();
        let signing_keypair = fastcrypto::bls12381::min_pk::BLS12381KeyPair::generate(&mut rng);
        let encryption_private_key =
            fastcrypto_threshold::ecies_v1::PrivateKey::<EncryptionGroupElement>::new(&mut rng);
        let encryption_public_key =
            fastcrypto_threshold::ecies_v1::PublicKey::from_private_key(&encryption_private_key);

        let move_committee_member = move_types::CommitteeMember {
            validator_address,
            public_key: signing_keypair.public().as_bytes().to_owned(),
            encryption_public_key: encryption_public_key.as_element().to_byte_array().into(),
            weight: 1,
            extra_fields: move_types::Config::default(),
        };
        let committee = convert_move_committee(one_member_committee(move_committee_member));
        let committee_member = &committee.members()[0];

        assert_eq!(committee_member.validator_address(), validator_address);
        assert_eq!(committee_member.public_key(), signing_keypair.public());
        assert_eq!(
            committee_member.encryption_public_key().as_element(),
            encryption_public_key.as_element()
        );
        assert_eq!(committee_member.weight(), 1);
    }

    #[test]
    fn test_convert_move_committee_uses_fallback_key() {
        let mut rng = rand::thread_rng();
        let members = (1..=3u8)
            .map(|i| {
                let encryption_public_key = if i == 2 {
                    hashi_types::committee::fallback_encryption_public_key()
                } else {
                    EncryptionPrivateKey::new(&mut rng).public_key()
                };
                CommitteeMember::new(
                    Address::new([i; 32]),
                    Bls12381PrivateKey::generate(&mut rng).public_key(),
                    encryption_public_key,
                    u64::from(i),
                )
            })
            .collect();
        let expected = Committee::with_config(
            members,
            7,
            move_types::Config::from_mpc_params(250, 2000, 30),
        );
        let mut onchain = move_types::Committee::from(&expected);
        let mut encryption_key_vec = vec![0u8; 32];
        encryption_key_vec[0] = 1;
        onchain.members[1].encryption_public_key = encryption_key_vec;

        assert_eq!(
            convert_move_committee(onchain),
            RuntimeCommittee::from(expected)
        );
    }

    // The Move contract stores the BLS12-381 G1 identity element as a member's
    // default `next_epoch_public_key` until a real key is registered (see
    // `new_member` in committee_set.move), and the scrapers run
    // `convert_move_uncompressed_g1_pubkey` on every member without filtering.
    // The conversion must therefore accept the identity element without
    // panicking: `blst` only rejects the point at infinity in
    // `validate`/`key_validate`, neither of which this path calls. This test
    // pins that behavior so swapping in a validating decoder later cannot
    // silently turn honest onboarding into a node crash.
    #[test]
    fn test_convert_identity_element_key_does_not_panic() {
        use fastcrypto::groups::GroupElement;
        use fastcrypto::groups::bls12381::G1Element;
        use fastcrypto::groups::bls12381::G1ElementUncompressed;

        // Reproduce exactly what `g1_to_uncompressed_g1(g1_identity())` stores
        // on chain: the uncompressed serialization of the G1 point at infinity.
        let onchain_bytes = G1ElementUncompressed::from(&G1Element::zero()).into_byte_array();
        assert_eq!(onchain_bytes.len(), 96);
        assert_eq!(
            onchain_bytes[0], 0x40,
            "blst serializes the point at infinity with the infinity bit set"
        );
        assert!(onchain_bytes[1..].iter().all(|&b| b == 0));

        // The conversion succeeds and yields the compressed encoding of the
        // point at infinity (0xc0 followed by zeros).
        let pubkey = convert_move_uncompressed_g1_pubkey(&onchain_bytes);
        let mut expected = [0u8; 48];
        expected[0] = 0xc0;
        assert_eq!(pubkey.as_bytes(), expected.as_slice());
    }
}

#[cfg(test)]
mod scrape_ceiling_tests {
    use super::Address;
    use super::ScrapeCeiling;
    use super::route;

    #[test]
    fn a_scrape_is_caught_up_once_replay_passes_its_highest_page_by_the_margin() {
        let mut seed =
            route::MirrorSeed::new(Address::from_static("0x1"), Address::from_static("0x2"));
        seed.observe_height(12);
        let mut container = route::ContainerSeed::default();
        container.heights.observe(10);
        let mut merged = route::ContainerSeed::default();
        merged.heights.observe(15);
        container.merge(merged);
        seed.absorb(container);
        seed.absorb(route::ContainerSeed::default());
        assert_eq!(
            seed.heights,
            route::PageHeights {
                floor: 10,
                ceiling: 15
            }
        );

        let ceiling = ScrapeCeiling::new(seed.heights.ceiling);
        assert!(!ceiling.reached(|| Some(seed.heights.floor)));
        assert!(!ceiling.reached(|| Some(39)));
        assert!(ceiling.reached(|| Some(40)));

        ceiling.close();
        assert!(!ceiling.reached(|| Some(1_000)));
        ceiling.set(20);
        assert!(!ceiling.reached(|| Some(44)));
        assert!(ceiling.reached(|| Some(45)));
    }
}

#[cfg(test)]
mod key_rotation_epoch_tests {
    use super::OnchainState;

    #[test]
    fn the_earliest_committee_epoch_is_not_a_rotation() {
        assert!(!OnchainState::epoch_after_first_committee(Some(9), 9));
        assert!(!OnchainState::epoch_after_first_committee(Some(9), 5));
    }

    #[test]
    fn an_epoch_after_the_first_committee_is_a_rotation() {
        assert!(OnchainState::epoch_after_first_committee(Some(9), 20));
        assert!(OnchainState::epoch_after_first_committee(Some(9), 32));
    }

    #[test]
    fn an_empty_committee_history_answers_dkg() {
        assert!(!OnchainState::epoch_after_first_committee(None, 9));
    }
}

#[cfg(test)]
mod tob_read_order_tests {
    use super::Address;
    use super::UnorderedCertTableRead;
    use super::ensure_tob_read_ordered;
    use super::move_types;
    use super::move_types::ProtocolType;

    fn submission(dealer: u8, timestamp_ms: u64) -> (Address, move_types::DealerSubmissionV1) {
        let dealer_address = Address::new([dealer; 32]);
        (
            dealer_address,
            move_types::DealerSubmissionV1 {
                message: move_types::DealerMessagesHashV1 {
                    dealer_address,
                    messages_hash: vec![dealer; 32],
                },
                signature: move_types::CommitteeSignature {
                    epoch: 7,
                    signature: vec![],
                    signers_bitmap: vec![],
                },
                timestamp_ms,
            },
        )
    }

    #[test]
    fn an_out_of_order_nonce_bucket_is_rejected() {
        let certs = [
            submission(1, 1_000),
            submission(2, 5_000),
            submission(3, 4_999),
        ];
        let err = ensure_tob_read_ordered(ProtocolType::NonceGeneration, &certs).unwrap_err();
        let unordered = err
            .downcast_ref::<UnorderedCertTableRead>()
            .expect("an unordered nonce read must surface as UnorderedCertTableRead");
        assert_eq!(unordered.earlier, certs[1].0);
        assert_eq!(unordered.earlier_ms, 5_000);
        assert_eq!(unordered.later, certs[2].0);
        assert_eq!(unordered.later_ms, 4_999);
    }

    #[test]
    fn an_out_of_order_key_generation_bucket_is_accepted() {
        let certs = [submission(1, 5_000), submission(2, 1_000)];
        ensure_tob_read_ordered(ProtocolType::Dkg, &certs).unwrap();
        ensure_tob_read_ordered(ProtocolType::KeyRotation, &certs).unwrap();
    }

    #[test]
    fn an_ordered_nonce_bucket_is_accepted() {
        // Submissions recorded in one checkpoint share a timestamp, so
        // the order is non-decreasing rather than strictly increasing.
        let certs = [
            submission(1, 1_000),
            submission(2, 1_000),
            submission(3, 2_000),
        ];
        ensure_tob_read_ordered(ProtocolType::NonceGeneration, &certs).unwrap();
        ensure_tob_read_ordered(ProtocolType::NonceGeneration, &[]).unwrap();
        ensure_tob_read_ordered(ProtocolType::NonceGeneration, &certs[..1]).unwrap();
    }
}

#[cfg(test)]
mod inconsistent_listing_tests {
    #[test]
    fn an_inconsistent_listing_error_is_recognized_for_retry() {
        let err = super::inconsistent_listing("walks 3 of its 5 nodes".into());
        assert!(super::is_inconsistent_listing(&err));
    }

    #[test]
    fn an_unrelated_error_is_not_retried() {
        assert!(!super::is_inconsistent_listing(&anyhow::anyhow!(
            "Sui RPC transport failure"
        )));
    }
}

#[cfg(test)]
mod boot_scrape_retry_tests {
    use super::*;
    use sui_rpc::proto::sui::rpc::v2::BatchGetObjectsResponse;
    use sui_rpc::proto::sui::rpc::v2::GetObjectResult;
    use sui_rpc::proto::sui::rpc::v2::ListDynamicFieldsResponse;
    use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerService;
    use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerServiceServer;
    use sui_rpc::proto::sui::rpc::v2::state_service_server::StateService;
    use sui_rpc::proto::sui::rpc::v2::state_service_server::StateServiceServer;
    use tokio::time::Instant;

    fn raced() -> anyhow::Error {
        inconsistent_listing("withdrawal_txns: dynamic field 0x1 listed without its object".into())
    }

    #[test]
    fn a_field_listed_without_its_object_is_an_inconsistent_listing() {
        // What the fullnode returns once the field object is gone: ids only.
        let vanished = DynamicField::default().with_field_id("0x1");
        let err = listed_bcs(vanished.value_opt(), &vanished, "utxo_records").unwrap_err();
        assert!(is_inconsistent_listing(&err), "{err:#}");
        let err = listed_bcs(
            vanished.child_object_opt().and_then(Object::contents_opt),
            &vanished,
            "withdrawal_txns",
        )
        .unwrap_err();
        assert!(is_inconsistent_listing(&err), "{err:#}");

        let emptied = DynamicField::default()
            .with_child_object(Object::default().with_contents(Vec::<u8>::new()));
        let err = listed_bcs(
            emptied.child_object_opt().and_then(Object::contents_opt),
            &emptied,
            "withdrawal_txns",
        )
        .unwrap_err();
        assert!(is_inconsistent_listing(&err), "{err:#}");

        let listed = DynamicField::default().with_value(Bcs::serialize(&7u64).unwrap());
        let value: u64 = listed_bcs(listed.value_opt(), &listed, "utxo_records")
            .unwrap()
            .deserialize()
            .unwrap();
        assert_eq!(value, 7);
    }

    async fn spawn_state_service(service: impl StateService) -> Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(StateServiceServer::new(service))
                .serve_with_incoming(incoming),
        );
        Client::new(format!("http://{addr}").as_str()).unwrap()
    }

    struct OverlappingProposalListing {
        active_id: Address,
        active: Vec<DynamicField>,
        executed: Vec<DynamicField>,
    }

    #[tonic::async_trait]
    impl StateService for OverlappingProposalListing {
        async fn list_dynamic_fields(
            &self,
            request: tonic::Request<ListDynamicFieldsRequest>,
        ) -> Result<tonic::Response<ListDynamicFieldsResponse>, tonic::Status> {
            let (fields, height) = if request.into_inner().parent() == self.active_id.to_string() {
                (&self.active, "7")
            } else {
                (&self.executed, "8")
            };
            let mut response = tonic::Response::new(
                ListDynamicFieldsResponse::default().with_dynamic_fields(fields.clone()),
            );
            response.metadata_mut().insert(
                sui_rpc::headers::X_SUI_CHECKPOINT_HEIGHT,
                height.parse().unwrap(),
            );
            Ok(response)
        }
    }

    #[tokio::test]
    async fn overlapping_proposal_bags_keep_executed_membership_only() {
        let active_id = Address::from_static("0xa1");
        let executed_id = Address::from_static("0xa2");
        let overlapping_id = Address::from_static("0xb1");
        let active_only_id = Address::from_static("0xb2");
        let field = |id, wrapper_id: &str, executed| {
            let proposal = move_types::Proposal {
                id,
                creator: Address::ZERO,
                votes: vec![],
                quorum_threshold_bps: 6667,
                created_timestamp_ms: 123,
                executed_timestamp_ms: if executed { Some(456) } else { None },
                metadata: move_types::VecMap { contents: vec![] },
                data: move_types::Upgrade {
                    digest: vec![1, 2, 3],
                    exclusive: true,
                },
            };
            DynamicField::default()
                .with_field_id(wrapper_id)
                .with_field_object(Object::default().with_version(1))
                .with_child_object(
                    Object::default()
                        .with_object_id(id.to_string())
                        .with_version(if executed { 2 } else { 1 })
                        .with_object_type("0x41::proposal::Proposal<0x42::upgrade::Upgrade>")
                        .with_contents(Bcs::serialize(&proposal).unwrap()),
                )
        };
        // The active read precedes execution, while the executed read follows it.
        let client = spawn_state_service(OverlappingProposalListing {
            active_id,
            active: vec![
                field(overlapping_id, "0xc1", false),
                field(active_only_id, "0xc2", false),
            ],
            executed: vec![field(overlapping_id, "0xc3", true)],
        })
        .await;
        let (_, proposals) = scrape_proposals(
            client,
            move_types::Proposals {
                active: move_types::ObjectBag {
                    id: active_id,
                    size: 2,
                },
                executed: move_types::ObjectBag {
                    id: executed_id,
                    size: 1,
                },
            },
            None,
        )
        .await
        .unwrap();

        assert_eq!(proposals.active_id, active_id);
        assert_eq!(proposals.executed_id, executed_id);
        assert_eq!(
            proposals.active.keys().copied().collect::<Vec<_>>(),
            vec![active_only_id],
        );
        assert_eq!(
            proposals.executed.keys().copied().collect::<Vec<_>>(),
            vec![overlapping_id],
        );
    }

    struct VanishedFieldListing;

    #[tonic::async_trait]
    impl StateService for VanishedFieldListing {
        async fn list_dynamic_fields(
            &self,
            request: tonic::Request<ListDynamicFieldsRequest>,
        ) -> Result<tonic::Response<ListDynamicFieldsResponse>, tonic::Status> {
            let field = DynamicField::default()
                .with_parent(request.into_inner().parent.unwrap_or_default())
                .with_field_id(Address::ZERO.to_string());
            let mut response = tonic::Response::new(
                ListDynamicFieldsResponse::default().with_dynamic_fields(vec![field]),
            );
            response.metadata_mut().insert(
                sui_rpc::headers::X_SUI_CHECKPOINT_HEIGHT,
                "7".parse().unwrap(),
            );
            Ok(response)
        }
    }

    struct FlakyPagedListing {
        tokens: Arc<std::sync::Mutex<Vec<Option<bytes::Bytes>>>>,
    }

    fn bag_field(value: u64) -> DynamicField {
        DynamicField::default()
            .with_field_id(Address::from_static("0xc1").to_string())
            .with_field_object(Object::default().with_version(1))
            .with_child_object(
                Object::default()
                    .with_object_id(Address::from_static("0xd1").to_string())
                    .with_version(1)
                    .with_contents(Bcs::serialize(&value).unwrap()),
            )
    }

    #[tonic::async_trait]
    impl StateService for FlakyPagedListing {
        async fn list_dynamic_fields(
            &self,
            request: tonic::Request<ListDynamicFieldsRequest>,
        ) -> Result<tonic::Response<ListDynamicFieldsResponse>, tonic::Status> {
            let call = {
                let mut tokens = self.tokens.lock().unwrap();
                tokens.push(request.into_inner().page_token);
                tokens.len()
            };
            let (fields, next_page_token) = match call {
                1 => return Err(tonic::Status::unavailable("tcp connect error")),
                2 => (
                    vec![bag_field(1), bag_field(2)],
                    Some(bytes::Bytes::from_static(b"next")),
                ),
                3 => (
                    vec![bag_field(3), DynamicField::default().with_field_id("0x1")],
                    None,
                ),
                _ => (vec![bag_field(3), bag_field(4)], None),
            };
            let mut message = ListDynamicFieldsResponse::default().with_dynamic_fields(fields);
            message.next_page_token = next_page_token;
            let mut response = tonic::Response::new(message);
            response.metadata_mut().insert(
                sui_rpc::headers::X_SUI_CHECKPOINT_HEIGHT,
                "7".parse().unwrap(),
            );
            Ok(response)
        }
    }

    #[tokio::test]
    async fn a_failed_page_is_listed_again_and_keeps_nothing_from_the_failed_attempt() {
        let tokens = Arc::new(std::sync::Mutex::new(Vec::new()));
        let client = spawn_state_service(FlakyPagedListing {
            tokens: tokens.clone(),
        })
        .await;
        let (seed, values) = scrape_object_bag::<u64, _>(
            &client,
            Address::ZERO,
            |_| route::TrackedKind::DepositRequest(Address::ZERO),
            "deposit_requests",
            None,
        )
        .await
        .unwrap();
        assert_eq!(values, vec![1, 2, 3, 4]);
        assert_eq!(seed.entries.len(), 8);
        let next = Some(bytes::Bytes::from_static(b"next"));
        assert_eq!(
            *tokens.lock().unwrap(),
            vec![None, None, next.clone(), next]
        );
    }

    struct HungListing;

    #[tonic::async_trait]
    impl StateService for HungListing {
        async fn list_dynamic_fields(
            &self,
            _request: tonic::Request<ListDynamicFieldsRequest>,
        ) -> Result<tonic::Response<ListDynamicFieldsResponse>, tonic::Status> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn an_unreachable_or_hung_fullnode_is_retried() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let refused = Client::new(format!("http://{closed}").as_str()).unwrap();
        // The deadline layer `new_sui_rpc_client` installs, shortened.
        let hung = spawn_state_service(HungListing).await.request_layer(
            tower::timeout::TimeoutLayer::new(Duration::from_millis(200)),
        );
        for client in [refused, hung] {
            let err = scrape_utxo_records(client, Address::ZERO, None)
                .await
                .unwrap_err();
            assert!(is_retryable_scrape_error(&err), "{err:#}");
        }
    }

    #[tokio::test]
    async fn guarded_scrapes_report_a_vanished_field_as_an_inconsistent_listing() {
        let client = spawn_state_service(VanishedFieldListing).await;

        let errors = [
            scrape_all_member_info(client.clone(), Address::ZERO, None)
                .await
                .err(),
            scrape_committees(client.clone(), Address::ZERO, None)
                .await
                .err(),
            scrape_utxo_records(client.clone(), Address::ZERO, None)
                .await
                .err(),
            scrape_object_bag::<types::WithdrawalTransaction, _>(
                &client,
                Address::ZERO,
                |txn| route::TrackedKind::WithdrawalTxn(txn.id),
                "withdrawal_txns",
                None,
            )
            .await
            .err(),
        ];
        for err in errors {
            let err = err.expect("a vanished field must fail the scrape");
            assert!(is_inconsistent_listing(&err), "{err:#}");
        }
    }

    #[test]
    fn a_page_is_retried_only_while_its_failures_are_quick_and_few() {
        let quick = Duration::from_millis(100);
        let unavailable = || anyhow::Error::from(tonic::Status::unavailable("tcp connect error"));
        assert!(page_retry_due(0, quick, &raced()));
        assert!(page_retry_due(2, quick, &unavailable()));
        assert!(!page_retry_due(3, quick, &raced()));
        assert!(!page_retry_due(
            0,
            Duration::from_secs(60),
            &tonic::Status::unknown("request timed out").into()
        ));
        assert!(!page_retry_due(
            0,
            quick,
            &anyhow!("failed to deserialize MemberInfo: invalid bool")
        ));
    }

    #[test]
    fn only_raced_listings_and_transport_failures_are_retried() {
        assert!(is_retryable_scrape_error(&raced()));
        assert!(is_retryable_scrape_error(
            &raced().context("scraping the withdrawal queue")
        ));
        // This client's own request deadline surfaces as `Unknown`.
        for status in [
            tonic::Status::unavailable("tcp connect error"),
            tonic::Status::unknown("request timed out"),
            tonic::Status::deadline_exceeded("timeout expired"),
            tonic::Status::internal("h2 protocol error: http2 error"),
            tonic::Status::cancelled("operation was canceled"),
        ] {
            let code = status.code();
            assert!(is_retryable_scrape_error(&status.into()), "{code:?}");
        }
        for status in [
            tonic::Status::not_found("object not found"),
            tonic::Status::invalid_argument("invalid read_mask path"),
            tonic::Status::out_of_range("decoded message length too large"),
        ] {
            let code = status.code();
            assert!(!is_retryable_scrape_error(&status.into()), "{code:?}");
        }
        let decode = bcs::from_bytes::<move_types::MemberInfo>(&[1, 2, 3])
            .map_err(|e| anyhow!("failed to deserialize MemberInfo: {e}"))
            .unwrap_err();
        assert!(!is_retryable_scrape_error(&decode));
    }

    #[tokio::test(start_paused = true)]
    async fn a_raced_scrape_is_retried_from_scratch_until_it_succeeds() {
        let start = Instant::now();
        let mut attempts = 0;
        let scraped = retry_boot_scrape(BOOT_SCRAPE_RETRY_WINDOW, || {
            attempts += 1;
            std::future::ready(if attempts < 3 {
                Err(raced())
            } else {
                Ok(attempts)
            })
        })
        .await
        .unwrap();
        assert_eq!(scraped, 3);
        assert_eq!(start.elapsed(), Duration::from_secs(1 + 2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_decode_error_fails_without_a_retry() {
        let mut attempts = 0;
        let err = retry_boot_scrape(BOOT_SCRAPE_RETRY_WINDOW, || {
            attempts += 1;
            std::future::ready(Err::<(), _>(anyhow!(
                "failed to deserialize ObjectBag child: invalid bool"
            )))
        })
        .await
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert!(!format!("{err:#}").contains("giving up"), "{err:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_long_first_attempt_that_fails_late_is_still_retried() {
        let mut attempts = 0;
        retry_boot_scrape(BOOT_SCRAPE_RETRY_WINDOW, || {
            attempts += 1;
            let first = attempts == 1;
            async move {
                if first {
                    tokio::time::sleep(BOOT_SCRAPE_RETRY_WINDOW * 4).await;
                    Err(raced())
                } else {
                    Ok(())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(attempts, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn retries_stop_once_the_window_from_the_first_failure_closes() {
        let boot = Instant::now();
        let mut starts = Vec::new();
        let err = retry_boot_scrape(BOOT_SCRAPE_RETRY_WINDOW, || {
            starts.push(Instant::now());
            let first = starts.len() == 1;
            async move {
                if first {
                    tokio::time::sleep(BOOT_SCRAPE_RETRY_WINDOW * 2).await;
                }
                Err::<(), _>(tonic::Status::unavailable("tcp connect error").into())
            }
        })
        .await
        .unwrap_err();
        let first_failure = boot + BOOT_SCRAPE_RETRY_WINDOW * 2;
        let deadline = first_failure + BOOT_SCRAPE_RETRY_WINDOW;
        assert!(starts.len() > 2);
        assert!(starts.iter().all(|start| *start < deadline));
        assert!(Instant::now() < deadline);
        assert!(format!("{err:#}").contains("giving up"), "{err:#}");
        assert!(err.downcast_ref::<tonic::Status>().is_some(), "{err:#}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_attempt_running_past_the_deadline_is_not_cut_short() {
        let deadline = Instant::now() + BOOT_SCRAPE_RETRY_WINDOW;
        let mut attempts = 0;
        retry_boot_scrape(BOOT_SCRAPE_RETRY_WINDOW, || {
            attempts += 1;
            let first = attempts == 1;
            async move {
                if first {
                    Err(raced())
                } else {
                    tokio::time::sleep(BOOT_SCRAPE_RETRY_WINDOW * 2).await;
                    Ok(())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(attempts, 2);
        assert!(Instant::now() > deadline);
    }

    #[derive(serde_derive::Serialize)]
    struct FieldEnc<N: serde::Serialize, V: serde::Serialize> {
        id: Address,
        name: N,
        value: V,
    }

    #[derive(Clone, Default)]
    struct TobChain {
        buckets: BTreeMap<String, Object>,
        max_batch: Option<usize>,
        fail_once: Arc<std::sync::Mutex<Option<(String, tonic::Code)>>>,
        asked: Arc<std::sync::Mutex<Vec<Vec<String>>>>,
        listed: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl TobChain {
        fn with_bucket(
            mut self,
            package: Address,
            tob_id: Address,
            key: TobKey,
            certs: Address,
            seal: Option<move_types::PresigSealV1>,
        ) -> Self {
            let field_id = tob_fetch::tob_bucket_field_id(tob_id, package, &key);
            let tag = |name: &str| {
                TypeTag::Struct(Box::new(StructTag::new(
                    package,
                    Identifier::from_static("tob"),
                    Identifier::new(name).unwrap(),
                    vec![],
                )))
            };
            let field_type = StructTag::new(
                Address::TWO,
                Identifier::from_static("dynamic_field"),
                Identifier::from_static("Field"),
                vec![tag("TobKey"), tag("EpochCertsV1")],
            );
            let value = move_types::EpochCertsV1 {
                epoch: key.epoch,
                protocol_type: key.protocol_type,
                certs: move_types::LinkedTable {
                    id: certs,
                    size: 0,
                    head: None,
                    tail: None,
                },
                seal,
            };
            let object = Object::default()
                .with_object_id(field_id.to_string())
                .with_version(1)
                .with_object_type(field_type.to_string())
                .with_contents(
                    Bcs::serialize(&FieldEnc {
                        id: field_id,
                        name: key,
                        value,
                    })
                    .unwrap(),
                );
            self.buckets.insert(field_id.to_string(), object);
            self
        }

        fn take_asked(&self) -> Vec<Vec<String>> {
            std::mem::take(&mut *self.asked.lock().unwrap())
        }
    }

    fn at_height<T>(message: T) -> tonic::Response<T> {
        let mut response = tonic::Response::new(message);
        response.metadata_mut().insert(
            sui_rpc::headers::X_SUI_CHECKPOINT_HEIGHT,
            "7".parse().unwrap(),
        );
        response
    }

    #[tonic::async_trait]
    impl LedgerService for TobChain {
        async fn batch_get_objects(
            &self,
            request: tonic::Request<BatchGetObjectsRequest>,
        ) -> Result<tonic::Response<BatchGetObjectsResponse>, tonic::Status> {
            let ids = request
                .into_inner()
                .requests
                .into_iter()
                .map(|request| request.object_id.unwrap_or_default())
                .collect::<Vec<_>>();
            self.asked.lock().unwrap().push(ids.clone());
            if self.max_batch.is_some_and(|max| ids.len() > max) {
                return Err(tonic::Status::invalid_argument("too many requests"));
            }
            let mut fail_once = self.fail_once.lock().unwrap();
            let objects = ids
                .iter()
                .map(|id| {
                    let error = |code: tonic::Code| {
                        GetObjectResult::new_error(
                            sui_rpc::proto::google::rpc::Status::default().with_code(code as i32),
                        )
                    };
                    if fail_once.as_ref().is_some_and(|(failing, _)| failing == id) {
                        let (_, code) = fail_once.take().unwrap();
                        return error(code);
                    }
                    match self.buckets.get(id) {
                        Some(object) => GetObjectResult::new_object(object.clone()),
                        None => error(tonic::Code::NotFound),
                    }
                })
                .collect();
            Ok(at_height(BatchGetObjectsResponse::new(objects)))
        }
    }

    #[tonic::async_trait]
    impl StateService for TobChain {
        async fn list_dynamic_fields(
            &self,
            request: tonic::Request<ListDynamicFieldsRequest>,
        ) -> Result<tonic::Response<ListDynamicFieldsResponse>, tonic::Status> {
            let parent = request.into_inner().parent().to_string();
            self.listed.lock().unwrap().push(parent);
            Ok(at_height(ListDynamicFieldsResponse::default()))
        }
    }

    async fn spawn_tob_chain(chain: TobChain) -> Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(LedgerServiceServer::new(chain.clone()))
                .add_service(StateServiceServer::new(chain))
                .serve_with_incoming(incoming),
        );
        Client::new(format!("http://{addr}").as_str()).unwrap()
    }

    fn seal() -> Option<move_types::PresigSealV1> {
        Some(move_types::PresigSealV1 {
            randomness: vec![1; 32],
            dealer_set_digest: vec![2; 32],
        })
    }

    fn keygen(epoch: u64, protocol_type: move_types::ProtocolType) -> TobKey {
        TobKey {
            epoch,
            batch_index: None,
            protocol_type,
        }
    }

    #[tokio::test]
    async fn the_boot_reads_buckets_by_key_and_keeps_only_those_within_the_window() {
        let package = Address::from_static("0x7");
        let tob_id = Address::from_static("0x70");
        let nonce = tob_fetch::nonce_key;
        let id = |byte: u8| Address::from_bytes([byte; 32]).unwrap();
        let dkg = keygen(2, move_types::ProtocolType::Dkg);
        let rotation = keygen(5, move_types::ProtocolType::KeyRotation);
        let chain = TobChain::default()
            .with_bucket(package, tob_id, dkg, id(0x20), None)
            .with_bucket(package, tob_id, rotation, id(0x21), None)
            .with_bucket(package, tob_id, nonce(5, 0), id(0x22), seal())
            .with_bucket(package, tob_id, nonce(5, 3), id(0x23), None)
            .with_bucket(package, tob_id, nonce(5, 9), id(0x24), None)
            .with_bucket(package, tob_id, nonce(6, 0), id(0x25), None)
            .with_bucket(package, tob_id, nonce(4, 0), id(0x26), None);
        let client = spawn_tob_chain(chain.clone()).await;
        let packages = move_types::PackageVersions::new(BTreeMap::from([(1, package)]));
        let reader = TobReader {
            client: &client,
            tob_id,
            package_original: package,
            packages: &packages,
            metrics: None,
        };
        let live = types::LiveEpochs {
            current: 5,
            pending: Some(6),
        };

        let (seed, mirror) =
            scrape_tob_by_key(&reader, live, 4, &BTreeSet::from([2, 5, 6]), Some(5))
                .await
                .unwrap();

        assert_eq!(
            mirror.buckets.keys().copied().collect::<Vec<_>>(),
            vec![dkg, rotation, nonce(5, 0), nonce(5, 3), nonce(6, 0)]
        );
        assert_eq!(mirror.frontier(5), 1);
        let asked = chain.take_asked().concat();
        assert!(
            !asked.contains(
                &tob_fetch::tob_bucket_field_id(tob_id, package, &nonce(4, 0)).to_string()
            )
        );
        let mut listed = chain.listed.lock().unwrap().clone();
        listed.sort();
        assert_eq!(
            listed,
            [id(0x20), id(0x21), id(0x22), id(0x23), id(0x25)].map(|certs| certs.to_string())
        );
        let mut seeded = seed
            .entries
            .iter()
            .map(|(field_id, ..)| *field_id)
            .collect::<Vec<_>>();
        seeded.sort();
        let mut kept = [dkg, rotation, nonce(5, 0), nonce(5, 3), nonce(6, 0)]
            .map(|key| tob_fetch::tob_bucket_field_id(tob_id, package, &key));
        kept.sort();
        assert_eq!(seeded, kept);
        assert_eq!(seed.tob_tables.len(), 5);
        assert_eq!(seed.interior.len(), 5);
        assert_eq!(
            seed.heights,
            route::PageHeights {
                floor: 7,
                ceiling: 7
            }
        );
    }

    #[tokio::test]
    async fn the_nonce_scan_reads_on_past_a_seal_in_its_chunk_and_stops_at_the_cap() {
        let package = Address::from_static("0x7");
        let tob_id = Address::from_static("0x70");
        let nonce = tob_fetch::nonce_key;
        let id = |byte: u8| Address::from_bytes([byte; 32]).unwrap();
        let chain = TobChain::default()
            .with_bucket(package, tob_id, nonce(5, 3), id(0x20), seal())
            .with_bucket(package, tob_id, nonce(5, 7), id(0x21), seal())
            .with_bucket(package, tob_id, nonce(5, 11), id(0x22), seal())
            .with_bucket(package, tob_id, nonce(7, 1), id(0x23), seal());
        let client = spawn_tob_chain(chain.clone()).await;
        let packages = move_types::PackageVersions::new(BTreeMap::from([(1, package)]));
        let reader = TobReader {
            client: &client,
            tob_id,
            package_original: package,
            packages: &packages,
            metrics: None,
        };
        let batches_of = |asked: Vec<Vec<String>>, epoch| {
            asked
                .into_iter()
                .map(|call| {
                    call.into_iter()
                        .map(|asked_id| {
                            (0..32)
                                .find(|&batch| {
                                    tob_fetch::tob_bucket_field_id(
                                        tob_id,
                                        package,
                                        &nonce(epoch, batch),
                                    )
                                    .to_string()
                                        == asked_id
                                })
                                .unwrap()
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let mut heights = route::PageHeights::default();

        let read = reader.scan_nonce(5, 2, 4, 12, &mut heights).await.unwrap();

        assert_eq!(read.len(), 3);
        assert_eq!(
            batches_of(chain.take_asked(), 5),
            vec![vec![0, 1, 2, 3], vec![4, 5, 6, 7], vec![8, 9, 10, 11]]
        );

        reader.scan_nonce(7, 2, 4, 12, &mut heights).await.unwrap();

        assert_eq!(batches_of(chain.take_asked(), 7), vec![vec![0, 1, 2, 3]]);
    }

    #[tokio::test]
    async fn a_per_id_error_other_than_not_found_fails_the_read_which_retries() {
        let package = Address::from_static("0x7");
        let tob_id = Address::from_static("0x70");
        let key = tob_fetch::nonce_key(5, 0);
        let field_id = tob_fetch::tob_bucket_field_id(tob_id, package, &key).to_string();
        let chain = TobChain::default().with_bucket(
            package,
            tob_id,
            key,
            Address::from_static("0x71"),
            None,
        );
        let client = spawn_tob_chain(chain.clone()).await;
        let packages = move_types::PackageVersions::new(BTreeMap::from([(1, package)]));
        let reader = TobReader {
            client: &client,
            tob_id,
            package_original: package,
            packages: &packages,
            metrics: None,
        };
        let mut heights = route::PageHeights::default();

        *chain.fail_once.lock().unwrap() = Some((field_id, tonic::Code::PermissionDenied));
        let read = reader.read(&[key], &mut heights).await.unwrap();

        assert_eq!(read.len(), 1);
        assert_eq!(chain.take_asked().len(), 2);
    }

    #[tokio::test]
    async fn a_call_the_server_refuses_as_invalid_is_halved_until_it_fits() {
        let package = Address::from_static("0x7");
        let tob_id = Address::from_static("0x70");
        let nonce = tob_fetch::nonce_key;
        let id = |byte: u8| Address::from_bytes([byte; 32]).unwrap();
        let chain = TobChain {
            max_batch: Some(2),
            ..TobChain::default()
        }
        .with_bucket(package, tob_id, nonce(5, 0), id(0x20), None)
        .with_bucket(package, tob_id, nonce(5, 2), id(0x21), None)
        .with_bucket(package, tob_id, nonce(5, 4), id(0x22), None);
        let client = spawn_tob_chain(chain.clone()).await;
        let packages = move_types::PackageVersions::new(BTreeMap::from([(1, package)]));
        let reader = TobReader {
            client: &client,
            tob_id,
            package_original: package,
            packages: &packages,
            metrics: None,
        };
        let keys = (0..5).map(|batch| nonce(5, batch)).collect::<Vec<_>>();

        let read = reader
            .read(&keys, &mut route::PageHeights::default())
            .await
            .unwrap();

        assert_eq!(read.len(), 3);
        assert_eq!(
            chain.take_asked().iter().map(Vec::len).collect::<Vec<_>>(),
            vec![5, 2, 3, 1, 2]
        );
    }

    #[test]
    fn the_derivation_check_wants_a_key_gen_bucket_at_the_keyed_epoch() {
        let read = |key| TobBucketRead {
            field_id: Address::ZERO,
            version: 1,
            key,
            certs: move_types::EpochCertsV1 {
                epoch: 0,
                protocol_type: move_types::ProtocolType::Dkg,
                certs: move_types::LinkedTable {
                    id: Address::ZERO,
                    size: 0,
                    head: None,
                    tail: None,
                },
                seal: None,
            },
        };
        let rotation = [read(keygen(5, move_types::ProtocolType::KeyRotation))];
        let previous = [read(keygen(4, move_types::ProtocolType::Dkg))];

        assert!(keygen_bucket_resolved(Some(5), &rotation));
        assert!(!keygen_bucket_resolved(Some(5), &previous));
        assert!(keygen_bucket_resolved(None, &[]));
    }
}
