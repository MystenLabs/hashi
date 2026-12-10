// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The lossless object mirror — the production state's update path.
//!
//! The transport is transaction-granular and filtered:
//! `SubscribeTransactions` with an `affected_object == hashi root`
//! filter delivers exactly the Hashi-touching transactions, each
//! rendered with its object set, checkpoint, and position within the
//! checkpoint; `ListTransactions` with the same filter replays history
//! from the watermark cursor, so bootstrap and reconnects are gap-free
//! without rescraping. Transactions arrive in chain order, and the
//! mirror ratchets over `(checkpoint, transaction_index)` so a
//! transaction delivered by both replay and the live stream applies
//! exactly once.
//!
//! Each applied transaction updates `OnchainState`'s `types::Hashi`
//! directly through the route/apply layers; side effects that used to
//! ride the event path come back as transition-derived
//! [`apply::Effect`]s and are acted on here: notifications, the local
//! withdrawal limiter, package-version reconciliation, and the
//! withdrawal duration metrics.
//!
//! The transport requires a server that renders per-transaction object
//! sets on the filtered APIs and populates `Watermark.checkpoint` on
//! subscription frames (Sui v1.76 with the object-set and watermark
//! fixes). Older servers are not supported: the stream fails and the
//! watcher keeps reconnecting rather than degrading to a lossy mode.

use std::time::Duration;

use anyhow::Context as _;
use anyhow::Result;
use anyhow::anyhow;
use futures::StreamExt;
use sui_rpc::Client;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2 as proto;
use sui_rpc::proto::sui::rpc::v2::ListTransactionsRequest;
use sui_rpc::proto::sui::rpc::v2::QueryEndReason;
use sui_rpc::proto::sui::rpc::v2::QueryOptions;
use sui_rpc::proto::sui::rpc::v2::SubscribeTransactionsRequest;
use sui_rpc::proto::sui::rpc::v2::TransactionFilter;
use sui_rpc::proto::sui::rpc::v2::filter::transaction as tx_filter;

use crate::metrics::Metrics;
use crate::withdrawals::withdrawal_limiter_consumption_amount;

use super::Notification;
use super::OnchainState;
use super::apply;
use super::route;
use super::tob_fetch;
use super::types;

/// Reconnect if the stream goes silent this long. The filtered stream
/// emits watermark or cursor progress frames periodically even when
/// nothing matches the filter, so silence genuinely means a broken
/// stream.
const STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(120);

const RECONNECT_DELAY: Duration = Duration::from_secs(5);

/// Read mask for `ExecutedTransaction` frames on the transaction
/// stream and the replay list.
const TX_READ_MASK: [&str; 7] = [
    "digest",
    "checkpoint",
    "transaction_index",
    "timestamp",
    "effects.status",
    "effects.changed_objects",
    "objects.objects.bcs",
];

/// The mirror's transport bookkeeping. The mirrored values themselves
/// live in `OnchainState`; this is everything the loop needs alongside
/// them: the routing table, the per-object index, the delivery
/// ratchet, and the replay cursor.
struct Mirror {
    routing: route::RoutingTable,
    index: route::ObjectIndex,
    /// Checkpoint through which the mirror is complete: every Hashi
    /// transaction at or below it has been applied.
    watermark_checkpoint: u64,
    /// The last applied transaction's `(checkpoint, transaction_index)`.
    /// Transactions are delivered in chain order on every source, so
    /// anything at or below this position has already been applied.
    applied_position: (u64, u64),
    /// Opaque ledger cursor for resuming the transaction replay list;
    /// `None` until the first watermark arrives (replay then starts
    /// from `watermark_checkpoint`).
    watermark_cursor: Option<bytes::Bytes>,
    caught_up: bool,
    nonce_bucket_id_checked: bool,
}

impl Mirror {
    fn from_seed(seed: route::MirrorSeed) -> Self {
        Self {
            routing: seed.routing,
            index: seed.index,
            watermark_checkpoint: seed.heights.floor,
            // The scrape reflects everything through the floor; skip any
            // replayed transaction at or before it.
            applied_position: (seed.heights.floor, u64::MAX),
            watermark_cursor: None,
            caught_up: false,
            nonce_bucket_id_checked: false,
        }
    }
}

fn set_caught_up(state: &OnchainState, mirror: &mut Option<Mirror>, caught_up: bool) {
    if let Some(mirror) = mirror {
        mirror.caught_up = caught_up;
    }
    if let Some(fetch) = state.tob_fetch() {
        fetch.set_caught_up(caught_up);
    }
}

#[tracing::instrument(name = "state_watcher", skip_all)]
pub(super) async fn run(
    sui_rpc_url: String,
    state: OnchainState,
    seed: route::MirrorSeed,
    mut asks: tokio::sync::mpsc::Receiver<tob_fetch::TobAsk>,
    metrics: Option<std::sync::Arc<Metrics>>,
) {
    // The boot scrape seeded both the mirrored state and this
    // bookkeeping; `None` after a failed replay forces a re-bootstrap
    // from a fresh scrape.
    let mut mirror = Some(Mirror::from_seed(seed));
    let mut fetcher = tob_fetch::Fetcher::new();
    loop {
        if let Err(e) = run_transactions(
            &sui_rpc_url,
            &state,
            &mut mirror,
            &mut asks,
            &mut fetcher,
            metrics.as_deref(),
        )
        .await
        {
            tracing::warn!("state watcher stream ended: {e:#}; reconnecting");
        }
        set_caught_up(&state, &mut mirror, false);
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

fn build_client(sui_rpc_url: &str, state: &OnchainState) -> Result<Client> {
    // A fresh client per attempt: re-subscribing on the same channel can
    // reuse a wedged h2 connection — the one whose stream just stalled —
    // and silently hang again. The shared deadline layer bounds the
    // request/handshake awaits (subscribe, each replay list page, the
    // re-bootstrap scrape) that the stall timeout does not cover, while
    // sparing established subscription streams.
    let mut client = crate::sui_rpc_client::new_sui_rpc_client(sui_rpc_url)?;
    if let Some(limit) = state.grpc_max_decoding_message_size() {
        client = client.with_max_decoding_message_size(limit);
    }
    Ok(client)
}

/// Re-bootstrap the mirror from a fresh scrape if a failed replay tore
/// it down. The scraped state is installed wholesale, so the local
/// limiter may have missed fully-signed transitions during the gap —
/// ask the reconcile loop to re-align it.
async fn ensure_bootstrapped(
    client: &Client,
    state: &OnchainState,
    mirror: &mut Option<Mirror>,
    fetcher: &mut tob_fetch::Fetcher,
) -> Result<()> {
    if mirror.is_some() {
        return Ok(());
    }
    // The package history is re-scraped rather than taken from local
    // state: the TOB scrape identifies each bucket's type through it, and
    // a bucket created by a package published during the gap would
    // otherwise stay undecodable by the very scrape that would learn of
    // the upgrade.
    let package_versions = hashi_types::move_types::PackageVersions::new(
        super::scrape_package_versions(client.clone(), state.package_id_original()).await?,
    );
    let (_, hashi, seed) = super::scrape_hashi(
        client.clone(),
        state.hashi_id(),
        state.package_id_original(),
        super::ScrapeFor::Mirror,
        &package_versions,
        state.metrics().map(|m| m.as_ref()),
    )
    .await?;
    let mut seed = seed.context("a mirror scrape must produce a seed")?;
    seed.heights
        .raise_ceiling(super::executed_checkpoint(client).await?);
    tracing::info!(
        floor = seed.heights.floor,
        ceiling = seed.heights.ceiling,
        objects = seed.index.len(),
        "object mirror re-bootstrapped from scrape"
    );
    // An upgrade that landed during the gap produces no cap diff (the
    // scrape installs state wholesale), so no `PackageUpgraded` effect
    // fires; the scraped cap itself carries the latest version pair.
    let latest_package = hashi
        .config
        .upgrade_cap
        .as_ref()
        .map(|cap| (cap.version, cap.package));
    state.close_scrape_gate();
    state.replace_package_versions(package_versions);
    state.replace_hashi_state(hashi);
    state.reconcile_deposit_tracker();
    match latest_package {
        Some((1, package)) if package != state.package_id_original() => tracing::warn!(
            %package,
            "the scraped root's upgrade cap names another package as version 1; keeping the configured id"
        ),
        Some((version, package)) => state.add_package_version(version, package),
        None => {}
    }
    // A reset, not an advance: the scrape replaced the state wholesale,
    // so the watermark must say exactly what the scrape covers — even
    // if that is below where the mirror was before the replay failure.
    state.reset_state_watermark(seed.heights.floor);
    state.set_scrape_ceiling(seed.heights.ceiling);
    *mirror = Some(Mirror::from_seed(seed));
    fetcher.reset(state);
    state.request_limiter_reconcile();
    if let Some(metrics) = state.metrics() {
        metrics.watcher_rebootstrap_total.inc();
    }
    Ok(())
}

fn require_mirror(mirror: &mut Option<Mirror>) -> Result<&mut Mirror> {
    mirror
        .as_mut()
        .ok_or_else(|| anyhow!("object mirror missing while frames are flowing"))
}

async fn run_transactions(
    sui_rpc_url: &str,
    state: &OnchainState,
    mirror: &mut Option<Mirror>,
    asks: &mut tokio::sync::mpsc::Receiver<tob_fetch::TobAsk>,
    fetcher: &mut tob_fetch::Fetcher,
    metrics: Option<&Metrics>,
) -> Result<()> {
    set_caught_up(state, mirror, false);
    let mut client = build_client(sui_rpc_url, state)?;
    let filter = TransactionFilter::matching(tx_filter::affected_object(state.hashi_id()));

    let mut subscribe_request = SubscribeTransactionsRequest::default();
    subscribe_request.read_mask = Some(FieldMask::from_paths(TX_READ_MASK));
    subscribe_request.filter = Some(filter.clone());
    let mut subscription = client
        .subscription_client()
        .subscribe_transactions(subscribe_request)
        .await
        .context("subscribe_transactions failed")?
        .into_inner();

    // Wait for the first frame: it proves the stream is live, and its
    // watermark checkpoint is the subscription's starting coverage
    // point — everything at or before it must come from replay, and
    // the subscription delivers everything after. That makes it
    // exactly the replay target, and — unlike a clock-stream sample —
    // it speaks for this subscription itself, so it cannot be frozen
    // by an outage that severed both streams. The position ratchet
    // absorbs the overlap between replay and stream.
    let first = tokio::time::timeout(STREAM_STALL_TIMEOUT, subscription.next())
        .await
        .context("timed out waiting for the first transaction frame")?
        .context("transaction stream closed before the first frame")??;
    let target = first
        .watermark
        .as_ref()
        .and_then(|watermark| watermark.checkpoint)
        .context("the first transaction frame carried no watermark checkpoint")?;
    ensure_bootstrapped(&client, state, mirror, fetcher).await?;

    if let Err(e) = replay_transactions(&mut client, &filter, state, mirror, metrics, target).await
    {
        // A failed replay leaves an unknowable gap; rebuild.
        state.close_scrape_gate();
        *mirror = None;
        return Err(e).context("transaction replay failed; object mirror reset");
    }
    tracing::info!(
        target,
        "object mirror caught up; consuming the filtered transaction stream"
    );

    handle_tx_frame(
        state,
        require_mirror(mirror)?,
        first.transaction.as_ref(),
        first.watermark.as_ref(),
        metrics,
    )?;
    set_caught_up(state, mirror, true);
    let mut stall = std::pin::pin!(tokio::time::sleep(STREAM_STALL_TIMEOUT));
    loop {
        tokio::select! {
            item = subscription.next() => {
                let response = item.context("transaction stream closed")??;
                handle_tx_frame(
                    state,
                    require_mirror(mirror)?,
                    response.transaction.as_ref(),
                    response.watermark.as_ref(),
                    metrics,
                )?;
                stall
                    .as_mut()
                    .reset(tokio::time::Instant::now() + STREAM_STALL_TIMEOUT);
            }
            () = &mut stall => anyhow::bail!("transaction stream stalled"),
            Some(ask) = asks.recv() => {
                let mirror = require_mirror(mirror)?;
                fetcher.ask(state, mirror.applied_position.0, ask);
            }
            Some(fetched) = fetcher.results.recv() => {
                let mirror = require_mirror(mirror)?;
                fetcher.merge(state, &mut mirror.routing, &mut mirror.index, fetched);
            }
        }
    }
}

/// Replay `ListTransactions` (same filter and mask as the
/// subscription) from the mirror's watermark until coverage reaches
/// `target` — the live stream's starting coverage point.
async fn replay_transactions(
    client: &mut Client,
    filter: &TransactionFilter,
    state: &OnchainState,
    mirror: &mut Option<Mirror>,
    metrics: Option<&Metrics>,
    target: u64,
) -> Result<()> {
    loop {
        let (cursor, floor) = {
            let mirror = require_mirror(mirror)?;
            (mirror.watermark_cursor.clone(), mirror.watermark_checkpoint)
        };
        if floor >= target {
            return Ok(());
        }
        let mut request = ListTransactionsRequest::default();
        request.read_mask = Some(FieldMask::from_paths(TX_READ_MASK));
        // The opaque cursor is authoritative once we have one; the
        // checkpoint floor covers the first pass after bootstrap.
        request.start_checkpoint = cursor.is_none().then_some(floor);
        request.filter = Some(filter.clone());
        request.options = cursor.map(|after| {
            let mut options = QueryOptions::default();
            options.after = Some(after);
            options
        });
        let response = client
            .ledger_client()
            .list_transactions(request)
            .await
            .context("list_transactions failed")?;
        let mut stream = response.into_inner();

        let mut end_reason = None;
        while let Some(item) = stream.next().await {
            let response = item.context("transaction replay stream errored")?;
            handle_tx_frame(
                state,
                require_mirror(mirror)?,
                response.transaction.as_ref(),
                response.watermark.as_ref(),
                metrics,
            )?;
            if let Some(end) = response.end.as_ref() {
                end_reason = end.reason.and_then(|r| QueryEndReason::try_from(r).ok());
            }
        }
        let reached = require_mirror(mirror)?.watermark_checkpoint;
        match end_reason {
            Some(QueryEndReason::LedgerTip) => {
                // LedgerTip is the indexed tip, which may trail execution.
                // Only replay coverage can establish that we reached target;
                // the response's checkpoint-height header cannot prove it.
                if reached >= target {
                    return Ok(());
                }
                // The list index trails the live stream; give it a beat.
                tracing::debug!(target, reached, "replay short of target; retrying");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            // Item or scan limits: resume from the advanced cursor.
            Some(_) => {}
            None => anyhow::bail!("transaction replay stream ended without a QueryEnd frame"),
        }
    }
}

fn advance_watermark(state: &OnchainState, mirror: &mut Mirror, covered: u64) {
    mirror.watermark_checkpoint = mirror.watermark_checkpoint.max(covered);
    state.advance_state_watermark(mirror.watermark_checkpoint);
}

/// Handle one transaction-stream frame: apply the transaction (if the
/// frame carries one and the position ratchet hasn't passed it), then
/// fold in the watermark.
fn handle_tx_frame(
    state: &OnchainState,
    mirror: &mut Mirror,
    tx: Option<&proto::ExecutedTransaction>,
    frame_watermark: Option<&proto::Watermark>,
    metrics: Option<&Metrics>,
) -> Result<()> {
    if let Some(tx) = tx {
        apply_tx_frame(state, mirror, tx, metrics)?;
    }
    if let Some(watermark) = frame_watermark {
        if let Some(cursor) = watermark.cursor.as_ref() {
            mirror.watermark_cursor = Some(cursor.clone());
        }
        if let Some(checkpoint) = watermark.checkpoint {
            if tx.is_none() {
                tracing::debug!(checkpoint, "transaction stream coverage claim");
            }
            advance_watermark(state, mirror, checkpoint);
        }
    }
    Ok(())
}

/// Apply one filtered-stream transaction to the mirror, ratcheting on
/// its `(checkpoint, transaction_index)` position, then act on the
/// transition-derived effects.
fn apply_tx_frame(
    state: &OnchainState,
    mirror: &mut Mirror,
    tx: &proto::ExecutedTransaction,
    metrics: Option<&Metrics>,
) -> Result<()> {
    let Some(view) = apply::TxView::from_proto(tx)? else {
        return Ok(());
    };
    if view.position() <= mirror.applied_position {
        tracing::debug!(position = ?view.position(), "skipping an already-applied transaction");
        return Ok(());
    }
    let out = {
        let mut guard = state.state_mut();
        let state = &mut *guard;
        apply::apply_transaction(
            &mut state.hashi,
            &mut state.package_versions,
            &mut mirror.routing,
            &mut mirror.index,
            &view,
        )
    };
    for (id, type_) in &out.unrouted {
        tracing::warn!(object = %id, r#type = %type_, digest = tx.digest(),
            "object mirror could not route a changed object");
        if let Some(metrics) = metrics {
            metrics.watcher_unrouted_objects_total.inc();
        }
    }
    if !mirror.nonce_bucket_id_checked
        && let Some(&(id, key)) = out.tob_nonce_fields.first()
    {
        mirror.nonce_bucket_id_checked = true;
        let derived = state.tob_bucket_field_id(&key);
        if derived != id {
            tracing::error!(
                %id,
                %derived,
                ?key,
                "a nonce TOB bucket sits away from the object id derived from its key"
            );
            if let Some(metrics) = metrics {
                metrics.watcher_tob_bucket_id_mismatch.set(1);
            }
        }
    }
    mirror.applied_position = view.position();
    // In-order delivery proves everything before this transaction's
    // checkpoint has been delivered, but not that its own checkpoint is
    // complete — a later Hashi transaction of the same checkpoint may
    // still be in flight, and claiming the full checkpoint here would
    // wake `wait_until_checkpoint` waiters (the GC scan gate, the
    // rejoin loop) before it applies. The transaction itself may only
    // claim its predecessor; the frame's own watermark, folded by the
    // caller right after this, claims the full checkpoint exactly when
    // the server has delivered all of it.
    advance_watermark(state, mirror, view.checkpoint.saturating_sub(1));
    if let Some(metrics) = metrics {
        metrics.watcher_applied_txns_total.inc();
        if mirror.caught_up {
            metrics
                .watcher_tob_untracked_writes_total
                .inc_by(out.untracked_tob_writes);
        }
    }
    handle_effects(state, view.timestamp_ms, out.effects);
    Ok(())
}

/// Act on the side effects one applied transaction derived from state
/// transitions. Replay re-derives the same effects in order, and the
/// apply layer's version guards make each transition fire exactly once
/// across replay/live overlap.
fn handle_effects(state: &OnchainState, timestamp_ms: u64, effects: Vec<apply::Effect>) {
    for effect in effects {
        tracing::debug!(?effect, "object mirror effect");
        match effect {
            apply::Effect::ValidatorInfoUpdated(validator) => {
                state.notify(Notification::ValidatorInfoUpdated(validator));
            }
            apply::Effect::ReconfigStarted(epoch) => {
                state.notify(Notification::StartReconfig(epoch));
            }
            apply::Effect::ReconfigAborted(epoch) => {
                if let Some(metrics) = state.metrics() {
                    metrics.reconfig_aborted_total.inc();
                }
                state.notify(Notification::ReconfigAborted(epoch));
            }
            apply::Effect::PackageUpgraded {
                package,
                version: 1,
            } => {
                if package != state.package_id_original() {
                    tracing::warn!(
                        %package,
                        "the root's upgrade cap names another package as version 1; keeping the configured id"
                    );
                }
            }
            apply::Effect::PackageUpgraded { package, version } => {
                // The apply layer already extended the version map
                // under the state guard; this is the operator signal.
                tracing::info!(%package, version, "package upgraded; version map extended");
            }
            apply::Effect::DepositRequestUpserted {
                request_id,
                outpoint,
            } => {
                state.deposit_tracker().upsert_request(request_id, outpoint);
            }
            apply::Effect::DepositRequestRemoved(request_id) => {
                state.deposit_tracker().remove_request(&request_id);
            }
            apply::Effect::WithdrawalTxnFullySigned(txn) => {
                withdrawal_txn_fully_signed(state, timestamp_ms, &txn);
            }
            apply::Effect::WithdrawalTxnConfirmed(txn) => {
                withdrawal_txn_confirmed(state, timestamp_ms, &txn);
            }
            apply::Effect::WithdrawalTxnRemoved(txn) => {
                withdrawal_txn_removed(state, timestamp_ms, &txn);
            }
        }
    }
}

/// A withdrawal transaction became fully signed (2-of-2 witness
/// complete): advance the local limiter and observe pick-to-sign.
///
/// The advance uses the applying transaction's checkpoint timestamp
/// (~sign time) rather than `txn.created_timestamp_ms` (creation time)
/// to stay in lockstep with the guardian's `last_updated_at`. The
/// apply layer emits this transition exactly once per signing (version
/// guards skip replayed and duplicated frames), so no additional
/// idempotency gate is needed.
fn withdrawal_txn_fully_signed(
    state: &OnchainState,
    timestamp_ms: u64,
    txn: &types::WithdrawalTransaction,
) {
    tracing::info!(withdrawal_txn_id = %txn.id, "Withdrawal signatures stored on-chain");
    state
        .state_mut()
        .withdrawal_signed_at_ms
        .insert(txn.id, timestamp_ms);
    if let Some(metrics) = state.metrics() {
        let pick_to_sign = timestamp_ms.saturating_sub(txn.created_timestamp_ms);
        metrics
            .withdrawal_duration_seconds
            .with_label_values(&["pick_to_sign"])
            .observe(Duration::from_millis(pick_to_sign).as_secs_f64());
    }

    let amount_sats = withdrawal_limiter_consumption_amount(txn);
    let timestamp_secs = timestamp_ms / 1000;
    let Some(limiter) = state.local_limiter() else {
        if let Some(metrics) = state.metrics() {
            metrics
                .guardian_limiter_apply_total
                .with_label_values(&[crate::metrics::GUARDIAN_LIMITER_OUTCOME_NO_LIMITER])
                .inc();
        }
        return;
    };
    let seq = limiter.next_seq();
    let result = limiter.apply_consume(seq, timestamp_secs, amount_sats);
    if let Some(metrics) = state.metrics() {
        metrics.record_limiter_apply(&result);
    }
    match &result {
        Ok(()) => {
            if let Some(metrics) = state.metrics() {
                metrics.guardian_limiter_anchor_events_total.inc();
                let view = limiter.view();
                metrics.record_limiter_state(&view.state, &view.config);
            }
            tracing::info!(
                seq,
                amount_sats,
                timestamp_secs,
                withdrawal_txn_id = %txn.id,
                "Local limiter advanced from the on-chain fully-signed transition",
            );
        }
        Err(e) => {
            if let Some(metrics) = state.metrics() {
                metrics.guardian_limiter_drifted.set(1);
            }
            tracing::error!(
                ?e,
                seq,
                withdrawal_txn_id = %txn.id,
                "Local limiter apply_consume failed; node is now drifted from guardian"
            );
        }
    }
}

/// A withdrawal transaction was confirmed in place (the v2 deferred
/// archival: `confirmed_timestamp_ms` set while the txn stays in the
/// in-flight bag): observe the sign-to-confirm and total durations. The
/// later archival move skips them (`withdrawal_txn_removed`).
fn withdrawal_txn_confirmed(
    state: &OnchainState,
    timestamp_ms: u64,
    txn: &types::WithdrawalTransaction,
) {
    tracing::info!(withdrawal_txn_id = %txn.id, "Withdrawal confirmed on-chain");
    let signed_at = state.state_mut().withdrawal_signed_at_ms.remove(&txn.id);
    let Some(metrics) = state.metrics() else {
        return;
    };
    if let Some(signed_at) = signed_at {
        let sign_to_confirm = timestamp_ms.saturating_sub(signed_at);
        metrics
            .withdrawal_duration_seconds
            .with_label_values(&["sign_to_confirm"])
            .observe(Duration::from_millis(sign_to_confirm).as_secs_f64());
    }
    let total = timestamp_ms.saturating_sub(txn.created_timestamp_ms);
    metrics
        .withdrawal_duration_seconds
        .with_label_values(&["total"])
        .observe(Duration::from_millis(total).as_secs_f64());
}

/// A withdrawal transaction left the in-flight bag. Under v1 bytecode
/// the confirm itself archives it, so the sign-to-confirm and total
/// durations are observed here. Under v2 the confirm wrote
/// `confirmed_timestamp_ms` in place and the durations were already
/// observed then (`withdrawal_txn_confirmed`); observing again at the
/// archival move would fold GC latency into the histograms, so an
/// already-confirmed txn only clears its bookkeeping.
fn withdrawal_txn_removed(
    state: &OnchainState,
    timestamp_ms: u64,
    txn: &types::WithdrawalTransaction,
) {
    tracing::info!(withdrawal_txn_id = %txn.id, "Withdrawal transaction left the in-flight bag");
    let signed_at = state.state_mut().withdrawal_signed_at_ms.remove(&txn.id);
    if txn.confirmed_timestamp_ms.is_some() {
        return;
    }
    let Some(metrics) = state.metrics() else {
        return;
    };
    if let Some(signed_at) = signed_at {
        let sign_to_confirm = timestamp_ms.saturating_sub(signed_at);
        metrics
            .withdrawal_duration_seconds
            .with_label_values(&["sign_to_confirm"])
            .observe(Duration::from_millis(sign_to_confirm).as_secs_f64());
    }
    let total = timestamp_ms.saturating_sub(txn.created_timestamp_ms);
    metrics
        .withdrawal_duration_seconds
        .with_label_values(&["total"])
        .observe(Duration::from_millis(total).as_secs_f64());
}
