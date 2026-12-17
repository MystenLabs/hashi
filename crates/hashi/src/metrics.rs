// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use prometheus::Counter;
use prometheus::CounterVec;
use prometheus::Histogram;
use prometheus::HistogramVec;
use prometheus::IntCounter;
use prometheus::IntCounterVec;
use prometheus::IntGauge;
use prometheus::IntGaugeVec;
use prometheus::Registry;
use prometheus::register_counter_vec_with_registry;
use prometheus::register_counter_with_registry;
use prometheus::register_histogram_vec_with_registry;
use prometheus::register_histogram_with_registry;
use prometheus::register_int_counter_vec_with_registry;
use prometheus::register_int_counter_with_registry;
use prometheus::register_int_gauge_vec_with_registry;
use prometheus::register_int_gauge_with_registry;

#[derive(Clone)]
pub struct Metrics {
    // RPC metrics. Visible to `crate::grpc::metrics_layer`, which owns
    // the tower CallbackLayer handlers that write into them.
    pub(crate) inflight_requests: IntGaugeVec,
    pub(crate) requests: IntCounterVec,
    pub(crate) request_latency: HistogramVec,
    pub(crate) request_size_bytes: HistogramVec,
    pub(crate) response_size_bytes: HistogramVec,
    pub(crate) bytes_sent_total: IntCounterVec,
    pub(crate) bytes_received_total: IntCounterVec,
    pub(crate) peer_inflight_at_admission: HistogramVec,
    pub(crate) peer_inflight_max: IntGaugeVec,
    pub peer_requests_shed_total: IntCounterVec,
    pub(crate) peer_inflight_max_bytes: IntGaugeVec,
    pub peer_requests_over_byte_budget_total: IntCounterVec,
    pub peer_requests_too_large_total: IntCounterVec,
    pub(crate) peer_inflight_limit_bytes: IntGauge,
    pub(crate) peer_mpc_work_at_admission: HistogramVec,
    pub peer_mpc_work_shed_total: IntCounterVec,
    pub mpc_unguarded_spawn_blocking_total: IntCounter,
    pub(crate) peer_connections_max: IntGaugeVec,
    pub peer_responses_shed_total: IntCounterVec,
    pub peer_requests_over_connection_limit_total: IntCounterVec,
    pub(crate) peer_first_seen_timestamp_seconds: IntGaugeVec,
    pub(crate) withdrawal_signing_tasks_max: IntGaugeVec,
    pub(crate) withdrawal_signing_refused_total: IntCounterVec,
    pub(crate) peer_store_reads_max: IntGaugeVec,
    pub peer_store_reads_shed_total: IntCounterVec,
    pub(crate) peer_bridge_work_seconds_total: CounterVec,
    pub(crate) peer_mpc_lock_seconds_total: CounterVec,
    pub(crate) peer_bitcoind_places_in_use: IntGaugeVec,
    pub(crate) peer_bitcoind_calls_in_use: IntGaugeVec,
    pub(crate) peer_bitcoind_discoveries_in_use: IntGaugeVec,
    pub(crate) peer_bitcoind_requests_shed_total: IntCounterVec,
    pub(crate) peer_bitcoind_discoveries_refused_total: IntCounterVec,
    pub(crate) kyoto_block_fetch_seconds: Histogram,

    // Per-MPC-protocol body-size metrics.
    pub(crate) mpc_request_size_bytes: HistogramVec,
    pub(crate) mpc_response_size_bytes: HistogramVec,
    pub(crate) mpc_bytes_sent_total: IntCounterVec,
    pub(crate) mpc_bytes_received_total: IntCounterVec,

    // Remote-backup adoption only; this does not report reachability or health.
    backup_remote_configured: IntGauge,
    // Scheduled backup outcomes only; manual saves do not increment these.
    pub(crate) backup_scheduled_local_successes: IntCounter,
    pub(crate) backup_scheduled_remote_successes: IntCounter,
    pub(crate) backup_scheduled_remote_failures: IntCounter,

    // TRM AML screening metrics
    pub trm_enabled: IntGauge,
    pub trm_screenings_total: IntCounterVec,
    pub trm_screening_duration_seconds: HistogramVec,

    // Guardian / local-limiter metrics
    pub guardian_enabled: IntGauge,
    pub guardian_limiter_initialized: IntGauge,
    pub guardian_limiter_drifted: IntGauge,
    pub guardian_limiter_tokens_available: IntGauge,
    pub guardian_limiter_max_capacity: IntGauge,
    pub guardian_limiter_refill_rate_sats_per_sec: IntGauge,
    pub guardian_limiter_next_seq: IntGauge,
    pub guardian_limiter_last_updated_at_seconds: IntGauge,
    pub unknown_caller_refused_total: IntCounterVec,
    pub mpc_rpc_caller_refused_total: IntCounterVec,
    pub mpc_peer_refusals_total: IntCounterVec,
    pub(crate) mpc_peer_refusals_first_timestamp_seconds: IntGaugeVec,
    pub(crate) mpc_refusals_total: IntCounterVec,
    pub mpc_stored_rows_refused_total: IntCounterVec,
    pub(crate) mpc_stored_rows_refused_first_timestamp_seconds: IntGaugeVec,
    pub(crate) mpc_committee_members: IntGauge,
    pub validator_registration_aborts_total: IntCounterVec,
    pub guardian_bootstrap_attempts_total: IntCounter,
    pub guardian_bootstrap_outcomes_total: IntCounterVec,
    pub guardian_limiter_validate_total: IntCounterVec,
    pub guardian_limiter_apply_total: IntCounterVec,
    pub guardian_limiter_anchor_events_total: IntCounter,
    pub guardian_limiter_batch_truncated_total: IntCounter,
    pub guardian_limiter_batch_stuck_head_total: IntCounter,
    pub guardian_finalize_deferred_total: IntCounter,
    pub guardian_limiter_reconciled_total: IntCounter,
    pub guardian_limiter_config_changed_total: IntCounter,
    pub guardian_rpc_total: IntCounterVec,
    pub guardian_rpc_duration_seconds: HistogramVec,

    /// Last guardian committee epoch seen by this node's reconcile, 0 if none yet.
    pub guardian_current_committee_epoch: IntGauge,

    // Lossless object-mirror metrics
    pub watcher_applied_txns_total: IntCounter,
    pub watcher_unrouted_objects_total: IntCounter,
    pub watcher_state_watermark: IntGauge,
    pub watcher_rebootstrap_total: IntCounter,
    pub watcher_tob_untracked_writes_total: IntCounter,
    pub watcher_tob_fetch_recoveries_total: IntCounter,
    pub watcher_tob_bucket_id_mismatch: IntGauge,

    // Onchain boot-scrape metrics
    pub scrape_in_progress: IntGauge,
    pub scrape_pages_total: IntCounterVec,
    pub scrape_entries_total: IntCounterVec,
    pub scrape_container_duration_ms: IntGaugeVec,
    pub scrape_duration_ms: IntGauge,

    // Kyoto (Bitcoin light client) metrics
    pub kyoto_connected_peers: IntGauge,
    pub kyoto_synced: IntGauge,
    pub kyoto_best_height: IntGauge,
    pub kyoto_warnings: IntCounterVec,
    pub kyoto_restarts: IntCounter,
    pub kyoto_blocks_received: IntCounter,
    pub kyoto_reorgs: IntCounter,
    pub kyoto_consecutive_failures: IntGauge,
    pub kyoto_sync_percent: IntGauge,

    // General Sui metrics
    sui_epoch: IntGauge,
    latest_checkpoint_height: IntGauge,
    latest_checkpoint_timestamp_ms: IntGauge,

    // Sui checkpoint verification
    pub sui_checkpoint_verification: IntGauge,
    pub sui_checkpoint_checks_total: IntCounterVec,
    pub sui_verified_checkpoint_height: IntGauge,
    pub sui_verified_checkpoint_timestamp_ms: IntGauge,
    pub sui_verified_committee_epoch: IntGauge,
    pub sui_verified_epoch_disagreements_total: IntCounterVec,
    pub sui_next_epoch_fetches_total: IntCounterVec,
    pub sui_late_window_starts_total: IntCounter,

    // Hashi Onchain state metrics
    epoch: IntGauge,
    committee_total_weight: IntGauge,
    reconfig_in_progress: IntGauge,
    /// Pending reconfigurations torn down by `abort_reconfig`, as observed
    /// on chain whoever submitted it. Worth alerting on: an abort means a
    /// reconfiguration stalled for a whole Sui epoch.
    pub reconfig_aborted_total: IntCounter,
    paused: IntGauge,
    reconfig_hold: IntGauge,
    deposit_queue_size: IntGauge,
    pub deposit_outpoint_confirmations: IntGaugeVec,
    withdrawal_queue_size: IntGaugeVec,
    withdrawal_queue_value: IntGaugeVec,
    withdrawal_oldest_unsigned_age_seconds: IntGauge,
    utxo_pool_size: IntGaugeVec,
    utxo_pool_value: IntGaugeVec,
    utxo_pool_average_age_blocks: IntGauge,
    utxo_pool_oldest_age_blocks: IntGauge,
    proposals: IntGaugeVec,
    num_consumed_presigs: IntGauge,
    treasury_supply: IntGaugeVec,
    package_version_enabled: IntGaugeVec,
    /// The package version this binary is operating at (0 when none is
    /// supported — see `package_version_unsupported`).
    package_version_active: IntGauge,
    /// 1 when this binary supports no live on-chain package version (chain
    /// ahead of the binary); autonomous mutations are halted. 0 otherwise.
    package_version_unsupported: IntGauge,
    /// Highest version in `SUPPORTED_PACKAGE_VERSIONS` — constant per build.
    /// `package_version_active` reads the same for old and new binaries until
    /// the chain upgrades, so only this gauge can count how much of the fleet
    /// already runs a build that implements the next version.
    package_version_supported_max: IntGauge,
    /// Unix seconds of each long-running task's last heartbeat. A stale
    /// entry means that task is wedged or dead inside a process whose other
    /// metrics still look alive.
    task_last_iteration_timestamp_seconds: IntGaugeVec,

    pub(crate) coinbase_deposit_observations_total: IntCounter,
    pub deposits_confirmed_total: IntCounter,
    pub deposits_rejected_utxo_spent: IntCounter,
    pub deposit_lookup_cache_requests_total: IntCounterVec,
    pub leader_approved_deposit_requests_ignored_current: IntGaugeVec,
    pub never_retry_deposit_ids: IntGauge,
    pub withdrawals_finalized_total: IntCounter,
    pub presig_pool_remaining: IntGauge,
    pub sui_tx_submissions_total: IntCounterVec,
    pub sui_tx_refused_total: IntCounter,
    pub sui_tx_coin_payment_refusals_total: IntCounter,
    pub sui_balance: IntGaugeVec,
    pub sui_coin_balance: IntGaugeVec,
    pub sui_address_balance_sweeps_total: IntCounter,
    pub sui_address_balance_objects_swept_total: IntCounter,

    pub is_leader: IntGauge,
    pub leader_checkpoints_total: IntCounter,
    pub leader_retries_total: IntCounterVec,
    pub leader_items_in_backoff: IntGaugeVec,
    pub utxo_selection_attempt_failures_total: IntCounterVec,
    /// Withdrawal builds that fell back to ordinary consolidation ordering
    /// because confirmation-age resolution failed.
    pub utxo_confirmation_age_resolution_failures_total: IntCounter,

    /// Withdrawals skipped because their gross amount exceeds the
    /// guardian's `max_bucket_capacity`. The request stays approved
    /// on-chain (we never auto-reject); operator intervention is
    /// required (raise the cap or have the user cancel).
    pub guardian_limiter_stuck_oversize_skipped_total: IntCounter,
    pub withdrawal_commitment_left_out_total: IntCounterVec,
    pub withdrawal_bitcoin_check_total: IntCounterVec,
    pub withdrawal_bitcoin_check_script_failures_total: IntCounter,
    pub withdrawal_bitcoin_check_latency_seconds: Histogram,
    pub withdrawal_bitcoin_check_blind: IntGauge,

    pub btc_fee_rate_sat_per_kvb: IntGauge,
    pub bitcoind_version: IntGauge,

    pub mpc_sign_duration_seconds: HistogramVec,
    pub mpc_sign_failures_total: IntCounterVec,
    /// Dealer rounds that ended without publishing a certificate.
    pub mpc_dealer_cert_shortfall_total: IntCounterVec,
    pub mpc_dealer_collection_stops_total: IntCounterVec,
    /// Reduced weight a dealer collected above its stopping threshold,
    /// recorded only when that threshold was met.
    pub mpc_dealer_collected_margin_weight: HistogramVec,
    /// Failed `get_partial_signatures` polls by peer.
    pub mpc_partial_sig_poll_failures_total: IntCounterVec,
    /// Signing inputs where a peer's signing nonce differs from ours. Counted
    /// per input before its eval set is inspected, so an empty eval set still
    /// counts; an input the peer omitted entirely is never reached.
    pub mpc_partial_sig_nonce_mismatch_total: IntCounterVec,
    /// Partial signatures that disagreed with the RS-recovered polynomial, by
    /// owner. Counted only when the decoding could blame that owner for them.
    pub mpc_partial_sig_mismatch_total: IntCounterVec,
    /// Partial-signature lists refused at merge, by peer.
    pub mpc_partial_sig_lists_rejected_total: IntCounterVec,
    /// Individual partial signatures dropped at merge, by peer.
    pub mpc_partial_sig_evals_dropped_total: IntCounterVec,
    /// Reader-side rejections of certificates read from TOB.
    pub mpc_certs_rejected_total: IntCounterVec,
    /// Writer-side outcome of publishing a dealer certificate to the TOB.
    pub mpc_cert_publish_total: IntCounterVec,
    /// Reconfiguration runs that produced no key share for this node, by reason.
    pub mpc_reconfig_no_output_total: IntCounterVec,
    /// Rotation attempts where this node was in the previous committee but held no shares to
    /// reshare, so its previous-epoch weight did not reach the rotation.
    pub mpc_rotation_previous_shares_missing_total: IntCounter,
    /// Post-restart key recoveries that found suspicious local state
    pub mpc_recovery_suspicious_total: IntCounter,
    /// Ticks where no DB encryption key matched the current committee record
    pub mpc_committee_key_lost_total: IntCounter,
    /// Snapshot races observed by the lost-key heal (registration landed after
    /// the target committee froze; re-targeted one epoch later)
    pub mpc_key_reregistration_bumps_total: IntCounter,
    pub mpc_manager_epoch: IntGauge,
    pub mpc_avid_rounds_total: IntCounterVec,
    pub mpc_avid_complaints_recovered_total: IntCounter,
    /// Complaints whose response was withheld because the dealer is outside
    /// the complaint response policy. Should never increase: any increase
    /// means a verified complaint about such a dealer reached this node.
    pub mpc_complaints_withheld_total: IntCounter,
    pub mpc_complaints_refused_total: IntCounterVec,
    pub mpc_complaint_callers_flagged_total: IntCounterVec,
    /// Nonce batches abandoned because the checkpoint clock never passed the
    /// accumulation window's cutoff
    pub mpc_nonce_window_cutoff_unreached_total: IntCounter,
    /// Nonce batches abandoned because the on-chain certs never reached the floor
    pub mpc_nonce_fetch_floor_unreached_total: IntCounter,
    pub mpc_nonce_decided_set_exhausted_below_floor_total: IntCounter,
    pub mpc_nonce_decided_set_window_closed_below_floor_total: IntCounter,
    pub mpc_nonce_local_skip_batches_total: IntCounter,
    pub mpc_presig_skipped_batches: IntGauge,
    pub mpc_presig_seal_digest_mismatch_total: IntCounter,
    pub mpc_presig_batch_repair_total: IntCounterVec,
    pub mpc_nonce_cutoff_unsettled_total: IntCounter,
    pub mpc_nonce_size_mismatch_total: IntCounter,
    /// Batch index of the most recent nonce batch this node accepted.
    pub mpc_nonce_batch_index: IntGauge,
    /// Dealer outputs retained in that batch (post-filter), not certs admitted.
    pub mpc_nonce_batch_dealers: IntGauge,

    // MPC profiling metrics
    pub mpc_reconfig_total_duration_seconds: HistogramVec,
    pub mpc_end_reconfig_duration_seconds: HistogramVec,
    db_major_compaction_duration_seconds: HistogramVec,
    db_major_compaction_failures_total: IntCounterVec,
    db_keyspace_disk_bytes: IntGaugeVec,
    db_poisoned: IntGauge,
    db_syncs_total: IntCounter,
    db_sync_seconds_total: Counter,
    pub mpc_prepare_signing_duration_seconds: HistogramVec,
    pub mpc_total_duration_seconds: HistogramVec,
    pub mpc_dealer_crypto_duration_seconds: HistogramVec,
    pub mpc_p2p_broadcast_duration_seconds: HistogramVec,
    pub mpc_cert_publish_duration_seconds: HistogramVec,
    pub mpc_tob_poll_duration_seconds: HistogramVec,
    pub mpc_cert_verify_duration_seconds: HistogramVec,
    pub mpc_message_process_duration_seconds: HistogramVec,
    pub mpc_message_retrieval_duration_seconds: HistogramVec,
    pub mpc_complaint_recovery_duration_seconds: HistogramVec,
    pub mpc_completion_duration_seconds: HistogramVec,
    pub mpc_presig_conversion_duration_seconds: HistogramVec,
    pub mpc_rotation_prepare_previous_duration_seconds: HistogramVec,
    pub mpc_prepare_previous_retrieve_duration_seconds: HistogramVec,
    pub mpc_prepare_previous_reconstruct_duration_seconds: HistogramVec,
    pub mpc_prepare_previous_complaint_recovery_duration_seconds: HistogramVec,
    pub mpc_prepare_previous_complaint_recovery_total: IntCounterVec,
    pub mpc_previous_message_unusable_total: IntCounterVec,
    pub mpc_prepare_previous_fetch_public_output_duration_seconds: HistogramVec,
    pub mpc_sign_partial_gen_duration_seconds: HistogramVec,
    pub mpc_sign_collection_duration_seconds: HistogramVec,
    pub mpc_sign_aggregation_duration_seconds: HistogramVec,
    pub mpc_rpc_handler_process_duration_seconds: HistogramVec,
    pub mpc_party_reduced_weight: IntGauge,
    pub withdrawal_duration_seconds: HistogramVec,
}

const PEER_INFLIGHT_BUCKETS: &[f64] = &[
    1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 96.0, 128.0, 160.0, 192.0, 256.0, 512.0,
];

const LATENCY_SEC_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1., 2.5, 5., 10., 20., 30., 60., 90., 120., 180.,
    300., 600., 1200.,
];

// Hours-scale: sign_to_confirm waits on Bitcoin confirmations, unlike LATENCY_SEC_BUCKETS.
const WITHDRAWAL_PHASE_SEC_BUCKETS: &[f64] = &[
    10., 30., 60., 120., 300., 600., 1200., 1800., 2700., 3600., 5400., 7200., 10800., 14400.,
    21600., 32400., 43200., 64800., 86400., 172800.,
];

pub const MPC_LABEL_DKG: &str = "dkg";
pub const MPC_LABEL_KEY_ROTATION: &str = "key_rotation";
pub const MPC_LABEL_NONCE_GENERATION: &str = "nonce_generation";
pub const MPC_LABEL_SIGNING: &str = "signing";

pub const SIGNING_REFUSAL_COMMITTEE: &str = "committee";
pub const SIGNING_REFUSAL_CAP: &str = "cap";
pub const SIGNING_REFUSAL_BUSY: &str = "busy";
pub const SIGNING_REFUSAL_SHAPE: &str = "shape";
pub const SIGNING_REFUSAL_PAUSED: &str = "paused";
pub const SIGNING_REFUSAL_BINARY_UNSUPPORTED: &str = "binary_unsupported";
pub const SIGNING_REFUSAL_UNSIGNED: &str = "unsigned";
pub const SIGNING_REFUSAL_NOT_OLDEST: &str = "not_oldest";
pub const SIGNING_REFUSAL_CATCHING_UP: &str = "catching_up";
pub const SIGNING_REFUSAL_OVER_CAPACITY: &str = "over_capacity";

const MPC_REFUSAL_REQUEST: &str = "request";
const MPC_REFUSAL_RESPONSE: &str = "response";

pub(crate) const STORED_ROW_LOAD: &str = "load";
pub(crate) const STORED_ROW_READ: &str = "read";
pub(crate) const STORED_ROW_SERVE: &str = "serve";

pub(crate) const CONFIRMATION_STATUS_LABELS: &[&str] = &[
    "unchecked",
    "not_found",
    "mempool",
    "invalid_vout",
    "0",
    "1",
    "2",
    "3",
    "4",
    "5",
    "6_plus",
];

const REDUCED_WEIGHT_BUCKETS: &[f64] = &[
    0., 1., 2., 5., 10., 25., 50., 100., 250., 500., 1000., 2500., 5000.,
];

const MESSAGE_SIZE_BYTES_BUCKETS: &[f64] = &[
    256.,
    1_024.,
    4_096.,
    16_384.,
    65_536.,
    262_144.,
    1_048_576.,
    4_194_304.,
    8_388_608.,
    16_777_216.,
    33_554_432.,
];
/// Calculate the integer-floor average and maximum UTXO ages at `tip_height`.
///
/// Each iterator item corresponds to one UTXO, so multiple outputs from the
/// same transaction are counted independently. A failed height lookup is
/// propagated without publishing a partial sample.
pub(crate) fn calculate_utxo_pool_ages<E>(
    tip_height: u32,
    confirmation_heights: impl IntoIterator<Item = Result<u32, E>>,
) -> Result<(i64, i64), E> {
    let mut count = 0u128;
    let mut total_age = 0u128;
    let mut oldest_age = 0u32;

    for confirmation_height in confirmation_heights {
        let age = tip_height.saturating_sub(confirmation_height?);
        count += 1;
        total_age += u128::from(age);
        oldest_age = oldest_age.max(age);
    }

    if count == 0 {
        return Ok((0, 0));
    }

    let average_age = (total_age / count).min(i64::MAX as u128) as i64;
    let oldest_age = u128::from(oldest_age).min(i64::MAX as u128) as i64;
    Ok((average_age, oldest_age))
}

impl Metrics {
    pub fn new_default() -> Self {
        Self::new(prometheus::default_registry())
    }

    pub fn new(registry: &Registry) -> Self {
        let metrics = Self {
            inflight_requests: register_int_gauge_vec_with_registry!(
                "hashi_inflight_requests",
                "Total in-flight RPC requests per route",
                &["path", "role"],
                registry,
            )
            .unwrap(),
            requests: register_int_counter_vec_with_registry!(
                "hashi_requests",
                "Total RPC requests per route and their http status",
                &["path", "status", "role"],
                registry,
            )
            .unwrap(),
            request_latency: register_histogram_vec_with_registry!(
                "hashi_request_latency",
                "Latency of RPC requests per route",
                &["path", "role"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            request_size_bytes: register_histogram_vec_with_registry!(
                "hashi_request_size_bytes",
                "Size of RPC request bodies in bytes, per route",
                &["path", "role"],
                MESSAGE_SIZE_BYTES_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            response_size_bytes: register_histogram_vec_with_registry!(
                "hashi_response_size_bytes",
                "Size of RPC response bodies in bytes, per route",
                &["path", "role"],
                MESSAGE_SIZE_BYTES_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            bytes_sent_total: register_int_counter_vec_with_registry!(
                "hashi_bytes_sent_total",
                "Total bytes sent from this node over HTTP/gRPC bodies, per route",
                &["path", "role"],
                registry,
            )
            .unwrap(),
            bytes_received_total: register_int_counter_vec_with_registry!(
                "hashi_bytes_received_total",
                "Total bytes received by this node over HTTP/gRPC bodies, per route",
                &["path", "role"],
                registry,
            )
            .unwrap(),
            peer_inflight_at_admission: register_histogram_vec_with_registry!(
                "hashi_peer_inflight_at_admission",
                "In-flight requests a peer held when one more was admitted",
                &["peer"],
                PEER_INFLIGHT_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            peer_inflight_max: register_int_gauge_vec_with_registry!(
                "hashi_peer_inflight_max",
                "Peak in-flight requests per peer since start",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_requests_shed_total: register_int_counter_vec_with_registry!(
                "hashi_peer_requests_shed_total",
                "Requests shed because the peer was at its in-flight limit",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_inflight_max_bytes: register_int_gauge_vec_with_registry!(
                "hashi_peer_inflight_max_bytes",
                "Peak bytes a peer held reserved in one budget since start",
                &["peer", "budget"],
                registry,
            )
            .unwrap(),
            peer_requests_over_byte_budget_total: register_int_counter_vec_with_registry!(
                "hashi_peer_requests_over_byte_budget_total",
                "Requests shed because their declared bytes did not fit the peer's budget",
                &["peer", "budget"],
                registry,
            )
            .unwrap(),
            peer_requests_too_large_total: register_int_counter_vec_with_registry!(
                "hashi_peer_requests_too_large_total",
                "Requests refused because their declared length exceeds the route's limit",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_inflight_limit_bytes: register_int_gauge_with_registry!(
                "hashi_peer_inflight_limit_bytes",
                "Effective per-peer byte budget",
                registry,
            )
            .unwrap(),
            peer_mpc_work_at_admission: register_histogram_vec_with_registry!(
                "hashi_peer_mpc_work_at_admission",
                "MPC work requests a peer held when one more was admitted, by route",
                &["path"],
                PEER_INFLIGHT_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            peer_mpc_work_shed_total: register_int_counter_vec_with_registry!(
                "hashi_peer_mpc_work_shed_total",
                "Requests shed because the peer was at its MPC work limit",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_connections_max: register_int_gauge_vec_with_registry!(
                "hashi_peer_connections_max",
                "Peak connections counted against a peer's connection limit since start",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_responses_shed_total: register_int_counter_vec_with_registry!(
                "hashi_peer_responses_shed_total",
                "Responses shed because they did not fit the peer's byte budget",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_requests_over_connection_limit_total: register_int_counter_vec_with_registry!(
                "hashi_peer_requests_over_connection_limit_total",
                "Requests refused because they arrived on a connection beyond the peer's limit",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_first_seen_timestamp_seconds: register_int_gauge_vec_with_registry!(
                "hashi_peer_first_seen_timestamp_seconds",
                "Unix time this node first saw the peer since start",
                &["peer"],
                registry,
            )
            .unwrap(),
            mpc_unguarded_spawn_blocking_total: register_int_counter_with_registry!(
                "hashi_mpc_unguarded_spawn_blocking_total",
                "MPC blocking work started inline by a request handler that has no MPC work budget",
                registry,
            )
            .unwrap(),
            withdrawal_signing_tasks_max: register_int_gauge_vec_with_registry!(
                "hashi_withdrawal_signing_tasks_max",
                "Peak concurrent withdrawal signing tasks per caller since start",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_store_reads_max: register_int_gauge_vec_with_registry!(
                "hashi_peer_store_reads_max",
                "Peak concurrent store-reading RetrieveMessages per requester since start",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_store_reads_shed_total: register_int_counter_vec_with_registry!(
                "hashi_peer_store_reads_shed_total",
                "RetrieveMessages shed because the requester already held all its store-read permits",
                &["peer"],
                registry,
            )
            .unwrap(),
            withdrawal_signing_refused_total: register_int_counter_vec_with_registry!(
                "hashi_withdrawal_signing_refused_total",
                "SignDepositConfirmation, SignWithdrawalRequestApproval, SignWithdrawalTxConstruction, SignWithdrawalTransaction, SignWithdrawalTxSigning, SignMpcInputSignatures, SignWithdrawalConfirmation and SignGuardianWithdrawalRequest calls refused, and GetPartialSignatures calls refused while paused, by caller and reason (committee, cap, busy, shape, paused, unsigned, not_oldest, catching_up or over_capacity)",
                &["peer", "reason"],
                registry,
            )
            .unwrap(),
            peer_bridge_work_seconds_total: register_counter_vec_with_registry!(
                "hashi_peer_bridge_work_seconds_total",
                "Seconds withdrawal signing and construction jobs ran on the blocking pool, by caller",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_mpc_lock_seconds_total: register_counter_vec_with_registry!(
                "hashi_peer_mpc_lock_seconds_total",
                "Seconds SendMessages and Complain jobs held the MPC manager's write lock, by caller",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_bitcoind_places_in_use: register_int_gauge_vec_with_registry!(
                "hashi_peer_bitcoind_places_in_use",
                "Places in this node's Bitcoin monitor held by each caller's deposit confirmation, construction and withdrawal confirmation requests; a deposit discovery keeps its starter's place until it ends",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_bitcoind_calls_in_use: register_int_gauge_vec_with_registry!(
                "hashi_peer_bitcoind_calls_in_use",
                "Bitcoin Core RPCs running for each caller's requests",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_bitcoind_discoveries_in_use: register_int_gauge_vec_with_registry!(
                "hashi_peer_bitcoind_discoveries_in_use",
                "Deposit discoveries running for each caller's requests",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_bitcoind_requests_shed_total: register_int_counter_vec_with_registry!(
                "hashi_peer_bitcoind_requests_shed_total",
                "Requests refused after waiting out the admit window for a place in this node's Bitcoin monitor, by caller",
                &["peer"],
                registry,
            )
            .unwrap(),
            peer_bitcoind_discoveries_refused_total: register_int_counter_vec_with_registry!(
                "hashi_peer_bitcoind_discoveries_refused_total",
                "Deposit confirmation requests refused because their caller already had as many deposit discoveries running as it may",
                &["peer"],
                registry,
            )
            .unwrap(),
            kyoto_block_fetch_seconds: register_histogram_with_registry!(
                "hashi_kyoto_block_fetch_seconds",
                "Time from asking Kyoto for a block to its answer, queue wait included; a deposit discovery's fetch is recorded when Kyoto answers or drops it, even after the discovery has timed out, and a block scan's fetch abandoned at a timeout, reorg or restart is recorded when it is abandoned",
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_request_size_bytes: register_histogram_vec_with_registry!(
                "hashi_mpc_request_size_bytes",
                "Size of MPC RPC request bodies in bytes, labeled by MPC protocol",
                &["protocol"],
                MESSAGE_SIZE_BYTES_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_response_size_bytes: register_histogram_vec_with_registry!(
                "hashi_mpc_response_size_bytes",
                "Size of MPC RPC response bodies in bytes, labeled by MPC protocol",
                &["protocol"],
                MESSAGE_SIZE_BYTES_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_bytes_sent_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_bytes_sent_total",
                "Total bytes sent in MPC RPC bodies, labeled by MPC protocol",
                &["protocol"],
                registry,
            )
            .unwrap(),
            mpc_bytes_received_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_bytes_received_total",
                "Total bytes received in MPC RPC bodies, labeled by MPC protocol",
                &["protocol"],
                registry,
            )
            .unwrap(),
            backup_remote_configured: register_int_gauge_with_registry!(
                "hashi_backup_remote_configured",
                "Whether a remote backup target is configured (not a health check)",
                registry,
            )
            .unwrap(),
            backup_scheduled_local_successes: register_int_counter_with_registry!(
                "hashi_backup_scheduled_local_successes_total",
                "Scheduled local backup archives successfully published",
                registry,
            )
            .unwrap(),
            backup_scheduled_remote_successes: register_int_counter_with_registry!(
                "hashi_backup_scheduled_remote_successes_total",
                "Scheduled backup archives successfully uploaded to remote storage",
                registry,
            )
            .unwrap(),
            backup_scheduled_remote_failures: register_int_counter_with_registry!(
                "hashi_backup_scheduled_remote_failures_total",
                "Scheduled remote backup stages that failed after local publication",
                registry,
            )
            .unwrap(),
            trm_enabled: register_int_gauge_with_registry!(
                "hashi_trm_enabled",
                "Whether this node screens deposits and withdrawals with TRM Labs (1) or not (0)",
                registry,
            )
            .unwrap(),
            trm_screenings_total: register_int_counter_vec_with_registry!(
                "hashi_trm_screenings_total",
                "TRM screenings by flow and outcome, reused verdicts and budget refusals included \
                 (outcomes: approved, rejected, pending, transient_error, permanent_error)",
                &["flow", "outcome"],
                registry,
            )
            .unwrap(),
            trm_screening_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_trm_screening_duration_seconds",
                "Latency of TRM screenings by flow and outcome, reused verdicts included",
                &["flow", "outcome"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            watcher_applied_txns_total: register_int_counter_with_registry!(
                "hashi_watcher_applied_txns_total",
                "Hashi-relevant transactions applied to the object mirror",
                registry,
            )
            .unwrap(),
            watcher_unrouted_objects_total: register_int_counter_with_registry!(
                "hashi_watcher_unrouted_objects_total",
                "Changed objects the object mirror could not route to a known container",
                registry,
            )
            .unwrap(),
            watcher_state_watermark: register_int_gauge_with_registry!(
                "hashi_watcher_state_watermark",
                "Checkpoint through which the object mirror is complete",
                registry,
            )
            .unwrap(),
            watcher_rebootstrap_total: register_int_counter_with_registry!(
                "hashi_watcher_rebootstrap_total",
                "Times the object mirror was re-bootstrapped from a fresh scrape after a failed \
                 replay (the lossy fallback; reconnects normally recover via replay alone)",
                registry,
            )
            .unwrap(),
            watcher_tob_untracked_writes_total: register_int_counter_with_registry!(
                "hashi_watcher_tob_untracked_writes_total",
                "TOB bucket writes the object mirror left untracked, once it has caught up \
                 with the stream",
                registry,
            )
            .unwrap(),
            watcher_tob_fetch_recoveries_total: register_int_counter_with_registry!(
                "hashi_watcher_tob_fetch_recoveries_total",
                "TOB bucket fetches whose merge applied an object the object mirror lacked",
                registry,
            )
            .unwrap(),
            watcher_tob_bucket_id_mismatch: register_int_gauge_with_registry!(
                "hashi_watcher_tob_bucket_id_mismatch",
                "1 once a TOB bucket id check failed; only a restart clears it",
                registry,
            )
            .unwrap(),

            // Guardian / local-limiter metrics
            guardian_enabled: register_int_gauge_with_registry!(
                "hashi_guardian_enabled",
                "Whether the guardian endpoint is configured for this node (1) or not (0)",
                registry,
            )
            .unwrap(),
            guardian_limiter_initialized: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_initialized",
                "Whether the local guardian-limiter emulator has been seeded from the guardian (1) or not (0)",
                registry,
            )
            .unwrap(),
            guardian_limiter_drifted: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_drifted",
                "Sticky bit set to 1 when the watcher's apply_consume fails — local limiter has lost lockstep with the guardian; cleared only by process restart",
                registry,
            )
            .unwrap(),
            guardian_limiter_tokens_available: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_tokens_available",
                "Tokens currently available in the local guardian-limiter bucket (sats)",
                registry,
            )
            .unwrap(),
            guardian_limiter_max_capacity: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_max_capacity",
                "Maximum bucket capacity of the local guardian-limiter (sats), as configured by the guardian",
                registry,
            )
            .unwrap(),
            guardian_limiter_refill_rate_sats_per_sec: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_refill_rate_sats_per_sec",
                "Refill rate of the local guardian-limiter (sats per second), as configured by the guardian",
                registry,
            )
            .unwrap(),
            guardian_limiter_next_seq: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_next_seq",
                "Next withdrawal sequence number expected by the local guardian-limiter",
                registry,
            )
            .unwrap(),
            guardian_limiter_last_updated_at_seconds: register_int_gauge_with_registry!(
                "hashi_guardian_limiter_last_updated_at_seconds",
                "Unix timestamp (seconds) of the last apply_consume on the local guardian-limiter",
                registry,
            )
            .unwrap(),
            validator_registration_aborts_total: register_int_counter_vec_with_registry!(
                "hashi_validator_registration_aborts_total",
                "Validator registration transactions the chain rejected by aborting, at simulation or execution.",
                &["abort"],
                registry,
            )
            .unwrap(),
            unknown_caller_refused_total: register_int_counter_vec_with_registry!(
                "hashi_unknown_caller_refused_total",
                "Requests refused before the body was decoded, because no registered validator could be resolved. Not counted in hashi_requests.",
                &["reason"],
                registry,
            )
            .unwrap(),
            mpc_rpc_caller_refused_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_rpc_caller_refused_total",
                "MPC RPC calls refused by the committee membership check, by handler, caller and reason",
                &["handler", "peer", "reason"],
                registry,
            )
            .unwrap(),
            mpc_peer_refusals_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_peer_refusals_total",
                "SendMessages and Complain requests refused by the count check or failing to decode after it (side request, each retry counted), and the peer's responses refused by this node's response checks or decode limits (side response, once per call)",
                &["peer", "side"],
                registry,
            )
            .unwrap(),
            mpc_peer_refusals_first_timestamp_seconds: register_int_gauge_vec_with_registry!(
                "hashi_mpc_peer_refusals_first_timestamp_seconds",
                "Unix time of the first refusal counted for the peer and side since start",
                &["peer", "side"],
                registry,
            )
            .unwrap(),
            mpc_refusals_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_refusals_total",
                "The refusals in hashi_mpc_peer_refusals_total, by side, handler, protocol and reason",
                &["side", "handler", "protocol", "reason"],
                registry,
            )
            .unwrap(),
            mpc_stored_rows_refused_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_stored_rows_refused_total",
                "This node's own stored MPC rows refused as unusable, by protocol and phase: load (the bulk loaders), read (the previous-epoch repair walk) or serve (RetrieveMessages)",
                &["protocol", "phase"],
                registry,
            )
            .unwrap(),
            mpc_stored_rows_refused_first_timestamp_seconds: register_int_gauge_vec_with_registry!(
                "hashi_mpc_stored_rows_refused_first_timestamp_seconds",
                "Unix time of the first stored-row refusal counted for the protocol and phase since start",
                &["protocol", "phase"],
                registry,
            )
            .unwrap(),
            mpc_committee_members: register_int_gauge_with_registry!(
                "hashi_mpc_committee_members",
                "Members of the committee of the installed MPC manager",
                registry,
            )
            .unwrap(),
            guardian_bootstrap_attempts_total: register_int_counter_with_registry!(
                "hashi_guardian_bootstrap_attempts_total",
                "Total GetGuardianInfo bootstrap attempts (one per retry)",
                registry,
            )
            .unwrap(),
            guardian_bootstrap_outcomes_total: register_int_counter_vec_with_registry!(
                "hashi_guardian_bootstrap_outcomes_total",
                "Bootstrap outcomes by reason: success, rpc_failure, parse_failure, no_limiter_yet",
                &["outcome"],
                registry,
            )
            .unwrap(),
            guardian_limiter_validate_total: register_int_counter_vec_with_registry!(
                "hashi_guardian_limiter_validate_total",
                "Local-limiter validate_consume calls by outcome and call site",
                &["outcome", "callsite"],
                registry,
            )
            .unwrap(),
            guardian_limiter_apply_total: register_int_counter_vec_with_registry!(
                "hashi_guardian_limiter_apply_total",
                "Local-limiter apply_consume calls by outcome (also covers `no_limiter` watcher events that prevent an apply)",
                &["outcome"],
                registry,
            )
            .unwrap(),
            guardian_limiter_anchor_events_total: register_int_counter_with_registry!(
                "hashi_guardian_limiter_anchor_events_total",
                "Total on-chain fully-signed transitions applied to the local guardian-limiter",
                registry,
            )
            .unwrap(),
            guardian_limiter_batch_truncated_total: register_int_counter_with_registry!(
                "hashi_guardian_limiter_batch_truncated_total",
                "Times the leader's approved batch was truncated by local-limiter capacity (the head fits, the tail does not)",
                registry,
            )
            .unwrap(),
            guardian_limiter_batch_stuck_head_total: register_int_counter_with_registry!(
                "hashi_guardian_limiter_batch_stuck_head_total",
                "Times the head of the leader's approved batch already exceeded local-limiter capacity",
                registry,
            )
            .unwrap(),
            guardian_finalize_deferred_total: register_int_counter_with_registry!(
                "hashi_guardian_finalize_deferred_total",
                "Times the leader deferred a guardian finalize while waiting for the local limiter to catch up to the guardian's consumed seq (prevents stale-seq mismatches)",
                registry,
            )
            .unwrap(),
            guardian_limiter_reconciled_total: register_int_counter_with_registry!(
                "hashi_guardian_limiter_reconciled_total",
                "Local limiter reconciled to the guardian after a stall (recovers events dropped across a checkpoint-subscription reconnect)",
                registry,
            )
            .unwrap(),
            guardian_limiter_config_changed_total: register_int_counter_with_registry!(
                "hashi_guardian_limiter_config_changed_total",
                "Times the local limiter adopted a changed guardian limiter policy, i.e. a \
                 guardian re-provision installed a different refill rate or bucket capacity",
                registry,
            )
            .unwrap(),
            guardian_rpc_total: register_int_counter_vec_with_registry!(
                "hashi_guardian_rpc_total",
                "Outbound RPC calls to the guardian by method and outcome \
                 (outcomes: ok, seq_mismatch, rate_limited, unavailable, parse_error, signature_error)",
                &["method", "outcome"],
                registry,
            )
            .unwrap(),
            guardian_rpc_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_guardian_rpc_duration_seconds",
                "Latency of outbound RPC calls to the guardian by method and outcome",
                &["method", "outcome"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            guardian_current_committee_epoch: register_int_gauge_with_registry!(
                "hashi_guardian_current_committee_epoch",
                "Last guardian committee epoch seen by this node's reconcile, 0 if none yet",
                registry,
            )
            .unwrap(),

            // Kyoto metrics
            kyoto_connected_peers: register_int_gauge_with_registry!(
                "hashi_kyoto_connected_peers",
                "Number of currently connected Bitcoin P2P peers",
                registry,
            )
            .unwrap(),
            kyoto_synced: register_int_gauge_with_registry!(
                "hashi_kyoto_synced",
                "Whether the Kyoto light client is fully synced (1) or not (0)",
                registry,
            )
            .unwrap(),
            kyoto_best_height: register_int_gauge_with_registry!(
                "hashi_kyoto_best_height",
                "Best known Bitcoin block height from the Kyoto light client",
                registry,
            )
            .unwrap(),
            kyoto_warnings: register_int_counter_vec_with_registry!(
                "hashi_kyoto_warnings_total",
                "Total Kyoto warnings by type",
                &["type"],
                registry,
            )
            .unwrap(),
            kyoto_restarts: register_int_counter_with_registry!(
                "hashi_kyoto_restarts_total",
                "Total number of Kyoto node restarts due to connectivity loss",
                registry,
            )
            .unwrap(),
            kyoto_blocks_received: register_int_counter_with_registry!(
                "hashi_kyoto_blocks_received_total",
                "Total number of Bitcoin blocks received by the Kyoto light client",
                registry,
            )
            .unwrap(),
            kyoto_reorgs: register_int_counter_with_registry!(
                "hashi_kyoto_reorgs_total",
                "Total number of Bitcoin chain reorganizations observed",
                registry,
            )
            .unwrap(),
            kyoto_consecutive_failures: register_int_gauge_with_registry!(
                "hashi_kyoto_consecutive_failures",
                "Current number of consecutive peer connection failures",
                registry,
            )
            .unwrap(),
            kyoto_sync_percent: register_int_gauge_with_registry!(
                "hashi_kyoto_sync_percent",
                "Compact block filter sync progress (0-100)",
                registry,
            )
            .unwrap(),

            // Onchain boot-scrape metrics
            scrape_in_progress: register_int_gauge_with_registry!(
                "hashi_onchain_scrape_in_progress",
                "Whether a full on-chain state scrape is currently running (1) or not (0)",
                registry,
            )
            .unwrap(),
            scrape_pages_total: register_int_counter_vec_with_registry!(
                "hashi_onchain_scrape_pages_total",
                "Dynamic-field pages fetched by the on-chain state scrape, by container",
                &["container"],
                registry,
            )
            .unwrap(),
            scrape_entries_total: register_int_counter_vec_with_registry!(
                "hashi_onchain_scrape_entries_total",
                "Dynamic-field entries fetched by the on-chain state scrape, by container",
                &["container"],
                registry,
            )
            .unwrap(),
            scrape_container_duration_ms: register_int_gauge_vec_with_registry!(
                "hashi_onchain_scrape_container_duration_ms",
                "Wall-clock time of the last completed scrape walk, by container",
                &["container"],
                registry,
            )
            .unwrap(),
            scrape_duration_ms: register_int_gauge_with_registry!(
                "hashi_onchain_scrape_duration_ms",
                "Wall-clock time of the last completed full on-chain scrape",
                registry,
            )
            .unwrap(),

            epoch: register_int_gauge_with_registry!(
                "hashi_epoch",
                "current hashi epoch",
                registry,
            )
            .unwrap(),
            committee_total_weight: register_int_gauge_with_registry!(
                "hashi_committee_total_weight",
                "Total voting weight of the whole current committee, not this \
                 node's share; 0 when no committee is known",
                registry,
            )
            .unwrap(),
            sui_epoch: register_int_gauge_with_registry!(
                "hashi_sui_epoch",
                "current sui epoch from latest checkpoint",
                registry,
            )
            .unwrap(),
            reconfig_in_progress: register_int_gauge_with_registry!(
                "hashi_reconfig_in_progress",
                "whether a reconfiguration is in progress (1) or not (0)",
                registry,
            )
            .unwrap(),
            reconfig_aborted_total: register_int_counter_with_registry!(
                "hashi_reconfig_aborted_total",
                "Pending reconfigurations torn down by abort_reconfig, as observed on chain \
                 (submitted by this node, another node, or an operator).",
                registry,
            )
            .unwrap(),
            paused: register_int_gauge_with_registry!(
                "hashi_paused",
                "whether the system is paused (1) or not (0)",
                registry,
            )
            .unwrap(),
            reconfig_hold: register_int_gauge_with_registry!(
                "hashi_reconfig_hold",
                "whether governance holds reconfiguration via the onchain reconfig_hold config \
                 flag (1) or not (0); while set, start_reconfig is refused on chain",
                registry,
            )
            .unwrap(),
            latest_checkpoint_height: register_int_gauge_with_registry!(
                "hashi_latest_checkpoint_height",
                "latest processed sui checkpoint height",
                registry,
            )
            .unwrap(),
            latest_checkpoint_timestamp_ms: register_int_gauge_with_registry!(
                "hashi_latest_checkpoint_timestamp_ms",
                "timestamp of latest processed checkpoint in ms",
                registry,
            )
            .unwrap(),
            sui_checkpoint_verification: register_int_gauge_with_registry!(
                "hashi_sui_checkpoint_verification",
                "sui checkpoint signature checks: -1 failed, 0 off, 1 shadow, 2 enforce",
                registry,
            )
            .unwrap(),
            sui_checkpoint_checks_total: register_int_counter_vec_with_registry!(
                "hashi_sui_checkpoint_checks_total",
                "sui checkpoints the clock received, by check result",
                &["result"],
                registry,
            )
            .unwrap(),
            sui_verified_checkpoint_height: register_int_gauge_with_registry!(
                "hashi_sui_verified_checkpoint_height",
                "newest verified sui checkpoint height",
                registry,
            )
            .unwrap(),
            sui_verified_checkpoint_timestamp_ms: register_int_gauge_with_registry!(
                "hashi_sui_verified_checkpoint_timestamp_ms",
                "timestamp of newest verified sui checkpoint in ms",
                registry,
            )
            .unwrap(),
            sui_verified_committee_epoch: register_int_gauge_with_registry!(
                "hashi_sui_verified_committee_epoch",
                "newest sui epoch whose committee the node holds",
                registry,
            )
            .unwrap(),
            sui_verified_epoch_disagreements_total: register_int_counter_vec_with_registry!(
                "hashi_sui_verified_epoch_disagreements_total",
                "sui epochs the endpoint supplied that verified checkpoints don't support, by read",
                &["read"],
                registry,
            )
            .unwrap(),
            sui_next_epoch_fetches_total: register_int_counter_vec_with_registry!(
                "hashi_sui_next_epoch_fetches_total",
                "on-demand fetches of the next sui epoch's committee, by result",
                &["result"],
                registry,
            )
            .unwrap(),
            sui_late_window_starts_total: register_int_counter_with_registry!(
                "hashi_sui_late_window_starts_total",
                "sui transaction windows starting past the newest verified committee, with at most \
                 one on-demand fetch; enforcement refuses them",
                registry,
            )
            .unwrap(),
            deposit_queue_size: register_int_gauge_with_registry!(
                "hashi_deposit_queue_size",
                "number of pending deposit requests",
                registry,
            )
            .unwrap(),
            deposit_outpoint_confirmations: register_int_gauge_vec_with_registry!(
                "hashi_deposit_outpoint_confirmations",
                "Pending deposit outpoints bucketed by their transaction status (and block confirmations) on Bitcoin. \
                 The `status` label is one of: unchecked, not_found, mempool, invalid_vout, 0, 1, 2, 3, 4, 5, 6_plus.",
                &["status"],
                registry,
            )
            .unwrap(),
            withdrawal_queue_size: register_int_gauge_vec_with_registry!(
                "hashi_withdrawal_queue_size",
                "number of withdrawal requests by status",
                &["status"],
                registry,
            )
            .unwrap(),
            withdrawal_queue_value: register_int_gauge_vec_with_registry!(
                "hashi_withdrawal_queue_value",
                "total value of withdrawal requests by status and coin type in satoshis",
                &["status", "coin_type"],
                registry,
            )
            .unwrap(),
            withdrawal_oldest_unsigned_age_seconds: register_int_gauge_with_registry!(
                "hashi_withdrawal_oldest_unsigned_age_seconds",
                "How long the oldest unsigned withdrawal has been waiting, in seconds. \
                 New withdrawals wait behind it.",
                registry,
            )
            .unwrap(),
            utxo_pool_size: register_int_gauge_vec_with_registry!(
                "hashi_utxo_pool_size",
                "number of UTXOs in the pool by status",
                &["status"],
                registry,
            )
            .unwrap(),
            utxo_pool_value: register_int_gauge_vec_with_registry!(
                "hashi_utxo_pool_value",
                "value of UTXOs in the pool in satoshis by status",
                &["status"],
                registry,
            )
            .unwrap(),
            utxo_pool_average_age_blocks: register_int_gauge_with_registry!(
                "hashi_utxo_pool_average_age_blocks",
                "Average age in Bitcoin blocks of unlocked, confirmation-threshold-confirmed UTXOs",
                registry,
            )
            .unwrap(),
            utxo_pool_oldest_age_blocks: register_int_gauge_with_registry!(
                "hashi_utxo_pool_oldest_age_blocks",
                "Age in Bitcoin blocks of the oldest unlocked, confirmation-threshold-confirmed UTXO",
                registry,
            )
            .unwrap(),
            proposals: register_int_gauge_vec_with_registry!(
                "hashi_proposals",
                "number of active proposals by type",
                &["type"],
                registry,
            )
            .unwrap(),
            num_consumed_presigs: register_int_gauge_with_registry!(
                "hashi_num_consumed_presigs",
                "number of consumed presignatures",
                registry,
            )
            .unwrap(),
            treasury_supply: register_int_gauge_vec_with_registry!(
                "hashi_treasury_supply",
                "supply of each treasury cap by coin type",
                &["coin_type"],
                registry,
            )
            .unwrap(),
            package_version_enabled: register_int_gauge_vec_with_registry!(
                "hashi_package_version_enabled",
                "enabled package versions (1 = enabled)",
                &["version", "package_id"],
                registry,
            )
            .unwrap(),
            package_version_active: register_int_gauge_with_registry!(
                "hashi_package_version_active",
                "package version this binary is operating at (0 = none supported)",
                registry,
            )
            .unwrap(),
            package_version_unsupported: register_int_gauge_with_registry!(
                "hashi_package_version_unsupported",
                "1 = binary supports no live on-chain version (mutations halted), 0 = ok",
                registry,
            )
            .unwrap(),
            package_version_supported_max: register_int_gauge_with_registry!(
                "hashi_package_version_supported_max",
                "highest package version this build implements (fleet rollout census)",
                registry,
            )
            .unwrap(),
            task_last_iteration_timestamp_seconds: register_int_gauge_vec_with_registry!(
                "hashi_task_last_iteration_timestamp_seconds",
                "unix seconds of each task's last heartbeat; stale = task wedged",
                &["task"],
                registry,
            )
            .unwrap(),
            coinbase_deposit_observations_total: register_int_counter_with_registry!(
                "hashi_coinbase_deposit_observations_total",
                "Total times a tracked deposit outpoint was classified as a coinbase output",
                registry,
            )
            .unwrap(),
            deposits_confirmed_total: register_int_counter_with_registry!(
                "hashi_deposits_confirmed_total",
                "Total number of deposits successfully confirmed on Sui",
                registry,
            )
            .unwrap(),
            deposits_rejected_utxo_spent: register_int_counter_with_registry!(
                "hashi_deposits_rejected_utxo_spent_total",
                "Deposit requests rejected because the UTXO was already spent",
                registry,
            )
            .unwrap(),
            deposit_lookup_cache_requests_total: register_int_counter_vec_with_registry!(
                "hashi_deposit_lookup_cache_requests_total",
                "Total deposit lookup cache requests by cache and result",
                &["cache", "result"],
                registry,
            )
            .unwrap(),
            leader_approved_deposit_requests_ignored_current: register_int_gauge_vec_with_registry!(
                "hashi_leader_approved_deposit_requests_ignored_current",
                "Number of approved deposit requests currently ignored by this leader",
                &["reason"],
                registry,
            )
            .unwrap(),
            never_retry_deposit_ids: register_int_gauge_with_registry!(
                "hashi_never_retry_deposit_ids",
                "Number of deposit requests currently marked as never retry by the leader",
                registry,
            )
            .unwrap(),
            withdrawals_finalized_total: register_int_counter_with_registry!(
                "hashi_withdrawals_finalized_total",
                "Total number of withdrawals successfully finalized on Sui",
                registry,
            )
            .unwrap(),
            presig_pool_remaining: register_int_gauge_with_registry!(
                "hashi_presig_pool_remaining",
                "Number of presignatures remaining in the local MPC signing pool",
                registry,
            )
            .unwrap(),
            sui_tx_submissions_total: register_int_counter_vec_with_registry!(
                "hashi_sui_tx_submissions_total",
                "Total Sui transaction submissions by operation and outcome",
                &["operation", "status"],
                registry,
            )
            .unwrap(),
            sui_tx_refused_total: register_int_counter_with_registry!(
                "hashi_sui_tx_refused_total",
                "Sui transactions this node refused to sign because the endpoint's simulation \
                 changed the transaction the node built, or chose gas or expiry outside the \
                 node's limits, counted per attempt. A node call whose only fault is a coin \
                 payment is counted in hashi_sui_tx_coin_payment_refusals_total instead",
                registry,
            )
            .unwrap(),
            sui_tx_coin_payment_refusals_total: register_int_counter_with_registry!(
                "hashi_sui_tx_coin_payment_refusals_total",
                "Node calls this node refused to sign because the endpoint's simulation paid \
                 them with coins instead of the address balance, counted per attempt. Each \
                 wakes the sweeper",
                registry,
            )
            .unwrap(),
            sui_balance: register_int_gauge_vec_with_registry!(
                "hashi_sui_balance",
                "Operator gas wallet SUI balance in MIST, totaled across owned \
                 coins and the address balance. Labeled with the operator \
                 address that pays gas, so a low-balance alert names the \
                 wallet to top up. One series per node.",
                &["address"],
                registry,
            )
            .unwrap(),
            sui_coin_balance: register_int_gauge_vec_with_registry!(
                "hashi_sui_coin_balance",
                "The part of hashi_sui_balance held in coins rather than the address balance, \
                 in MIST, labeled like it. -1 until the first successful sample.",
                &["address"],
                registry,
            )
            .unwrap(),
            sui_address_balance_sweeps_total: register_int_counter_with_registry!(
                "hashi_sui_address_balance_sweeps_total",
                "Total completed non-empty sweeps of operator-owned SUI coin objects into the \
                 address balance",
                registry,
            )
            .unwrap(),
            sui_address_balance_objects_swept_total: register_int_counter_with_registry!(
                "hashi_sui_address_balance_objects_swept_total",
                "Total operator-owned SUI coin objects included in completed address-balance \
                 sweeps",
                registry,
            )
            .unwrap(),
            is_leader: register_int_gauge_with_registry!(
                "hashi_is_leader",
                "Whether this node is the current leader (1) or not (0)",
                registry,
            )
            .unwrap(),
            leader_checkpoints_total: register_int_counter_with_registry!(
                "hashi_leader_checkpoints_total",
                "Sui checkpoints this node observed while acting as leader",
                registry,
            )
            .unwrap(),
            leader_retries_total: register_int_counter_vec_with_registry!(
                "hashi_leader_retries_total",
                "Total leader retry attempts by operation and error kind",
                &["operation", "error_kind"],
                registry,
            )
            .unwrap(),
            leader_items_in_backoff: register_int_gauge_vec_with_registry!(
                "hashi_leader_items_in_backoff",
                "Number of requests currently in retry backoff by operation",
                &["operation"],
                registry,
            )
            .unwrap(),
            utxo_selection_attempt_failures_total: register_int_counter_vec_with_registry!(
                "hashi_utxo_selection_attempt_failures_total",
                "Failed UTXO selection attempts by concrete selector error kind",
                &["error_kind"],
                registry,
            )
            .unwrap(),
            utxo_confirmation_age_resolution_failures_total: register_int_counter_with_registry!(
                "hashi_utxo_confirmation_age_resolution_failures_total",
                "Withdrawal builds that used ordinary consolidation order because UTXO confirmation-age resolution failed",
                registry,
            )
            .unwrap(),
            guardian_limiter_stuck_oversize_skipped_total: register_int_counter_with_registry!(
                "hashi_guardian_limiter_stuck_oversize_skipped_total",
                "Withdrawal requests skipped because their amount exceeds the limiter's max bucket capacity",
                registry,
            )
            .unwrap(),
            withdrawal_commitment_left_out_total: register_int_counter_vec_with_registry!(
                "hashi_withdrawal_commitment_left_out_total",
                "Times the leader's commit check refused a request or input in a batch it was \
                 building.",
                &["item", "reason"],
                registry,
            )
            .unwrap(),
            withdrawal_bitcoin_check_total: register_int_counter_vec_with_registry!(
                "hashi_withdrawal_bitcoin_check_total",
                "Finalize requests checked with bitcoind, by result.",
                &["result"],
                registry,
            )
            .unwrap(),
            withdrawal_bitcoin_check_script_failures_total: register_int_counter_with_registry!(
                "hashi_withdrawal_bitcoin_check_script_failures_total",
                "Script failures bitcoind reported for signed withdrawals, once per answer.",
                registry,
            )
            .unwrap(),
            withdrawal_bitcoin_check_latency_seconds: register_histogram_with_registry!(
                "hashi_withdrawal_bitcoin_check_latency_seconds",
                "Latency of a finalize check's testmempoolaccept call, in seconds.",
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            withdrawal_bitcoin_check_blind: register_int_gauge_with_registry!(
                "hashi_withdrawal_bitcoin_check_blind",
                "1 when a probe shows bitcoind cannot check withdrawals, 0 once a spend probe \
                 passed, -1 before that.",
                registry,
            )
            .unwrap(),
            btc_fee_rate_sat_per_kvb: register_int_gauge_with_registry!(
                "hashi_btc_fee_rate_sat_per_kvb",
                "Current estimated Bitcoin fee rate in sat/kvB used for withdrawals",
                registry,
            )
            .unwrap(),
            bitcoind_version: register_int_gauge_with_registry!(
                "hashi_bitcoind_version",
                "Version of the connected bitcoind from getnetworkinfo, e.g. 320100 for 32.1",
                registry,
            )
            .unwrap(),
            mpc_sign_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_sign_duration_seconds",
                "Duration of MPC signing operations",
                &["outcome"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_sign_failures_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_sign_failures_total",
                "Total MPC signing failures by reason",
                &["reason"],
                registry,
            )
            .unwrap(),
            mpc_nonce_size_mismatch_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_size_mismatch_total",
                "AVID nonce batches refused because their built size differs from what the \
                 served cert list implies.",
                registry,
            )
            .unwrap(),
            mpc_dealer_cert_shortfall_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_dealer_cert_shortfall_total",
                "Dealer rounds that fell short of their cert quorum. Excludes rounds that reached \
                 quorum and then failed to publish, which return an error and are not counted here",
                &["protocol"],
                registry,
            )
            .unwrap(),
            mpc_dealer_collection_stops_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_dealer_collection_stops_total",
                "Why a dealer stopped collecting: drained (every send resolved, including \
                 peers that failed every retry), grace (straggler window expired after the \
                 threshold), ceiling (hit the hard cap, quorum reached or not)",
                &["protocol", "reason"],
                registry,
            )
            .unwrap(),
            mpc_dealer_collected_margin_weight: register_histogram_vec_with_registry!(
                "hashi_mpc_dealer_collected_margin_weight",
                "Reduced weight collected above the dealer's stopping threshold.",
                &["protocol"],
                REDUCED_WEIGHT_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_partial_sig_poll_failures_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_partial_sig_poll_failures_total",
                "Failed get_partial_signatures polls by peer (the peer is then cooled down)",
                &["peer"],
                registry,
            )
            .unwrap(),
            mpc_partial_sig_nonce_mismatch_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_partial_sig_nonce_mismatch_total",
                "Signing inputs where a peer's signing nonce differs from ours, so whatever \
                 partials it sent for them are discarded.",
                &["peer"],
                registry,
            )
            .unwrap(),
            mpc_partial_sig_evals_dropped_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_partial_sig_evals_dropped_total",
                "Partial signatures dropped at merge, by peer, counted per (input, eval) (index \
                 not owned, or repeated; this alone does not cool the peer)",
                &["peer"],
                registry,
            )
            .unwrap(),
            mpc_partial_sig_lists_rejected_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_partial_sig_lists_rejected_total",
                "Partial-signature lists refused at merge, by peer",
                &["peer"],
                registry,
            )
            .unwrap(),
            mpc_partial_sig_mismatch_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_partial_sig_mismatch_total",
                "Partial signatures the decoding could attribute to their owner, counted only \
                 when enough honest shares were kept to rule out a steered decode; nobody is \
                 excluded on this alone",
                &["peer"],
                registry,
            )
            .unwrap(),
            mpc_avid_rounds_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_avid_rounds_total",
                "AVID nonce rounds consumed, by resolved certificate kind",
                &["kind"],
                registry,
            )
            .unwrap(),
            mpc_avid_complaints_recovered_total: register_int_counter_with_registry!(
                "hashi_mpc_avid_complaints_recovered_total",
                "AVID nonce shares recovered via the complaint protocol",
                registry,
            )
            .unwrap(),
            mpc_complaints_withheld_total: register_int_counter_with_registry!(
                "hashi_mpc_complaints_withheld_total",
                "Verified complaints withheld because the dealer is outside the complaint \
                 response policy",
                registry,
            )
            .unwrap(),
            mpc_complaints_refused_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_complaints_refused_total",
                "Nonce complaint requests refused without verifying them, by caller and reason",
                &["peer", "reason"],
                registry,
            )
            .unwrap(),
            mpc_complaint_callers_flagged_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_complaint_callers_flagged_total",
                "Callers flagged by a provably bad nonce complaint, refused until the epoch ends \
                 or this node restarts, by caller and the check it failed",
                &["peer", "reason"],
                registry,
            )
            .unwrap(),
            mpc_certs_rejected_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_certs_rejected_total",
                "Reader-side rejections of TOB certificates; per-cert multiplier varies by node, excludes peer-driven blame refusals",
                &["protocol", "reason"],
                registry,
            )
            .unwrap(),
            mpc_cert_publish_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_cert_publish_total",
                "Outcome of publishing a dealer certificate to the TOB. Counted once per publish \
                 operation, not once per retry within it.",
                &["protocol", "outcome"],
                registry,
            )
                .unwrap(),
            mpc_reconfig_no_output_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_reconfig_no_output_total",
                "Reconfiguration runs that ended with no key share for this node, by reason.",
                &["protocol", "reason"],
                registry,
            )
                .unwrap(),
            mpc_rotation_previous_shares_missing_total: register_int_counter_with_registry!(
                "hashi_mpc_rotation_previous_shares_missing_total",
                "Rotation attempts where this node was in the previous committee but entered the \
                 rotation holding no previous-epoch shares, so its weight could not be dealt.",
                registry,
            )
            .unwrap(),
            mpc_recovery_suspicious_total: register_int_counter_with_registry!(
                "hashi_mpc_recovery_suspicious_total",
                "Post-restart key recoveries where local state contradicted the on-chain key \
                 (suspicious) and the node observed the epoch",
                registry,
            )
            .unwrap(),
            mpc_key_reregistration_bumps_total: register_int_counter_with_registry!(
                "hashi_mpc_key_reregistration_bumps_total",
                "Snapshot races observed by the lost-key heal (registration landed after the \
                 target committee froze; re-targeted one epoch later)",
                registry,
            )
            .unwrap(),
            mpc_nonce_window_cutoff_unreached_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_window_cutoff_unreached_total",
                "Nonce batches abandoned because the mirror was never observed past the \
                 accumulation window cutoff — a stalled chain clock or a lagging mirror",
                registry,
            )
            .unwrap(),
            mpc_nonce_fetch_floor_unreached_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_fetch_floor_unreached_total",
                "Nonce batches abandoned because the on-chain certified weight never reached \
                 the floor within the wait budget — a fleet-wide dealer shortage, not a \
                 node-local one. Live path only; recovery does not wait for the floor",
                registry,
            )
            .unwrap(),
            mpc_nonce_decided_set_exhausted_below_floor_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_decided_set_exhausted_below_floor_total",
                "AVID nonce batches abandoned because the decided dealer set the sizing walk \
                 produced was under the floor with the cert list exhausted.",
                registry,
            )
            .unwrap(),
            mpc_nonce_decided_set_window_closed_below_floor_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_decided_set_window_closed_below_floor_total",
                "AVID nonce batches abandoned because the accumulation window closed on the \
                 cutoff while the decided dealer set was still under the floor.",
                registry,
            )
            .unwrap(),
            mpc_presig_batch_repair_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_presig_batch_repair_total",
                "Times this node hit a nonce batch the presig cursor outran, by what it did. \
                 Counts the decision, not whether a dealing round published a cert",
                &["outcome"],
                registry,
            )
            .unwrap(),
            mpc_nonce_local_skip_batches_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_local_skip_batches_total",
                "Attempts to build a nonce batch that ended with this node skipping a dealer \
                 for a node-local reason, so the batch cannot match the one its peers built",
                registry,
            )
            .unwrap(),
            mpc_presig_skipped_batches: register_int_gauge_with_registry!(
                "hashi_mpc_presig_skipped_batches",
                "Presig batches of the current epoch whose place this node holds without \
                 having built them, and still retries",
                registry,
            )
            .unwrap(),
            mpc_presig_seal_digest_mismatch_total: register_int_counter_with_registry!(
                "hashi_mpc_presig_seal_digest_mismatch_total",
                "Times this node's dealer set for a presig batch it skipped, or rebuilt on a \
                 retry, differed from the one the batch is sealed or held over",
                registry,
            )
            .unwrap(),
            mpc_nonce_cutoff_unsettled_total: register_int_counter_with_registry!(
                "hashi_mpc_nonce_cutoff_unsettled_total",
                "Nonce batches abandoned because successive reads kept moving the \
                 accumulation window cutoff, so no snapshot could be confirmed",
                registry,
            )
            .unwrap(),
            mpc_nonce_batch_index: register_int_gauge_with_registry!(
                "hashi_mpc_nonce_batch_index",
                "Batch index of the most recent nonce batch this node accepted",
                registry,
            )
            .unwrap(),
            mpc_nonce_batch_dealers: register_int_gauge_with_registry!(
                "hashi_mpc_nonce_batch_dealers",
                "Dealer outputs retained in the most recent accepted nonce batch",
                registry,
            )
            .unwrap(),
            mpc_committee_key_lost_total: register_int_counter_with_registry!(
                "hashi_mpc_committee_key_lost_total",
                "Ticks where no DB encryption or signing key matched the node's current \
                 committee record (replacement keys are registered for the next epoch)",
                registry,
            )
            .unwrap(),
            mpc_manager_epoch: register_int_gauge_with_registry!(
                "hashi_mpc_manager_epoch",
                "Epoch of the MpcManager",
                registry,
            )
            .unwrap(),

            // MPC profiling: reconfig-level
            mpc_reconfig_total_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_reconfig_total_duration_seconds",
                "Duration of full handle_reconfig",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_end_reconfig_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_end_reconfig_duration_seconds",
                "Duration of submit_end_reconfig",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            db_major_compaction_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_db_major_compaction_duration_seconds",
                "Duration of a major compaction, by keyspace",
                &["keyspace"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            db_major_compaction_failures_total: register_int_counter_vec_with_registry!(
                "hashi_db_major_compaction_failures_total",
                "Major compactions that failed, by keyspace \
                 (\"unlink\" is the final rotation that releases the disk)",
                &["keyspace"],
                registry,
            )
            .unwrap(),
            db_keyspace_disk_bytes: register_int_gauge_vec_with_registry!(
                "hashi_db_keyspace_disk_bytes",
                "Bytes of live tables in each database keyspace",
                &["keyspace"],
                registry,
            )
            .unwrap(),
            db_poisoned: register_int_gauge_with_registry!(
                "hashi_db_poisoned",
                "1 once fjall has refused a write for good; only a restart recovers",
                registry,
            )
            .unwrap(),
            db_syncs_total: register_int_counter_with_registry!(
                "hashi_db_syncs_total",
                "Syncs to disk made when storing AVID rows or verified Sui committees, failed ones \
                 included; sampled with the other database metrics",
                registry,
            )
            .unwrap(),
            db_sync_seconds_total: register_counter_with_registry!(
                "hashi_db_sync_seconds_total",
                "Seconds spent in syncs to disk made when storing AVID rows or verified Sui \
                 committees; sampled with the other database metrics",
                registry,
            )
            .unwrap(),
            mpc_prepare_signing_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_prepare_signing_duration_seconds",
                "Duration of prepare_signing",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),

            // MPC profiling: per-phase (labeled by protocol)
            mpc_total_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_total_duration_seconds",
                "End-to-end duration of MPC protocol",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_dealer_crypto_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_dealer_crypto_duration_seconds",
                "Duration of dealer crypto",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_p2p_broadcast_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_p2p_broadcast_duration_seconds",
                "Dealer fan-out duration.",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_cert_publish_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_cert_publish_duration_seconds",
                "Duration of a dealer-certificate publish, covering the whole retry loop.",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_tob_poll_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_tob_poll_duration_seconds",
                "Duration of tob_channel.receive",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_cert_verify_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_cert_verify_duration_seconds",
                "Duration of BLS certificate signature verification",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_message_process_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_message_process_duration_seconds",
                "Duration of AVSS message processing",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_message_retrieval_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_message_retrieval_duration_seconds",
                "Duration of retrieve_dealer_message",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_complaint_recovery_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_complaint_recovery_duration_seconds",
                "Duration of complaint recovery",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_completion_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_completion_duration_seconds",
                "Duration of final aggregation",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_presig_conversion_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_presig_conversion_duration_seconds",
                "Duration of Presignatures::new",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_rotation_prepare_previous_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_rotation_prepare_previous_duration_seconds",
                "Duration of prepare_previous_output",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_prepare_previous_retrieve_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_prepare_previous_retrieve_duration_seconds",
                "Duration of retrieve_missing_previous_messages",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_prepare_previous_reconstruct_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_prepare_previous_reconstruct_duration_seconds",
                "Duration of one reconstruct_previous_output spawn_blocking call inside \
                 the complaint-recovery loop.",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_prepare_previous_complaint_recovery_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_prepare_previous_complaint_recovery_duration_seconds",
                "Duration of one complaint recovery call inside prepare_previous_output.",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_prepare_previous_complaint_recovery_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_prepare_previous_complaint_recovery_total",
                "Total complaint recoveries performed inside prepare_previous_output.",
                &["protocol"],
                registry,
            )
            .unwrap(),
            mpc_previous_message_unusable_total: register_int_counter_vec_with_registry!(
                "hashi_mpc_previous_message_unusable_total",
                "Previous-epoch dealer messages reconstruction reads whose local copy could not \
                 be read or did not match its certificate.",
                &["protocol"],
                registry,
            )
            .unwrap(),
            mpc_prepare_previous_fetch_public_output_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_prepare_previous_fetch_public_output_duration_seconds",
                "Duration of fetch_and_build_public_output.",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),

            // MPC profiling: signing phase breakdown
            mpc_sign_partial_gen_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_sign_partial_gen_duration_seconds",
                "Duration of generate_partial_signatures",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_sign_collection_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_sign_collection_duration_seconds",
                "Time to collect and aggregate partial signatures, including run permit waits",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_sign_aggregation_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_sign_aggregation_duration_seconds",
                "Duration of aggregate_signatures / RS recovery",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),

            mpc_rpc_handler_process_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_mpc_rpc_handler_process_duration_seconds",
                "Duration of process_message in RPC handler",
                &["protocol"],
                LATENCY_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
            mpc_party_reduced_weight: register_int_gauge_with_registry!(
                "hashi_mpc_party_reduced_weight",
                "This party's post-reduction weight in the committee of the epoch its MPC \
                 manager was built for. Reads 0 when this node is not in that committee, \
                 including during a pending reconfig that removes it, when it may still be \
                 signing for the live epoch.",
                registry,
            )
            .unwrap(),
            withdrawal_duration_seconds: register_histogram_vec_with_registry!(
                "hashi_withdrawal_duration_seconds",
                "Duration of withdrawal lifecycle phases.",
                &["phase"],
                WITHDRAWAL_PHASE_SEC_BUCKETS.to_vec(),
                registry,
            )
            .unwrap(),
        };
        metrics.withdrawal_bitcoin_check_blind.set(-1);
        metrics
    }

    /// Publish configuration adoption without contacting remote storage.
    /// The caller must validate the configuration before recording it.
    pub fn record_backup_remote_config(&self, config: &crate::config::Config) {
        self.backup_remote_configured
            .set(i64::from(config.backup_remote.is_some()));
    }

    pub fn record_limiter_state(
        &self,
        state: &hashi_types::guardian::LimiterState,
        config: &hashi_types::guardian::LimiterConfig,
    ) {
        self.guardian_limiter_tokens_available
            .set(state.num_tokens_available as i64);
        self.guardian_limiter_next_seq.set(state.next_seq as i64);
        self.guardian_limiter_last_updated_at_seconds
            .set(state.last_updated_at as i64);
        self.guardian_limiter_max_capacity
            .set(config.max_bucket_capacity as i64);
        self.guardian_limiter_refill_rate_sats_per_sec
            .set(config.refill_rate as i64);
    }

    pub fn record_limiter_validate(
        &self,
        result: &Result<(), crate::guardian_limiter::LocalLimiterError>,
        callsite: &str,
    ) {
        let outcome = limiter_outcome_label(result);
        self.guardian_limiter_validate_total
            .with_label_values(&[outcome, callsite])
            .inc();
    }

    /// `no_limiter` and `broadcast_lagged` paths don't have a `Result` and
    /// must be recorded by the caller.
    pub fn record_limiter_apply(
        &self,
        result: &Result<(), crate::guardian_limiter::LocalLimiterError>,
    ) {
        let outcome = limiter_outcome_label(result);
        self.guardian_limiter_apply_total
            .with_label_values(&[outcome])
            .inc();
    }

    pub fn record_guardian_rpc(&self, method: &str, outcome: &str, elapsed_secs: f64) {
        self.guardian_rpc_total
            .with_label_values(&[method, outcome])
            .inc();
        self.guardian_rpc_duration_seconds
            .with_label_values(&[method, outcome])
            .observe(elapsed_secs);
    }

    pub fn record_trm_screening(
        &self,
        flow: &str,
        result: &Result<crate::trm::Verdict, crate::trm::TrmError>,
        elapsed_secs: f64,
    ) {
        let outcome = trm_outcome_label(result);
        self.trm_screenings_total
            .with_label_values(&[flow, outcome])
            .inc();
        self.trm_screening_duration_seconds
            .with_label_values(&[flow, outcome])
            .observe(elapsed_secs);
    }

    pub fn record_guardian_bootstrap_outcome(&self, outcome: &str) {
        self.guardian_bootstrap_outcomes_total
            .with_label_values(&[outcome])
            .inc();
    }

    pub fn record_sui_address_balance_sweep(&self, coin_objects: usize) {
        self.sui_address_balance_sweeps_total.inc();
        self.sui_address_balance_objects_swept_total
            .inc_by(coin_objects as u64);
    }

    /// Record a liveness heartbeat for a long-running task loop. Alert on
    /// `time() - hashi_task_last_iteration_timestamp_seconds` staleness to
    /// catch a single wedged task inside an otherwise-healthy process.
    pub fn task_heartbeat(&self, task: &str) {
        self.task_last_iteration_timestamp_seconds
            .with_label_values(&[task])
            .set(unix_time_secs());
    }

    pub(crate) fn refusal_counters(&self) -> RefusalCounters {
        RefusalCounters {
            by_peer: self.mpc_peer_refusals_total.clone(),
            first_refused: self.mpc_peer_refusals_first_timestamp_seconds.clone(),
            by_kind: self.mpc_refusals_total.clone(),
        }
    }

    pub(crate) fn stored_row_refusals(&self) -> StoredRowRefusals {
        StoredRowRefusals {
            refused: self.mpc_stored_rows_refused_total.clone(),
            first_refused: self.mpc_stored_rows_refused_first_timestamp_seconds.clone(),
        }
    }

    pub(crate) fn peer_first_seen(&self, peer: &str) {
        let first_seen = self
            .peer_first_seen_timestamp_seconds
            .with_label_values(&[peer]);
        if first_seen.get() == 0 {
            first_seen.set(unix_time_secs());
        }
    }

    pub fn record_major_compaction(&self, keyspace: &crate::db::CompactedKeyspace) {
        let labels = &[keyspace.name];
        self.db_major_compaction_duration_seconds
            .with_label_values(labels)
            .observe(keyspace.elapsed.as_secs_f64());
        if keyspace.error.is_some() {
            self.db_major_compaction_failures_total
                .with_label_values(labels)
                .inc();
        }
    }

    pub fn record_major_compaction_unlink_failure(&self) {
        self.db_major_compaction_failures_total
            .with_label_values(&["unlink"])
            .inc();
    }

    pub fn update_db(&self, db: &crate::db::Database) {
        for (keyspace, bytes) in db.keyspace_disk_space() {
            self.db_keyspace_disk_bytes
                .with_label_values(&[keyspace])
                .set(i64::try_from(bytes).unwrap_or(i64::MAX));
        }
        self.db_poisoned.set(i64::from(db.is_poisoned()));
        let (syncs, sync_time) = db.sync_tallies();
        self.db_syncs_total
            .inc_by(syncs.saturating_sub(self.db_syncs_total.get()));
        self.db_sync_seconds_total
            .inc_by((sync_time.as_secs_f64() - self.db_sync_seconds_total.get()).max(0.0));
    }

    pub fn set_utxo_pool_ages(&self, average_age_blocks: i64, oldest_age_blocks: i64) {
        self.utxo_pool_average_age_blocks.set(average_age_blocks);
        self.utxo_pool_oldest_age_blocks.set(oldest_age_blocks);
    }

    pub fn update_onchain_state(&self, state: &crate::onchain::OnchainState) {
        self.latest_checkpoint_height
            .set(state.latest_checkpoint_height() as i64);
        self.latest_checkpoint_timestamp_ms
            .set(state.latest_checkpoint_timestamp_ms() as i64);
        self.sui_epoch.set(state.latest_checkpoint_epoch() as i64);

        let guard = state.state();
        let hashi = guard.hashi();

        self.epoch.set(hashi.committees.epoch() as i64);
        self.committee_total_weight.set(
            hashi
                .committees
                .current_committee()
                .map_or(0, |c| c.total_weight() as i64),
        );
        self.reconfig_in_progress
            .set(if hashi.committees.pending_epoch_change().is_some() {
                1
            } else {
                0
            });
        self.paused.set(if hashi.config.paused() { 1 } else { 0 });
        self.reconfig_hold
            .set(if hashi.config.reconfig_hold() { 1 } else { 0 });
        self.deposit_queue_size
            .set(hashi.bitcoin().deposit_queue.requests().len() as i64);
        // Four mirrored withdrawal-request states. With deferred archival a
        // request stays in the mirrored `requests` map after commitment (BTC
        // drained) until the archival GC moves it out, so the post-approval
        // states must be split from the actionable queue:
        //   requested                 = awaiting committee approval
        //   approved                  = approved, awaiting commitment into a txn
        //   committed                 = committed into a withdrawal txn that
        //                               is not yet Bitcoin-confirmed
        //   confirmed_pending_archive = the request's withdrawal txn is
        //                               Bitcoin-confirmed, awaiting the
        //                               archival GC. A request carries no
        //                               state of its own past commitment
        //                               (confirm only stamps the txn), so
        //                               this is derived from the txn's
        //                               confirmed timestamp.
        {
            let mut requested = Vec::new();
            let mut approved = Vec::new();
            let mut committed = Vec::new();
            let mut confirmed_pending_archive = Vec::new();
            let txns = hashi.bitcoin().withdrawal_queue.withdrawal_txns();
            for r in hashi.bitcoin().withdrawal_queue.requests().values() {
                match r.withdrawal_txn_id {
                    None if r.is_approved() => approved.push(r),
                    None => requested.push(r),
                    Some(txn_id) if txns.get(&txn_id).is_some_and(|t| t.is_confirmed()) => {
                        confirmed_pending_archive.push(r)
                    }
                    Some(_) => committed.push(r),
                }
            }
            for (label, class) in [
                ("requested", &requested),
                ("approved", &approved),
                ("committed", &committed),
                ("confirmed_pending_archive", &confirmed_pending_archive),
            ] {
                self.withdrawal_queue_size
                    .with_label_values(&[label])
                    .set(class.len() as i64);
                self.withdrawal_queue_value
                    .with_label_values(&[label, "BTC"])
                    .set(class.iter().map(|r| r.btc_amount).sum::<u64>() as i64);
            }
        }
        // Four on-chain withdrawal-txn states, distinguished for operator
        // visibility now that signing spans a multi-checkpoint window and
        // archival is deferred to a batched GC:
        //   confirmed = Bitcoin-confirmed, lingering in `withdrawal_txns`
        //               until the archival GC moves it out. This count is the
        //               archival-backlog signal: a persistently growing value
        //               means the archival GC is stalled.
        //   signed    = fully signed (2-of-2 witness assembled), broadcast-ready
        //   signing   = some inputs MPC-signed but not yet finalized (in progress)
        //   pending   = committed on-chain but no inputs signed yet
        let mut confirmed = Vec::new();
        let mut signed = Vec::new();
        let mut signing = Vec::new();
        let mut pending = Vec::new();
        for w in hashi.bitcoin().withdrawal_queue.withdrawal_txns().values() {
            if w.is_confirmed() {
                confirmed.push(w);
            } else if w.is_fully_signed() {
                signed.push(w);
            } else if w.signing.signed_count() > 0 {
                signing.push(w);
            } else {
                pending.push(w);
            }
        }
        let oldest_unsigned_ms = signing
            .iter()
            .chain(&pending)
            .map(|w| w.created_timestamp_ms)
            .min();
        self.withdrawal_oldest_unsigned_age_seconds.set(
            oldest_unsigned_ms.map_or(0, |created_ms| {
                state
                    .latest_checkpoint_timestamp_ms()
                    .saturating_sub(created_ms)
                    / 1000
            }) as i64,
        );
        for (label, class) in [
            ("confirmed", &confirmed),
            ("signed", &signed),
            ("signing", &signing),
            ("pending", &pending),
        ] {
            self.withdrawal_queue_size
                .with_label_values(&[label])
                .set(class.len() as i64);
            self.withdrawal_queue_value
                .with_label_values(&[label, "BTC"])
                .set(
                    class
                        .iter()
                        .flat_map(|w| &w.withdrawal_outputs)
                        .map(|o| o.amount)
                        .sum::<u64>() as i64,
                );
        }
        // Track three views of utxo_records:
        // - available:         all selectable UTXOs (spent_by = None), whether
        //                      confirmed or not; this is the coin-selection pool
        // - unconfirmed_change: subset of available whose producing withdrawal
        //                      has not yet confirmed on Bitcoin (produced_by =
        //                      Some); useful for gauging mempool chain depth
        // - locked:            committed to a pending withdrawal, awaiting
        //                      Bitcoin confirmation (spent_by = Some)
        let mut available_count = 0i64;
        let mut unconfirmed_change_count = 0i64;
        let mut locked_count = 0i64;
        let mut available_value = 0u64;
        let mut unconfirmed_change_value = 0u64;
        let mut locked_value = 0u64;
        for record in hashi.bitcoin().utxo_pool.utxo_records().values() {
            if record.spent_by.is_some() {
                locked_count += 1;
                locked_value += record.utxo.amount;
            } else {
                available_count += 1;
                available_value += record.utxo.amount;
                if record.produced_by.is_some() {
                    unconfirmed_change_count += 1;
                    unconfirmed_change_value += record.utxo.amount;
                }
            }
        }
        self.utxo_pool_size
            .with_label_values(&["available"])
            .set(available_count);
        self.utxo_pool_size
            .with_label_values(&["unconfirmed_change"])
            .set(unconfirmed_change_count);
        self.utxo_pool_size
            .with_label_values(&["locked"])
            .set(locked_count);
        self.utxo_pool_value
            .with_label_values(&["available"])
            .set(available_value as i64);
        self.utxo_pool_value
            .with_label_values(&["unconfirmed_change"])
            .set(unconfirmed_change_value as i64);
        self.utxo_pool_value
            .with_label_values(&["locked"])
            .set(locked_value as i64);
        {
            use crate::onchain::types::ProposalType;
            let mut counts = std::collections::HashMap::<&str, i64>::new();
            for proposal in hashi.proposals.active().values() {
                *counts.entry(proposal.proposal_type.as_str()).or_default() += 1;
            }
            for label in ProposalType::all_labels() {
                self.proposals
                    .with_label_values(&[label])
                    .set(*counts.get(label).unwrap_or(&0));
            }
        }
        self.num_consumed_presigs
            .set(hashi.num_consumed_presigs as i64);
        for (type_tag, cap) in &hashi.treasury.treasury_caps {
            if let sui_sdk_types::TypeTag::Struct(struct_tag) = type_tag {
                self.treasury_supply
                    .with_label_values(&[struct_tag.name().as_str()])
                    .set(cap.supply as i64);
            }
        }

        self.package_version_enabled.reset();
        for version in &hashi.config.enabled_versions {
            let version_str = version.to_string();
            let package_id_str = guard
                .package_versions()
                .get(*version)
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            self.package_version_enabled
                .with_label_values(&[&version_str, &package_id_str])
                .set(1);
        }

        let support = guard.version_support(crate::constants::SUPPORTED_PACKAGE_VERSIONS);
        self.package_version_active
            .set(support.active_version().map(|v| v as i64).unwrap_or(0));
        self.package_version_unsupported
            .set(i64::from(support.must_halt()));
        self.package_version_supported_max.set(
            crate::constants::SUPPORTED_PACKAGE_VERSIONS
                .iter()
                .copied()
                .max()
                .unwrap_or(0) as i64,
        );
    }
}

// Guardian limiter validate/apply outcome labels.
pub const GUARDIAN_LIMITER_OUTCOME_SUCCESS: &str = "success";
pub const GUARDIAN_LIMITER_OUTCOME_SEQ_MISMATCH: &str = "seq_mismatch";
pub const GUARDIAN_LIMITER_OUTCOME_STALE_TIMESTAMP: &str = "stale_timestamp";
pub const GUARDIAN_LIMITER_OUTCOME_INSUFFICIENT_CAPACITY: &str = "insufficient_capacity";
// Apply-only label (no analogue on validate): watcher saw a
// WithdrawalSigned before the local limiter was bootstrapped.
pub const GUARDIAN_LIMITER_OUTCOME_NO_LIMITER: &str = "no_limiter";

pub const GUARDIAN_LIMITER_CALLSITE_LEADER_PRE_MPC: &str = "leader_pre_mpc";
pub const GUARDIAN_LIMITER_CALLSITE_MPC_SIGNING: &str = "mpc_signing";
// Committee-side limiter re-validation at the finalize cert (the single
// committee gate now that the per-pass MPC-signing check is removed).
pub const GUARDIAN_LIMITER_CALLSITE_FINALIZE_CERT: &str = "finalize_cert";

pub const GUARDIAN_BOOTSTRAP_OUTCOME_SUCCESS: &str = "success";
pub const GUARDIAN_BOOTSTRAP_OUTCOME_RPC_FAILURE: &str = "rpc_failure";
pub const GUARDIAN_BOOTSTRAP_OUTCOME_PARSE_FAILURE: &str = "parse_failure";
pub const GUARDIAN_BOOTSTRAP_OUTCOME_NO_LIMITER_YET: &str = "no_limiter_yet";
pub const GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISMATCH: &str = "btc_key_mismatch";
pub const GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISSING_FROM_INFO: &str = "btc_key_missing_from_info";

pub const GUARDIAN_RPC_METHOD_GET_GUARDIAN_INFO: &str = "get_guardian_info";
pub const GUARDIAN_RPC_METHOD_STANDARD_WITHDRAWAL: &str = "standard_withdrawal";

pub const GUARDIAN_RPC_OUTCOME_OK: &str = "ok";
pub const GUARDIAN_RPC_OUTCOME_SEQ_MISMATCH: &str = "seq_mismatch";
pub const GUARDIAN_RPC_OUTCOME_RATE_LIMITED: &str = "rate_limited";
pub const GUARDIAN_RPC_OUTCOME_UNAVAILABLE: &str = "unavailable";
pub const GUARDIAN_RPC_OUTCOME_PARSE_ERROR: &str = "parse_error";

pub const TRM_FLOW_DEPOSIT: &str = "deposit";
pub const TRM_FLOW_WITHDRAWAL: &str = "withdrawal";

pub const TRM_OUTCOME_APPROVED: &str = "approved";
pub const TRM_OUTCOME_REJECTED: &str = "rejected";
pub const TRM_OUTCOME_PENDING: &str = "pending";
pub const TRM_OUTCOME_TRANSIENT_ERROR: &str = "transient_error";
pub const TRM_OUTCOME_PERMANENT_ERROR: &str = "permanent_error";

fn limiter_outcome_label(
    result: &Result<(), crate::guardian_limiter::LocalLimiterError>,
) -> &'static str {
    use crate::guardian_limiter::LocalLimiterError;
    match result {
        Ok(()) => GUARDIAN_LIMITER_OUTCOME_SUCCESS,
        Err(LocalLimiterError::SeqMismatch { .. }) => GUARDIAN_LIMITER_OUTCOME_SEQ_MISMATCH,
        Err(LocalLimiterError::StaleTimestamp { .. }) => GUARDIAN_LIMITER_OUTCOME_STALE_TIMESTAMP,
        Err(LocalLimiterError::InsufficientCapacity { .. }) => {
            GUARDIAN_LIMITER_OUTCOME_INSUFFICIENT_CAPACITY
        }
    }
}

fn trm_outcome_label(result: &Result<crate::trm::Verdict, crate::trm::TrmError>) -> &'static str {
    use crate::trm::TrmError;
    use crate::trm::Verdict;
    match result {
        Ok(Verdict::Approved) => TRM_OUTCOME_APPROVED,
        Ok(Verdict::Rejected(_)) => TRM_OUTCOME_REJECTED,
        Ok(Verdict::Pending) => TRM_OUTCOME_PENDING,
        Err(TrmError::Transient(_)) => TRM_OUTCOME_TRANSIENT_ERROR,
        Err(TrmError::Permanent(_)) => TRM_OUTCOME_PERMANENT_ERROR,
    }
}

#[derive(Clone)]
pub(crate) struct RefusalCounters {
    by_peer: IntCounterVec,
    first_refused: IntGaugeVec,
    by_kind: IntCounterVec,
}

impl RefusalCounters {
    pub(crate) fn request(
        &self,
        peer: &sui_sdk_types::Address,
        handler: &str,
        protocol: &str,
        reason: &str,
    ) {
        self.record(peer, MPC_REFUSAL_REQUEST, handler, protocol, reason);
    }

    pub(crate) fn response(
        &self,
        peer: &sui_sdk_types::Address,
        handler: &str,
        protocol: &str,
        reason: &str,
    ) {
        self.record(peer, MPC_REFUSAL_RESPONSE, handler, protocol, reason);
    }

    fn record(
        &self,
        peer: &sui_sdk_types::Address,
        side: &str,
        handler: &str,
        protocol: &str,
        reason: &str,
    ) {
        let peer = peer.to_string();
        let refused = self.by_peer.with_label_values(&[&peer, side]);
        if refused.get() == 0 {
            self.first_refused
                .with_label_values(&[&peer, side])
                .set(unix_time_secs());
        }
        refused.inc();
        self.by_kind
            .with_label_values(&[side, handler, protocol, reason])
            .inc();
    }
}

#[derive(Clone)]
pub(crate) struct StoredRowRefusals {
    refused: IntCounterVec,
    first_refused: IntGaugeVec,
}

impl StoredRowRefusals {
    pub(crate) fn record(&self, protocol: &str, phase: &str) {
        let refused = self.refused.with_label_values(&[protocol, phase]);
        if refused.get() == 0 {
            self.first_refused
                .with_label_values(&[protocol, phase])
                .set(unix_time_secs());
        }
        refused.inc();
    }
}

fn unix_time_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn sui_rpc_info_metric(endpoint: &str) -> Box<dyn prometheus::core::Collector> {
    let metric = IntGaugeVec::new(
        prometheus::opts!(
            "hashi_sui_rpc_info",
            "Configured Sui RPC endpoint for this validator"
        ),
        &["endpoint"],
    )
    .unwrap();
    metric.with_label_values(&[endpoint]).set(1);
    Box::new(metric)
}

pub fn sui_rpc_public_endpoint_metric(
    sui_chain_id: &str,
    sui_rpc: &str,
) -> Box<dyn prometheus::core::Collector> {
    let metric = IntGauge::new(
        "hashi_sui_rpc_public_endpoint",
        "1 when this node is on Sui mainnet and its sui-rpc is one of the shared Sui endpoints \
         hashi checks for",
    )
    .unwrap();
    metric.set(i64::from(crate::constants::is_public_sui_mainnet_endpoint(
        sui_chain_id,
        sui_rpc,
    )));
    Box::new(metric)
}

pub fn force_run_as_leader_metric(
    mode: &crate::config::ForceRunAsLeader,
) -> Box<dyn prometheus::core::Collector> {
    use crate::config::ForceRunAsLeader;
    let metric = IntGaugeVec::new(
        prometheus::opts!(
            "hashi_force_run_as_leader",
            "Configured force-run-as-leader override for this validator"
        ),
        &["mode"],
    )
    .unwrap();
    let mode = match mode {
        ForceRunAsLeader::Default => "default",
        ForceRunAsLeader::Always => "always",
        ForceRunAsLeader::Never => "never",
    };
    metric.with_label_values(&[mode]).set(1);
    Box::new(metric)
}

/// Create a metric that measures the uptime from when this metric was constructed.
/// The metric is labeled with:
/// - 'version': binary version, generally be of the format: 'semver-gitrevision'
/// - 'release': the `X.Y` release, from the crate version
/// - 'commit': the git revision the binary was built from
/// - 'network': `mainnet`, `testnet`, or `other`, derived from `sui_chain_id`
/// - the chain ids and Hashi ids this process runs against
pub fn uptime_metric(
    version: &'static str,
    commit: &'static str,
    sui_chain_id: &str,
    bitcoin_chain_id: &str,
    package_id: &str,
    hashi_object_id: &str,
) -> Box<dyn prometheus::core::Collector> {
    let opts = prometheus::opts!("uptime", "uptime of the node service in seconds")
        .variable_label("version")
        .variable_label("release")
        .variable_label("commit")
        .variable_label("network")
        .variable_label("sui_chain_id")
        .variable_label("bitcoin_chain_id")
        .variable_label("package_id")
        .variable_label("hashi_object_id");

    let start_time = std::time::Instant::now();
    let uptime = move || start_time.elapsed().as_secs();
    let metric = prometheus_closure_metric::ClosureMetric::new(
        opts,
        prometheus_closure_metric::ValueType::Counter,
        uptime,
        &[
            version,
            crate::constants::RELEASE,
            commit,
            crate::constants::sui_network_name(sui_chain_id),
            sui_chain_id,
            bitcoin_chain_id,
            package_id,
            hashi_object_id,
        ],
    )
    .unwrap();

    Box::new(metric)
}

const METRICS_ROUTE: &str = "/metrics";
const HEALTH_ROUTE: &str = "/health";
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
// Load delays the heartbeat by seconds, so one this old means the main runtime
// has stopped running tasks.
const MAX_HEARTBEAT_AGE: Duration = Duration::from_secs(120);

// Runs on its own thread so a busy main runtime can't fail the liveness probe.
pub fn start_prometheus_server(
    addr: std::net::SocketAddr,
    registry: Registry,
) -> sui_http::ServerHandle {
    let last_heartbeat = spawn_heartbeat();
    let router = axum::Router::new()
        .route(METRICS_ROUTE, axum::routing::get(metrics))
        .with_state(registry)
        .route(
            HEALTH_ROUTE,
            axum::routing::get(move || health(last_heartbeat.clone())),
        );

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = {
        let _guard = runtime.enter();
        sui_http::Builder::new().serve(addr, router).unwrap()
    };
    std::thread::Builder::new()
        .name("metrics-http".to_owned())
        .spawn(move || runtime.block_on(std::future::pending::<()>()))
        .unwrap();
    server
}

// Spawns onto the caller's runtime, which is the one /health vouches for.
fn spawn_heartbeat() -> Arc<Mutex<Instant>> {
    let last_heartbeat = Arc::new(Mutex::new(Instant::now()));
    let beat = last_heartbeat.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(HEARTBEAT_INTERVAL).await;
            *beat.lock().unwrap() = Instant::now();
        }
    });
    last_heartbeat
}

async fn health(last_heartbeat: Arc<Mutex<Instant>>) -> (http::StatusCode, String) {
    let age = last_heartbeat.lock().unwrap().elapsed();
    if age < MAX_HEARTBEAT_AGE {
        (http::StatusCode::OK, "up".to_owned())
    } else {
        (
            http::StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "main runtime has not run the heartbeat for {}s",
                age.as_secs()
            ),
        )
    }
}

async fn metrics(
    axum::extract::State(registry): axum::extract::State<Registry>,
) -> (http::StatusCode, String) {
    let metrics_families = registry.gather();
    match prometheus::TextEncoder.encode_to_string(&metrics_families) {
        Ok(metrics) => (http::StatusCode::OK, metrics),
        Err(error) => (
            http::StatusCode::INTERNAL_SERVER_ERROR,
            format!("unable to encode metrics: {error}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guardian_limiter::LocalLimiterError;
    use hashi_types::guardian::LimiterConfig;
    use hashi_types::guardian::LimiterState;

    #[test]
    fn record_sui_address_balance_sweep_updates_completed_sweep_metrics() {
        let metrics = Metrics::new(&Registry::new());

        metrics.record_sui_address_balance_sweep(3);

        assert_eq!(metrics.sui_address_balance_sweeps_total.get(), 1);
        assert_eq!(metrics.sui_address_balance_objects_swept_total.get(), 3);
    }

    #[test]
    fn guardian_metric_helpers_cover_every_label() {
        let registry = Registry::new();
        let metrics = Metrics::new(&registry);

        // Snapshot gauges.
        metrics.record_limiter_state(
            &LimiterState {
                num_tokens_available: 1_234,
                last_updated_at: 9_999,
                next_seq: 17,
            },
            &LimiterConfig {
                refill_rate: 50,
                max_bucket_capacity: 100_000_000,
            },
        );
        assert_eq!(metrics.guardian_limiter_tokens_available.get(), 1_234);
        assert_eq!(metrics.guardian_limiter_next_seq.get(), 17);
        assert_eq!(
            metrics.guardian_limiter_last_updated_at_seconds.get(),
            9_999
        );
        assert_eq!(metrics.guardian_limiter_max_capacity.get(), 100_000_000);
        assert_eq!(metrics.guardian_limiter_refill_rate_sats_per_sec.get(), 50);

        // Validate helper covers every error variant + Ok.
        for callsite in [
            GUARDIAN_LIMITER_CALLSITE_LEADER_PRE_MPC,
            GUARDIAN_LIMITER_CALLSITE_MPC_SIGNING,
            GUARDIAN_LIMITER_CALLSITE_FINALIZE_CERT,
        ] {
            metrics.record_limiter_validate(&Ok(()), callsite);
            metrics.record_limiter_validate(
                &Err(LocalLimiterError::SeqMismatch {
                    local: 0,
                    incoming: 1,
                }),
                callsite,
            );
            metrics.record_limiter_validate(
                &Err(LocalLimiterError::StaleTimestamp {
                    local_last: 10,
                    incoming: 5,
                }),
                callsite,
            );
            metrics.record_limiter_validate(
                &Err(LocalLimiterError::InsufficientCapacity {
                    needed: 100,
                    available: 50,
                }),
                callsite,
            );
        }

        // Apply helper covers every error variant + Ok.
        metrics.record_limiter_apply(&Ok(()));
        metrics.record_limiter_apply(&Err(LocalLimiterError::SeqMismatch {
            local: 0,
            incoming: 1,
        }));
        metrics.record_limiter_apply(&Err(LocalLimiterError::StaleTimestamp {
            local_last: 10,
            incoming: 5,
        }));
        metrics.record_limiter_apply(&Err(LocalLimiterError::InsufficientCapacity {
            needed: 100,
            available: 50,
        }));

        // Apply-only outcome label needs to be a valid label value for this CounterVec.
        metrics
            .guardian_limiter_apply_total
            .with_label_values(&[GUARDIAN_LIMITER_OUTCOME_NO_LIMITER])
            .inc();

        for outcome in [
            GUARDIAN_BOOTSTRAP_OUTCOME_SUCCESS,
            GUARDIAN_BOOTSTRAP_OUTCOME_RPC_FAILURE,
            GUARDIAN_BOOTSTRAP_OUTCOME_PARSE_FAILURE,
            GUARDIAN_BOOTSTRAP_OUTCOME_NO_LIMITER_YET,
            GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISMATCH,
            GUARDIAN_BOOTSTRAP_OUTCOME_BTC_KEY_MISSING_FROM_INFO,
        ] {
            metrics.record_guardian_bootstrap_outcome(outcome);
        }

        for method in [
            GUARDIAN_RPC_METHOD_GET_GUARDIAN_INFO,
            GUARDIAN_RPC_METHOD_STANDARD_WITHDRAWAL,
        ] {
            for outcome in [
                GUARDIAN_RPC_OUTCOME_OK,
                GUARDIAN_RPC_OUTCOME_SEQ_MISMATCH,
                GUARDIAN_RPC_OUTCOME_RATE_LIMITED,
                GUARDIAN_RPC_OUTCOME_UNAVAILABLE,
                GUARDIAN_RPC_OUTCOME_PARSE_ERROR,
            ] {
                metrics.record_guardian_rpc(method, outcome, 0.1);
            }
        }
    }

    #[test]
    fn scheduled_backup_counters_expose_zero_initially() {
        let registry = Registry::new();
        let _metrics = Metrics::new(&registry);
        let families = registry.gather();
        for name in [
            "hashi_backup_scheduled_local_successes_total",
            "hashi_backup_scheduled_remote_successes_total",
            "hashi_backup_scheduled_remote_failures_total",
        ] {
            let family = families
                .iter()
                .find(|family| family.name() == name)
                .unwrap();
            assert_eq!(family.get_metric().len(), 1);
            assert!(family.get_metric()[0].label.is_empty());
            assert_eq!(
                family.get_metric()[0]
                    .get_counter()
                    .as_ref()
                    .expect("counter")
                    .value(),
                0.0
            );
        }
    }

    #[test]
    fn backup_remote_metrics_configured_to_unconfigured() {
        let registry = Registry::new();
        let metrics = Metrics::new(&registry);
        let mut config = crate::config::Config::new_for_testing();
        config.backup_remote = Some(
            crate::config::BackupRemoteConfig::new(
                "s3://hashi-test-backups/",
                Some("us-west-2".to_owned()),
            )
            .unwrap(),
        );
        metrics.record_backup_remote_config(&config);

        let families = registry.gather();
        let configured = families
            .iter()
            .find(|family| family.name() == "hashi_backup_remote_configured")
            .unwrap();
        assert_eq!(configured.get_metric().len(), 1);
        assert_eq!(
            configured.get_metric()[0]
                .get_gauge()
                .as_ref()
                .expect("gauge")
                .value(),
            1.0
        );
        assert!(
            families
                .iter()
                .filter(|family| family.name().starts_with("hashi_backup_"))
                .flat_map(|family| family.get_metric())
                .all(|metric| metric.label.is_empty())
        );

        config.backup_remote = None;
        metrics.record_backup_remote_config(&config);
        assert_eq!(metrics.backup_remote_configured.get(), 0);
    }

    #[test]
    fn utxo_pool_age_metrics_publish_average_and_oldest_ages() {
        let metrics = Metrics::new(&Registry::new());
        let ages = calculate_utxo_pool_ages(1_000, [Ok::<u32, ()>(100), Ok(400), Ok(700)]).unwrap();

        metrics.set_utxo_pool_ages(ages.0, ages.1);

        assert_eq!(metrics.utxo_pool_average_age_blocks.get(), 600);
        assert_eq!(metrics.utxo_pool_oldest_age_blocks.get(), 900);
    }

    #[test]
    fn utxo_pool_age_metrics_saturate_age_at_zero_above_tip() {
        assert_eq!(
            calculate_utxo_pool_ages(1_000, [Ok::<u32, ()>(1_001)]).unwrap(),
            (0, 0)
        );
    }

    #[test]
    fn utxo_pool_age_metrics_report_zero_for_an_empty_pool() {
        assert_eq!(
            calculate_utxo_pool_ages(1_000, std::iter::empty::<Result<u32, ()>>()).unwrap(),
            (0, 0)
        );
    }

    #[test]
    fn utxo_pool_age_metrics_publish_failure_sentinel() {
        let metrics = Metrics::new(&Registry::new());

        metrics.set_utxo_pool_ages(-1, -1);

        assert_eq!(metrics.utxo_pool_average_age_blocks.get(), -1);
        assert_eq!(metrics.utxo_pool_oldest_age_blocks.get(), -1);
    }

    fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        use std::io::Read;
        use std::io::Write;

        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    }

    #[tokio::test]
    async fn metrics_server_answers_while_the_main_runtime_is_blocked() {
        let server = start_prometheus_server(([127, 0, 0, 1], 0).into(), Registry::new());
        let addr = *server.local_addr();

        // The test runtime has one thread, so joining blocks it for both requests.
        let responses = std::thread::spawn(move || {
            [HEALTH_ROUTE, METRICS_ROUTE].map(|path| http_get(addr, path))
        })
        .join()
        .unwrap();

        for response in responses {
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
    }

    #[tokio::test]
    async fn heartbeat_stops_while_its_runtime_is_blocked() {
        let last_heartbeat = spawn_heartbeat();
        let first = *last_heartbeat.lock().unwrap();

        std::thread::sleep(2 * HEARTBEAT_INTERVAL);
        assert_eq!(*last_heartbeat.lock().unwrap(), first);

        tokio::time::timeout(Duration::from_secs(10), async {
            while *last_heartbeat.lock().unwrap() == first {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the heartbeat resumes once its runtime runs tasks again");
    }

    #[tokio::test]
    async fn health_fails_once_the_heartbeat_is_too_old() {
        let fresh = Arc::new(Mutex::new(Instant::now()));
        assert_eq!(health(fresh).await.0, http::StatusCode::OK);

        let stale = Instant::now().checked_sub(MAX_HEARTBEAT_AGE).unwrap();
        let (status, body) = health(Arc::new(Mutex::new(stale))).await;
        assert_eq!(status, http::StatusCode::SERVICE_UNAVAILABLE, "{body}");
    }
}
