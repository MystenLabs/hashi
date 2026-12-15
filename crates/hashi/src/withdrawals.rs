// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::anyhow;
use bitcoin::Amount;
use bitcoin::FeeRate;
use bitcoin::Network;
use bitcoin::TxOut;
use bitcoin::Weight;
use bitcoin::taproot::TapLeafHash;
use fastcrypto::groups::secp256k1::schnorr::SIGNATURE_SIZE_IN_BYTES;
use fastcrypto::groups::secp256k1::schnorr::SchnorrPublicKey;
use fastcrypto::groups::secp256k1::schnorr::SchnorrSignature;
use fastcrypto::hash::Blake2b256;
use fastcrypto::hash::HashFunction;
use fastcrypto::serde_helpers::ToFromByteArray;
use fastcrypto::traits::ToFromBytes;
use hashi_types::bitcoin as hashi_bitcoin;
use hashi_types::bitcoin_txid::BitcoinTxid;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use sui_sdk_types::Address;
use tracing::Instrument;

use crate::Hashi;
use crate::btc_monitor::limits::BitcoindCharge;
use crate::btc_monitor::limits::BitcoindGate;
use crate::btc_monitor::monitor::TxStatus;
use crate::btc_monitor::monitor::UtxoHeightSnapshot;
use crate::grpc::CATCHING_UP_REFUSAL_MSG;
use crate::grpc::NOT_OLDEST_REFUSAL_MSG;
use crate::grpc::NOT_READY_TO_FINALIZE_MSG;
use crate::grpc::OVER_CAPACITY_REFUSAL_MSG;
use crate::grpc::RunGate;
use crate::grpc::UNSIGNED_REFUSAL_MSG;
use crate::guardian_limiter::LimiterView;
use crate::leader::RetryPolicy;
use crate::metrics;
use crate::mpc::rpc::RpcP2PChannel;
use crate::mpc::signing::LocalSigning;
use crate::onchain::types::DUST_RELAY_MIN_VALUE;
use crate::onchain::types::OutputUtxo;
use crate::onchain::types::Utxo;
use crate::onchain::types::UtxoId;
use crate::onchain::types::UtxoRecord;
use crate::onchain::types::WithdrawalRequest;
use crate::onchain::types::WithdrawalTransaction;
use crate::trm;
use crate::utxo_pool;
use crate::utxo_pool::AncestorTx;
use crate::utxo_pool::CoinSelectionParams;
use crate::utxo_pool::SpendPath;
use crate::utxo_pool::UtxoCandidate;
use crate::utxo_pool::UtxoStatus;
use thiserror::Error;

const WITHDRAWAL_SIGNING_TIMEOUT: Duration = Duration::from_secs(30);

/// Fee rate tolerance multiplier for validation.
const FEE_RATE_TOLERANCE_MULTIPLIER: u64 = 3;

/// Far above mainnet's usual fee rate. In a spike past it, withdrawals priced here wait for
/// fees to fall.
const MAINNET_MAX_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_unchecked(100);

/// Signet blocks rarely fill, but bitcoind's estimate there follows a few relayed outliers.
const SIGNET_MAX_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_unchecked(9);

const _: () = assert!(
    SIGNET_MAX_FEE_RATE.to_sat_per_kwu()
        <= FEE_RATE_TOLERANCE_MULTIPLIER
            * CoinSelectionParams::DEFAULT_MIN_FEE_RATE.to_sat_per_kwu(),
    "a validator at the default floor must accept the signet cap, whatever its own estimate"
);

/// Max drift between the leader-supplied `timestamp_secs` and the follower's
/// own latest checkpoint timestamp before signing a guardian request.
const GUARDIAN_TIMESTAMP_TOLERANCE_SECS: u64 = 600;

fn select_withdrawal_signing_indices(
    signing: &hashi_types::move_types::SigningBatch,
    requested_input_indices: &[u64],
) -> anyhow::Result<Vec<usize>> {
    if requested_input_indices.is_empty() {
        return Ok(signing
            .unsigned_indices()
            .into_iter()
            .map(|i| i as usize)
            .collect());
    }

    check_requested_input_indices(requested_input_indices, signing.num_inputs())?;
    requested_input_indices
        .iter()
        .map(|&input_index| {
            let i = input_index as usize;
            signing
                .pending_index(i)
                .map(|_| i)
                .ok_or_else(|| anyhow!("input index {input_index} is already signed"))
        })
        .collect()
}

fn check_requested_input_indices(
    requested_input_indices: &[u64],
    input_count: usize,
) -> Result<(), MalformedSigningRequest> {
    let mut seen = BTreeSet::new();
    for &input_index in requested_input_indices {
        if !seen.insert(input_index) {
            return Err(MalformedSigningRequest(format!(
                "duplicate input index {input_index}"
            )));
        }
        if input_index >= input_count as u64 {
            return Err(MalformedSigningRequest(format!(
                "input index {input_index} out of range for a withdrawal with {input_count} inputs"
            )));
        }
    }
    Ok(())
}

fn check_signature_lengths(
    kind: &str,
    signatures: &[Vec<u8>],
    input_indices: impl IntoIterator<Item = u64>,
) -> Result<(), MalformedSigningRequest> {
    signatures
        .iter()
        .zip(input_indices)
        .find(|(signature, _)| signature.len() != SIGNATURE_SIZE_IN_BYTES)
        .map_or(Ok(()), |(_, input_index)| {
            Err(MalformedSigningRequest(format!(
                "{kind} signature for input {input_index} is not {SIGNATURE_SIZE_IN_BYTES} bytes"
            )))
        })
}

fn check_mpc_input_signatures_shape(
    indices: &[u64],
    signatures: &[Vec<u8>],
    input_count: usize,
) -> Result<(), MalformedSigningRequest> {
    if indices.len() != signatures.len() {
        return Err(MalformedSigningRequest(format!(
            "chunk has {} indices and {} signatures",
            indices.len(),
            signatures.len()
        )));
    }
    if indices.is_empty() {
        return Err(MalformedSigningRequest("empty chunk".to_string()));
    }
    check_requested_input_indices(indices, input_count)?;
    check_signature_lengths("MPC", signatures, indices.iter().copied())
}

fn check_withdrawal_tx_signing_shape(
    signatures: &[Vec<u8>],
    guardian_signatures: &[Vec<u8>],
    input_count: usize,
) -> Result<(), MalformedSigningRequest> {
    if signatures.len() != input_count || guardian_signatures.len() != input_count {
        return Err(MalformedSigningRequest(format!(
            "{} MPC and {} guardian signatures for {input_count} inputs",
            signatures.len(),
            guardian_signatures.len()
        )));
    }
    check_signature_lengths("MPC", signatures, 0..)?;
    check_signature_lengths("guardian", guardian_signatures, 0..)
}

fn ensure_ready_to_finalize(txn: &WithdrawalTransaction) -> anyhow::Result<()> {
    anyhow::ensure!(
        !txn.is_fully_signed(),
        "WithdrawalTransaction {} is {NOT_READY_TO_FINALIZE_MSG}: already finalized",
        txn.id,
    );
    anyhow::ensure!(
        txn.signing.is_complete(),
        "WithdrawalTransaction {} is {NOT_READY_TO_FINALIZE_MSG}: {} input(s) not MPC-signed in \
         this node's view",
        txn.id,
        txn.signing.pending_count(),
    );
    Ok(())
}

fn ensure_current_signing_epoch(txn: &WithdrawalTransaction, epoch: u64) -> anyhow::Result<()> {
    anyhow::ensure!(
        txn.signing.epoch == epoch,
        "Stale presig assignment: pending withdrawal {} has signing epoch {}, current is {}. \
         Either the leader hasn't called reallocate_presigs yet, \
         or this node's on-chain state is behind.",
        txn.id,
        txn.signing.epoch,
        epoch,
    );
    Ok(())
}

/// BTC that leaves the pool when this txn broadcasts — the amount that
/// consumes the guardian's limit. Equivalent to
/// `sum(withdrawal_outputs) + miner_fee`; we use `inputs - change` to
/// avoid relying on a separate fee field.
pub(crate) fn withdrawal_limiter_consumption_amount(txn: &WithdrawalTransaction) -> u64 {
    let inputs: u64 = txn.inputs.iter().map(|u| u.amount).sum();
    limiter_outflow(inputs, &txn.change_outputs)
}

fn limiter_outflow(input_total: u64, change_outputs: &[OutputUtxo]) -> u64 {
    input_total.saturating_sub(change_outputs.iter().map(|o| o.amount).sum())
}

fn ensure_committed_txid(
    txn: &WithdrawalTransaction,
    tx: &bitcoin::Transaction,
) -> anyhow::Result<()> {
    let rebuilt_txid = BitcoinTxid::from(tx.compute_txid());
    anyhow::ensure!(
        txn.txid == rebuilt_txid,
        "Txid mismatch: WithdrawalTransaction has {:?}, rebuilt tx has {:?}",
        txn.txid,
        rebuilt_txid
    );
    Ok(())
}

/// Conservative runtime-object budget shared by the withdrawal flow's Sui
/// transactions.
///
/// Sui's hard object-runtime cache limit is 1000 objects per transaction.
/// Target 922 to leave 7.8% headroom below the hard cap.
const WITHDRAWAL_RUNTIME_OBJECT_BUDGET: usize = 922;

/// Runtime-object cost model for the v2 (deferred-archival)
/// `commit_withdrawal_tx`: each request is mutated in place in the
/// `requests` ObjectBag (the `Field` wrapper plus the child request object,
/// 2 per request — the v1 bag move paid a third for the new `processed`
/// `Field`), and each input borrows and locks its `utxo_records` entry (one
/// `Field` per input). The v1 empirical baseline was `3 * requests +
/// 1 * selected_utxos + fixed_overhead`; the 2/request coefficient follows
/// from removing the `Field` creation and should be confirmed by sui-replay
/// before the upgrade ships.
const WITHDRAWAL_COMMIT_FIXED_RUNTIME_OBJECTS: usize = 12;
const WITHDRAWAL_COMMIT_RUNTIME_OBJECTS_PER_REQUEST: usize = 2;
const WITHDRAWAL_COMMIT_RUNTIME_OBJECTS_PER_INPUT: usize = 1;

/// Funding-input reserve at the request-count cap. With largest-first
/// selection a batch is normally funded by a handful of inputs; 16 leaves
/// margin for a fragmented pool while giving the rest of the runtime-object
/// budget to requests.
const WITHDRAWAL_COMMIT_MIN_FUNDING_INPUTS: usize = 16;

// `MAX_WITHDRAWAL_REQUESTS` is the largest request count that leaves at
// least the funding-input reserve inside the commit object budget. Keep the
// constant itself literal (it is quoted in operator-facing config docs) but
// refuse to compile if it drifts from the cost model.
const _: () = assert!(
    CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS
        == (WITHDRAWAL_RUNTIME_OBJECT_BUDGET
            - WITHDRAWAL_COMMIT_FIXED_RUNTIME_OBJECTS
            - WITHDRAWAL_COMMIT_MIN_FUNDING_INPUTS * WITHDRAWAL_COMMIT_RUNTIME_OBJECTS_PER_INPUT)
            / WITHDRAWAL_COMMIT_RUNTIME_OBJECTS_PER_REQUEST,
    "MAX_WITHDRAWAL_REQUESTS must equal the Sui commit object-budget derivation"
);

/// Runtime-object cost model for `confirm_withdrawal`, with conservative
/// upper-bound coefficients. Confirm touches no request objects (the
/// requests' move to the archive is deferred to the archival GC), and
/// `mark_spent` borrows each input's `utxo_records` entry (1 per input; the
/// record removal itself is deferred to `cleanup_spent_utxos`).
/// `finalize_withdrawal` touches only the txn object, with no per-request
/// or per-input loop, so confirm dominates it and is the only post-commit
/// transaction modeled here.
///
/// With these coefficients the commit model above binds at every request
/// count that matters (3 objects per request versus 2), but confirm is
/// checked alongside it so a future change to either cost cannot silently
/// regress the other.
const WITHDRAWAL_CONFIRM_FIXED_RUNTIME_OBJECTS: usize = 43;
/// v2 confirm defers the requests' archive move to the archival GC and
/// writes nothing on the requests themselves, so its object cost does not
/// scale with the request count.
const WITHDRAWAL_CONFIRM_RUNTIME_OBJECTS_PER_REQUEST: usize = 0;
const WITHDRAWAL_CONFIRM_RUNTIME_OBJECTS_PER_INPUT: usize = 1;

/// Runtime-object cost model for the deferred `archive_confirmed_withdrawals`
/// GC: ~3 objects per archived txn (hot-bag `Field` + child
/// borrow, new cold-bag `Field`; the remove reuses the cache) and ~3 per
/// request (the `requests` removal `Field` + child + the new `processed`
/// `Field`; an already-archived or pre-upgrade-leftover request is skipped
/// after the `requests` probe alone, under the same bound).
/// Conservative upper bounds pending sui-replay measurement; the executor's
/// greedy packer sizes each GC transaction from these.
pub(crate) const WITHDRAWAL_ARCHIVE_FIXED_RUNTIME_OBJECTS: usize = 12;
pub(crate) const WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN: usize = 3;
pub const WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST: usize = 3;
pub const WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET: usize = WITHDRAWAL_RUNTIME_OBJECT_BUDGET;

/// Cost of `finish_archive_withdrawal_txn`'s completeness walk: the walk
/// only probes the `processed` bag for each request (a `contains`, at most
/// the `Field` wrapper) on top of the txn borrow. Kept at the earlier
/// borrow-based bound of two objects per request (`Field` wrapper plus
/// child) as a conservative margin pending sui-replay measurement.
pub(crate) const WITHDRAWAL_ARCHIVE_FINISH_RUNTIME_OBJECTS_PER_REQUEST: usize = 2;

// A txn whose requests exceed one GC transaction archives through the
// chunked entries (`archive_withdrawal_requests` + finish); the packer only
// needs each chunk to make progress and the finisher's probe walk to fit a
// single transaction at the largest committable batch.
const _: () = assert!(
    WITHDRAWAL_ARCHIVE_FIXED_RUNTIME_OBJECTS
        + WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN
        + WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST
        <= WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET,
    "an archival chunk must fit at least one request per GC transaction"
);
const _: () = assert!(
    WITHDRAWAL_ARCHIVE_FIXED_RUNTIME_OBJECTS
        + WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN
        + WITHDRAWAL_ARCHIVE_FINISH_RUNTIME_OBJECTS_PER_REQUEST
            * CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS
        <= WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET,
    "a max-size txn's archival finish walk must fit a single GC transaction"
);

/// How many inputs fit in [`WITHDRAWAL_RUNTIME_OBJECT_BUDGET`] after the
/// fixed overhead and the per-request cost of `request_count` requests.
fn runtime_object_input_budget(
    fixed_objects: usize,
    objects_per_request: usize,
    objects_per_input: usize,
    request_count: usize,
) -> usize {
    let request_objects = request_count.saturating_mul(objects_per_request);
    let input_objects = WITHDRAWAL_RUNTIME_OBJECT_BUDGET
        .saturating_sub(fixed_objects)
        .saturating_sub(request_objects);
    input_objects / objects_per_input
}

fn safe_withdrawal_commit_max_inputs(request_count: usize, configured_max_inputs: usize) -> usize {
    configured_max_inputs.min(runtime_object_input_budget(
        WITHDRAWAL_COMMIT_FIXED_RUNTIME_OBJECTS,
        WITHDRAWAL_COMMIT_RUNTIME_OBJECTS_PER_REQUEST,
        WITHDRAWAL_COMMIT_RUNTIME_OBJECTS_PER_INPUT,
        request_count,
    ))
}

fn safe_withdrawal_confirm_max_inputs(request_count: usize, configured_max_inputs: usize) -> usize {
    configured_max_inputs.min(runtime_object_input_budget(
        WITHDRAWAL_CONFIRM_FIXED_RUNTIME_OBJECTS,
        WITHDRAWAL_CONFIRM_RUNTIME_OBJECTS_PER_REQUEST,
        WITHDRAWAL_CONFIRM_RUNTIME_OBJECTS_PER_INPUT,
        request_count,
    ))
}

/// The input cap for the whole withdrawal flow at a given request count:
/// the configured cap, the per-request consolidation budget, and the
/// runtime-object budgets of both the commit and confirm transactions.
pub(crate) fn safe_withdrawal_flow_max_inputs(
    request_count: usize,
    configured_max_inputs: usize,
) -> usize {
    let request_input_budget =
        request_count.saturating_mul(CoinSelectionParams::DEFAULT_INPUT_BUDGET);
    configured_max_inputs
        .min(request_input_budget)
        .min(safe_withdrawal_commit_max_inputs(
            request_count,
            configured_max_inputs,
        ))
        .min(safe_withdrawal_confirm_max_inputs(
            request_count,
            configured_max_inputs,
        ))
}

/// Cap on the trailing change outputs a commitment may declare. Coin
/// selection emits at most one, and the shape check deliberately leaves
/// room for one more so a future leader can split change into two UTXOs.
/// Each change output becomes a pending UTXO object in the Sui flow, so
/// the cap keeps a certified commitment's object cost inside the headroom
/// the runtime-object budget leaves below Sui's hard cache limit.
pub(crate) const WITHDRAWAL_MAX_CHANGE_OUTPUTS: usize = 2;

/// Batch cap while the leader is in consolidation mode: the shape in which
/// the per-request consolidation budget exactly fills the configured input
/// cap (40 requests x 10 inputs = 400 inputs), so every batch keeps its
/// full consolidation envelope instead of trading inputs for requests.
const CONSOLIDATION_MODE_MAX_REQUESTS: usize = 40;

const _: () = assert!(
    CONSOLIDATION_MODE_MAX_REQUESTS * CoinSelectionParams::DEFAULT_INPUT_BUDGET
        == CoinSelectionParams::DEFAULT_MAX_INPUTS,
    "CONSOLIDATION_MODE_MAX_REQUESTS must fill the input cap at the per-request budget"
);

/// The request cap for one batch, chosen by comparing the depth of the
/// withdrawal queue to the number of available (unlocked) pool UTXOs.
///
/// A queue deeper than the pool means throughput is the scarce resource:
/// fill batches up to [`CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS`] and
/// let the Sui commit object budget squeeze the input side (drain mode).
/// Otherwise pool health is the scarce resource: cap the batch at
/// [`CONSOLIDATION_MODE_MAX_REQUESTS`] so the full per-request
/// consolidation budget stays available (consolidation mode).
fn withdrawal_batch_request_cap(pending_requests: usize, available_utxos: usize) -> usize {
    if pending_requests > available_utxos {
        CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS
    } else {
        CONSOLIDATION_MODE_MAX_REQUESTS
    }
}

fn next_request_count(
    error: &utxo_pool::CoinSelectionError,
    requests: &mut Vec<utxo_pool::WithdrawalRequest>,
    request_count: usize,
) -> usize {
    match error {
        utxo_pool::CoinSelectionError::RequestAmountTooSmall { request_id, .. }
            if requests.iter().any(|request| request.id == *request_id) =>
        {
            requests.retain(|request| request.id != *request_id);
            request_count.min(requests.len())
        }
        _ => request_count - 1,
    }
}

/// The rate leader and validators price a withdrawal at. The configured floor applies after
/// the mainnet and signet caps, so it stays the lever for rescuing a stalled withdrawal.
fn withdrawal_fee_rate(config: &crate::config::Config, estimate: FeeRate) -> FeeRate {
    let estimate = match config.bitcoin_network() {
        Network::Bitcoin => estimate.min(MAINNET_MAX_FEE_RATE),
        Network::Signet => estimate.min(SIGNET_MAX_FEE_RATE),
        _ => estimate,
    };
    estimate.max(config.withdrawal_min_fee_rate())
}

/// Estimate the weight of the unsigned withdrawal transaction described by
/// a commitment: fixed segwit overhead, the CompactSize input and output
/// counts, script-path 2-of-2 inputs, and the declared outputs. Matches the
/// leader-side `TransactionBuilder::weight` term for term, so validator
/// estimates cannot drift below what coin selection priced.
fn estimated_withdrawal_tx_weight<'a>(
    input_count: usize,
    outputs: impl IntoIterator<Item = &'a OutputUtxo>,
) -> anyhow::Result<Weight> {
    let input_weight = hashi_bitcoin::SCRIPT_PATH_2OF2_TXIN_WEIGHT * input_count as u64;
    let mut output_count = 0u64;
    let mut output_weight = 0u64;
    for output in outputs {
        output_count += 1;
        output_weight += hashi_bitcoin::output_weight_for_witness_program(&output.bitcoin_address)?;
    }
    Ok(
        Weight::from_wu(hashi_bitcoin::TX_FIXED_WEIGHT_WU + input_weight + output_weight)
            + utxo_pool::varint_weight(input_count as u64)
            + utxo_pool::varint_weight(output_count),
    )
}

/// Structural caps on a withdrawal commitment, checked before any state
/// lookups. A commitment outside these bounds either cannot execute on Sui
/// (the commit or confirm transaction would exceed the runtime-object
/// cache limit), cannot relay on Bitcoin (past the standardness weight
/// limit), or was not produced by the batching algorithm — no honest
/// leader emits one, so validators refuse to certify it.
fn validate_commitment_shape(
    request_count: usize,
    input_count: usize,
    outputs: &[OutputUtxo],
) -> anyhow::Result<()> {
    let max_requests = CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS;
    anyhow::ensure!(
        request_count <= max_requests,
        "Commitment has {request_count} requests, exceeding the batch cap of {max_requests}",
    );

    let max_inputs =
        safe_withdrawal_flow_max_inputs(request_count, CoinSelectionParams::DEFAULT_MAX_INPUTS);
    anyhow::ensure!(
        input_count <= max_inputs,
        "Commitment has {input_count} inputs for {request_count} requests, \
         exceeding the flow cap of {max_inputs}",
    );

    // The counts above bound the input side, but the change-output count is
    // otherwise unbounded, so an absurdly shaped commitment could still
    // describe a transaction too heavy to relay.
    let tx_weight = estimated_withdrawal_tx_weight(input_count, outputs)?;
    anyhow::ensure!(
        tx_weight <= CoinSelectionParams::DEFAULT_MAX_TX_WEIGHT,
        "Estimated transaction weight {tx_weight} exceeds Bitcoin's \
         standardness limit of {}",
        CoinSelectionParams::DEFAULT_MAX_TX_WEIGHT,
    );

    // Bound the change outputs that survive the weight check: each one
    // costs Sui objects the runtime-object models above do not price, so
    // the count must stay inside the budget headroom.
    let change_count = outputs.len().saturating_sub(request_count);
    anyhow::ensure!(
        change_count <= WITHDRAWAL_MAX_CHANGE_OUTPUTS,
        "Commitment has {change_count} change outputs, exceeding the cap of {}",
        WITHDRAWAL_MAX_CHANGE_OUTPUTS,
    );
    Ok(())
}

pub(crate) fn check_commitment_shape(approval: &WithdrawalTxCommitment) -> anyhow::Result<()> {
    anyhow::ensure!(!approval.request_ids.is_empty(), "No request IDs");
    anyhow::ensure!(!approval.selected_utxos.is_empty(), "No selected UTXOs");
    anyhow::ensure!(!approval.outputs.is_empty(), "No outputs");
    validate_commitment_shape(
        approval.request_ids.len(),
        approval.selected_utxos.len(),
        &approval.outputs,
    )?;
    let unique_request_ids: BTreeSet<_> = approval.request_ids.iter().collect();
    anyhow::ensure!(
        unique_request_ids.len() == approval.request_ids.len(),
        "Duplicate request IDs"
    );
    let unique_utxo_ids: BTreeSet<_> = approval.selected_utxos.iter().collect();
    anyhow::ensure!(
        unique_utxo_ids.len() == approval.selected_utxos.len(),
        "Duplicate UTXO IDs"
    );
    Ok(())
}

enum InputCheck {
    Refused(Vec<RefusedItem>),
    TooManyAncestors {
        count: usize,
    },
    Passed {
        utxos: Vec<Utxo>,
        ancestors: (Weight, u64),
    },
}

fn check_selected_inputs(
    selected_utxos: &[UtxoId],
    utxo_records: &BTreeMap<UtxoId, UtxoRecord>,
    withdrawal_txns: &BTreeMap<Address, WithdrawalTransaction>,
    mut refused: Vec<RefusedItem>,
) -> InputCheck {
    let mut ancestry = UnconfirmedAncestry::new(withdrawal_txns, utxo_records);
    let mut utxos = Vec::with_capacity(selected_utxos.len());
    for id in selected_utxos {
        let refuse =
            |reason, message| RefusedItem::new(CommitmentItem::Input(*id), reason, message);
        let Some(record) = utxo_records.get(id) else {
            refused.push(refuse(
                "input_missing",
                format!("UTXO {id:?} not found in the pool"),
            ));
            continue;
        };
        if let Some(spent_by) = record.spent_by {
            refused.push(refuse(
                "input_locked",
                format!("UTXO {id:?} is locked by pending withdrawal {spent_by:?}"),
            ));
            continue;
        }
        ancestry.walk(record);
        utxos.push(record.utxo.clone());
    }
    if !refused.is_empty() {
        return InputCheck::Refused(refused);
    }
    let ancestor_count = ancestry.ancestor_count();
    if !fits_pending_package_limit(ancestor_count) {
        return InputCheck::TooManyAncestors {
            count: ancestor_count,
        };
    }
    InputCheck::Passed {
        utxos,
        ancestors: ancestry.package(),
    }
}

pub(crate) struct PreparedCommitment {
    selected_utxos: Vec<Utxo>,
    fee: u64,
    outflow: u64,
    max_bucket_capacity: u64,
    tx_weight: Weight,
    ancestor_weight: Weight,
    ancestor_fee: u64,
}

fn below_withdrawal_dust(amount: u64) -> bool {
    amount < DUST_RELAY_MIN_VALUE
}

pub(crate) fn check_commitment_outflow(
    input_total: u64,
    change_outputs: &[OutputUtxo],
    max_bucket_capacity: Option<u64>,
) -> anyhow::Result<(u64, u64)> {
    let max_bucket_capacity = max_bucket_capacity
        .ok_or_else(|| anyhow!("No local guardian limiter to check the commitment against"))?;
    let outflow = limiter_outflow(input_total, change_outputs);
    anyhow::ensure!(
        outflow <= max_bucket_capacity,
        "Commitment spends {outflow} sats from the pool, above the limiter's max bucket \
         capacity of {max_bucket_capacity} sats",
    );
    Ok((outflow, max_bucket_capacity))
}

const LIMITER_CAPACITY_SLACK_SECS: u64 = 60;

pub(crate) fn check_commitment_capacity(
    outflow: u64,
    limiter: &LimiterView,
    timestamp_ms: u64,
) -> Result<(), AboveLimiterCapacity> {
    let capacity =
        limiter.capacity_at((timestamp_ms / 1000).saturating_add(LIMITER_CAPACITY_SLACK_SECS));
    if outflow > capacity {
        return Err(AboveLimiterCapacity { outflow, capacity });
    }
    Ok(())
}

fn eligible_for_commitment(request: &WithdrawalRequest, max_bucket_capacity: u64) -> bool {
    request.awaits_commitment()
        && request.approved_timestamp_ms.is_some()
        && request.btc_amount <= max_bucket_capacity
}

fn commit_order_key(request: &WithdrawalRequest) -> (Option<u64>, u64, Address) {
    (
        request.approved_timestamp_ms,
        request.created_timestamp_ms,
        request.id,
    )
}

pub(crate) fn withdrawal_commit_order(
    requests: Vec<WithdrawalRequest>,
    max_bucket_capacity: u64,
    minimum: u64,
) -> Vec<WithdrawalRequest> {
    let mut ordered: Vec<_> = requests
        .into_iter()
        .filter(|r| eligible_for_commitment(r, max_bucket_capacity))
        .collect();
    ordered.sort_by_key(commit_order_key);
    promote_first_at_minimum(&mut ordered, minimum);
    ordered
}

fn oldest_at_minimum<'a>(
    requests: impl IntoIterator<Item = &'a WithdrawalRequest>,
    max_bucket_capacity: u64,
    minimum: u64,
) -> Option<&'a WithdrawalRequest> {
    requests
        .into_iter()
        .filter(|r| eligible_for_commitment(r, max_bucket_capacity) && r.btc_amount >= minimum)
        .min_by_key(|r| commit_order_key(r))
}

pub(crate) fn promote_first_at_minimum(requests: &mut [WithdrawalRequest], minimum: u64) {
    if let Some(first) = requests.iter().position(|r| r.btc_amount >= minimum) {
        requests[..=first].rotate_right(1);
    }
}

fn ensure_awaits_approval(request: &WithdrawalRequest) -> Result<(), WithdrawalApprovalError> {
    if request.is_committed() {
        return Err(WithdrawalApprovalError::AlreadyApproved(anyhow!(
            "Withdrawal request {} is already committed to a withdrawal transaction",
            request.id
        )));
    }
    if request.is_approved() {
        return Err(WithdrawalApprovalError::AlreadyApproved(anyhow!(
            "Withdrawal request {} is already approved",
            request.id
        )));
    }
    Ok(())
}

pub(crate) fn check_commitment_against_queue<'a>(
    request_ids: &[Address],
    unsigned: bool,
    requests: impl IntoIterator<Item = &'a WithdrawalRequest>,
    max_bucket_capacity: u64,
    minimum: u64,
) -> anyhow::Result<()> {
    if unsigned {
        return Err(WithdrawalStillUnsigned.into());
    }
    match oldest_at_minimum(requests, max_bucket_capacity, minimum) {
        Some(oldest) if !request_ids.contains(&oldest.id) => {
            Err(OldestRequestMissing(oldest.id).into())
        }
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitmentItem {
    Request(Address),
    Input(UtxoId),
}

impl CommitmentItem {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Request(_) => "request",
            Self::Input(_) => "input",
        }
    }
}

#[derive(Debug)]
pub struct RefusedItem {
    pub item: CommitmentItem,
    pub reason: &'static str,
    message: String,
}

impl RefusedItem {
    pub(crate) fn new(item: CommitmentItem, reason: &'static str, message: String) -> Self {
        Self {
            item,
            reason,
            message,
        }
    }
}

#[derive(Debug)]
pub struct RefusedItems(pub Vec<RefusedItem>);

#[derive(Debug, Error)]
#[error(transparent)]
pub struct FeeEstimateUnavailable(anyhow::Error);

#[derive(Debug, Error)]
#[error("{marker}", marker = UNSIGNED_REFUSAL_MSG)]
pub struct WithdrawalStillUnsigned;

#[derive(Debug, Error)]
#[error("{marker}", marker = CATCHING_UP_REFUSAL_MSG)]
pub struct MirrorCatchingUp;

#[derive(Debug, Error)]
#[error("{marker}: spends {outflow} sats against {capacity}", marker = OVER_CAPACITY_REFUSAL_MSG)]
pub struct AboveLimiterCapacity {
    outflow: u64,
    capacity: u64,
}

#[derive(Debug, Error)]
#[error("{marker}: {0}", marker = NOT_OLDEST_REFUSAL_MSG)]
pub struct OldestRequestMissing(Address);

impl std::fmt::Display for RefusedItems {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SHOWN: usize = 3;
        let messages: Vec<&str> = self
            .0
            .iter()
            .take(SHOWN)
            .map(|r| r.message.as_str())
            .collect();
        f.write_str(&messages.join("; "))?;
        if self.0.len() > SHOWN {
            write!(f, "; and {} more", self.0.len() - SHOWN)?;
        }
        Ok(())
    }
}

impl std::error::Error for RefusedItems {}

/// The data that validators BLS-sign over to approve a single withdrawal request.
#[derive(Clone, Debug, serde_derive::Serialize)]
pub struct WithdrawalRequestApproval {
    pub request_id: Address,
}

impl hashi_types::intent::IntentMessage for WithdrawalRequestApproval {
    const INTENT: hashi_types::intent::Intent =
        hashi_types::intent::Intent::WithdrawalRequestApproval;
}

/// The data that validators BLS-sign over to commit to a withdrawal transaction.
/// This is the step 2 certificate with UTXO selection and tx construction.
#[derive(Clone, Debug, serde_derive::Serialize)]
pub struct WithdrawalTxCommitment {
    pub request_ids: Vec<Address>,
    pub selected_utxos: Vec<UtxoId>,
    pub outputs: Vec<OutputUtxo>,
    pub txid: BitcoinTxid,
}

impl hashi_types::intent::IntentMessage for WithdrawalTxCommitment {
    const INTENT: hashi_types::intent::Intent = hashi_types::intent::Intent::WithdrawalCommitment;
}

/// The data that validators BLS-sign over to store witness signatures on-chain.
/// This is the step 3 certificate. The cert binds both signature arrays
/// — otherwise a malicious leader could pair valid MPC sigs with garbage
/// guardian sigs and the on-chain check would still pass.
#[derive(Clone, Debug, serde_derive::Serialize)]
pub struct WithdrawalTxSigning {
    pub withdrawal_id: Address,
    pub signatures: Vec<Vec<u8>>,
    pub guardian_signatures: Vec<Vec<u8>>,
}

impl hashi_types::intent::IntentMessage for WithdrawalTxSigning {
    const INTENT: hashi_types::intent::Intent = hashi_types::intent::Intent::WithdrawalSigned;
}

/// The data validators BLS-sign over for one incremental chunk of per-input MPC
/// signatures (the step-3 chunk certificate). BCS must match Move
/// `hashi::withdraw::MpcInputSignaturesMessage` exactly: `(withdrawal_id,
/// indices, signatures)`.
#[derive(Clone, Debug, serde_derive::Serialize)]
pub struct MpcInputSignaturesMessage {
    pub withdrawal_id: Address,
    pub indices: Vec<u64>,
    pub signatures: Vec<Vec<u8>>,
}

impl hashi_types::intent::IntentMessage for MpcInputSignaturesMessage {
    const INTENT: hashi_types::intent::Intent = hashi_types::intent::Intent::MpcInputSignatures;
}

#[derive(Clone, Debug, serde_derive::Serialize)]
pub struct WithdrawalConfirmation {
    pub withdrawal_id: Address,
}

impl hashi_types::intent::IntentMessage for WithdrawalConfirmation {
    const INTENT: hashi_types::intent::Intent = hashi_types::intent::Intent::WithdrawalConfirmation;
}

impl Hashi {
    // --- Step 1: Request approval (lightweight) ---

    #[tracing::instrument(level = "info", skip_all, fields(request_id = %approval.request_id))]
    pub async fn validate_and_sign_withdrawal_request_approval(
        &self,
        approval: &WithdrawalRequestApproval,
        caller: trm::Caller,
    ) -> Result<hashi_types::proto::MemberSignature, WithdrawalApprovalError> {
        let request = self
            .onchain_state()
            .withdrawal_request(&approval.request_id)
            .ok_or_else(|| {
                WithdrawalApprovalError::NeverRetry(anyhow!(
                    "Withdrawal request {} not found in queue",
                    approval.request_id
                ))
            })?;
        ensure_awaits_approval(&request)?;

        self.screen_withdrawal(&request, caller).await?;

        self.sign_message_proto(&approval)
            .map_err(WithdrawalApprovalError::NeverRetry)
    }

    // --- Step 2: Construction approval (with UTXO selection) ---

    #[tracing::instrument(level = "debug", skip_all, fields(bitcoin_txid = %approval.txid))]
    pub async fn validate_withdrawal_tx_commitment(
        &self,
        approval: &WithdrawalTxCommitment,
    ) -> anyhow::Result<()> {
        let prepared = self.prepare_withdrawal_tx_commitment(approval)?;
        let fee_rate = self.withdrawal_commitment_fee_rate(None).await?;
        self.finish_withdrawal_tx_commitment(approval, &prepared, fee_rate)
    }

    pub(crate) fn prepare_withdrawal_tx_commitment(
        &self,
        approval: &WithdrawalTxCommitment,
    ) -> anyhow::Result<PreparedCommitment> {
        check_commitment_shape(approval)?;

        // 1. Verify each request_id exists, is approved, and is not already
        //    committed into another withdrawal txn.
        let mut refused = Vec::new();
        let mut requests: Vec<WithdrawalRequest> = Vec::with_capacity(approval.request_ids.len());
        for id in &approval.request_ids {
            match self.commitment_request(id) {
                Ok(request) => requests.push(request),
                Err(refusal) => refused.push(refusal),
            }
        }

        // 2. Verify each selected UTXO exists, is not locked, and collect
        //    full UTXO data. We look up via utxo_records so we can
        //    distinguish "missing" from "locked by another withdrawal" and
        //    also walk pending ancestors for count and CPFP accounting.
        let checked = {
            // Only this call may run under the guard: another state read can deadlock.
            let state = self.onchain_state().state();
            let bitcoin = state.hashi().bitcoin();
            check_selected_inputs(
                &approval.selected_utxos,
                bitcoin.utxo_pool.utxo_records(),
                bitcoin.withdrawal_queue.withdrawal_txns(),
                refused,
            )
        };
        let (selected_utxos, (ancestor_weight, ancestor_fee)) = match checked {
            InputCheck::Refused(refused) => return Err(RefusedItems(refused).into()),
            InputCheck::TooManyAncestors { count } => {
                anyhow::bail!(
                    "Selected inputs have {count} unique pending ancestors which, \
                     together with the new transaction, would exceed Bitcoin Core's \
                     ancestor limit of {MAX_PENDING_PACKAGE_TXS}"
                );
            }
            InputCheck::Passed { utxos, ancestors } => (utxos, ancestors),
        };

        // 3. Verify output count: one per request, followed by zero or more
        //    trailing change outputs.
        let request_count = requests.len();
        let output_count = approval.outputs.len();
        anyhow::ensure!(
            output_count >= request_count,
            "Expected at least {} outputs (one per request), got {}",
            request_count,
            output_count
        );

        // 4. Compute miner fee and verify the per-user fee split
        let input_total: u64 = selected_utxos.iter().map(|u| u.amount).sum();
        let output_total: u64 = approval.outputs.iter().map(|o| o.amount).sum();
        anyhow::ensure!(
            input_total >= output_total,
            "Inputs ({input_total}) < outputs ({output_total})"
        );
        let fee = input_total - output_total;

        let per_user_miner_fee = fee / request_count as u64;

        // Verify per-user miner fee does not exceed worst-case budget
        let max_network_fee = self.onchain_state().worst_case_network_fee();
        anyhow::ensure!(
            per_user_miner_fee <= max_network_fee,
            "Per-user miner fee {} sats exceeds worst-case budget {} sats",
            per_user_miner_fee,
            max_network_fee
        );

        // Verify each positional withdrawal output matches the expected amount and address.
        // request.btc_amount is the full withdrawal amount.
        let mut refused = Vec::new();
        for (i, request) in requests.iter().enumerate() {
            let output = &approval.outputs[i];
            let expected_amount = request.btc_amount.saturating_sub(per_user_miner_fee);
            if below_withdrawal_dust(expected_amount) {
                refused.push(RefusedItem::new(
                    CommitmentItem::Request(request.id),
                    "output_below_dust",
                    format!(
                        "Withdrawal output {expected_amount} sats for request {} is below dust \
                         threshold {DUST_RELAY_MIN_VALUE} sats",
                        request.id
                    ),
                ));
                continue;
            }
            anyhow::ensure!(
                output.amount == expected_amount,
                "Output {i} amount {} does not match expected {} for request {:?}",
                output.amount,
                expected_amount,
                request.id
            );
            anyhow::ensure!(
                output.bitcoin_address == request.bitcoin_address,
                "Output {i} address does not match request {:?}",
                request.id
            );
        }
        if !refused.is_empty() {
            return Err(RefusedItems(refused).into());
        }

        // 5. Verify every change output (the trailing outputs after the
        //    per-request ones) goes to the hashi root pubkey and is above dust.
        if output_count > request_count {
            let expected_address =
                hashi_bitcoin::witness_program_from_address(&self.get_deposit_address(None)?)?;
            for (j, change_output) in approval.outputs[request_count..].iter().enumerate() {
                anyhow::ensure!(
                    change_output.bitcoin_address == expected_address,
                    "Change output {j} does not go to hashi root pubkey"
                );
                anyhow::ensure!(
                    change_output.amount >= utxo_pool::TR_DUST_RELAY_MIN_VALUE,
                    "Change output {j} ({} sats) is below dust threshold {} sats",
                    change_output.amount,
                    utxo_pool::TR_DUST_RELAY_MIN_VALUE
                );
            }
        }

        // 5b. Verify the batch fits the guardian limiter's max bucket capacity.
        let (outflow, max_bucket_capacity) = check_commitment_outflow(
            input_total,
            &approval.outputs[request_count..],
            self.local_limiter()
                .map(|limiter| limiter.view().config.max_bucket_capacity),
        )?;

        let tx_weight = estimated_withdrawal_tx_weight(selected_utxos.len(), &approval.outputs)?;
        let min_fee = self
            .config
            .withdrawal_min_fee_rate()
            .max(FeeRate::from_sat_per_vb_unchecked(1))
            .fee_wu(tx_weight)
            .map(|a| a.to_sat())
            .unwrap_or(0);
        anyhow::ensure!(
            fee >= min_fee,
            "Fee {fee} sats is below minimum withdrawal fee {min_fee} sats"
        );
        Ok(PreparedCommitment {
            selected_utxos,
            fee,
            outflow,
            max_bucket_capacity,
            tx_weight,
            ancestor_weight,
            ancestor_fee,
        })
    }

    pub(crate) async fn withdrawal_commitment_fee_rate(
        &self,
        charge: BitcoindCharge,
    ) -> anyhow::Result<FeeRate> {
        let estimate = self
            .btc_monitor()
            .get_recent_fee_rate(self.config.withdrawal_fee_conf_target(), charge)
            .await
            .map_err(FeeEstimateUnavailable)?;
        Ok(withdrawal_fee_rate(&self.config, estimate))
    }

    pub(crate) fn finish_withdrawal_tx_commitment(
        &self,
        approval: &WithdrawalTxCommitment,
        prepared: &PreparedCommitment,
        clamped_fee_rate: FeeRate,
    ) -> anyhow::Result<()> {
        let fee = prepared.fee;
        let ancestor_weight = prepared.ancestor_weight;
        // 6. The fee ceiling allows a multiple of what an honest leader pays,
        //    including the CPFP deficit its unconfirmed ancestors owe.
        let cpfp_deficit = clamped_fee_rate
            .fee_wu(ancestor_weight)
            .map(|a| a.to_sat())
            .unwrap_or(0)
            .saturating_sub(prepared.ancestor_fee);
        let estimated_fee = clamped_fee_rate
            .fee_wu(prepared.tx_weight)
            .map(|a| a.to_sat())
            .unwrap_or(0)
            .saturating_add(cpfp_deficit);
        let max_fee = estimated_fee.saturating_mul(FEE_RATE_TOLERANCE_MULTIPLIER);
        anyhow::ensure!(
            fee <= max_fee,
            "Fee {fee} sats exceeds maximum allowed {max_fee} sats \
             ({FEE_RATE_TOLERANCE_MULTIPLIER}x the estimate of \
             {estimated_fee} sats at {clamped_fee_rate}, including a \
             {cpfp_deficit} sat CPFP deficit for {ancestor_weight} of \
             unconfirmed ancestors)"
        );

        // 7. Rebuild unsigned tx and verify txid matches.
        let tx = self.build_unsigned_withdrawal_tx(&prepared.selected_utxos, &approval.outputs)?;
        let expected_txid = BitcoinTxid::from(tx.compute_txid());
        anyhow::ensure!(
            approval.txid == expected_txid,
            "Txid mismatch: approval has {:?}, rebuilt tx has {:?}",
            approval.txid,
            expected_txid
        );

        {
            let Some(state) = self.onchain_state().caught_up_state() else {
                return Err(MirrorCatchingUp.into());
            };
            let hashi = state.hashi();
            let queue = &hashi.bitcoin().withdrawal_queue;
            check_commitment_against_queue(
                &approval.request_ids,
                queue.has_unsigned_txn(),
                queue.requests().values(),
                prepared.max_bucket_capacity,
                hashi.config.bitcoin_withdrawal_minimum(),
            )?;
        }
        let limiter = self
            .local_limiter()
            .ok_or_else(|| anyhow!("No local guardian limiter to check the commitment against"))?;
        check_commitment_capacity(
            prepared.outflow,
            &limiter.view(),
            self.onchain_state().latest_checkpoint_timestamp_ms(),
        )?;
        Ok(())
    }

    fn commitment_request(&self, id: &Address) -> Result<WithdrawalRequest, RefusedItem> {
        let refuse = |reason, message| {
            Err(RefusedItem::new(
                CommitmentItem::Request(*id),
                reason,
                message,
            ))
        };
        let Some(request) = self.onchain_state().withdrawal_request(id) else {
            return refuse(
                "request_missing",
                format!("Withdrawal request {id} not found in queue"),
            );
        };
        if request.is_committed() {
            return refuse(
                "request_committed",
                format!("Withdrawal request {id} is already committed to a withdrawal transaction"),
            );
        }
        if !request.is_approved() {
            return refuse(
                "request_unapproved",
                format!("Withdrawal request {id} has not been approved"),
            );
        }
        Ok(request)
    }

    pub(crate) fn sign_withdrawal_tx_commitment(
        &self,
        approval: &WithdrawalTxCommitment,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        self.sign_message_proto(approval)
    }

    pub async fn sign_withdrawal_confirmation(
        &self,
        withdrawal_txn_id: &Address,
        gate: &BitcoindGate,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        let txn = self
            .onchain_state()
            .withdrawal_txn(withdrawal_txn_id)
            .ok_or_else(|| {
                anyhow!("WithdrawalTransaction {withdrawal_txn_id} not found on-chain")
            })?;

        // Confirmation is the terminal transition: it marks the withdrawal's
        // inputs spent and finalizes requests whose BTC was already burned at
        // commit. A malicious leader can aggregate confirmation signatures
        // directly, so each validator must independently refuse to sign unless
        // the withdrawal is genuinely finalizable — the leader's own checks are
        // no defense here.

        // (1) The on-chain transaction must be fully signed (every input has an
        // MPC signature and the guardian signatures are attached), i.e. a
        // broadcastable Bitcoin transaction actually exists.
        anyhow::ensure!(
            txn.is_fully_signed(),
            "Refusing to sign confirmation for withdrawal {withdrawal_txn_id}: \
             on-chain transaction is not fully signed"
        );

        // (2) That Bitcoin transaction must itself be confirmed to the
        // configured threshold. This observational check is what a malicious
        // leader cannot forge.
        let charge = gate.take_place().await?;
        let confirmation_threshold = self.onchain_state().bitcoin_confirmation_threshold();
        let txid: bitcoin::Txid = txn.txid.into();
        match self
            .btc_monitor()
            .get_transaction_status(txid, charge)
            .await?
        {
            TxStatus::Confirmed { confirmations } if confirmations >= confirmation_threshold => {}
            status => anyhow::bail!(
                "Refusing to sign confirmation for withdrawal {withdrawal_txn_id}: \
                 Bitcoin transaction {txid} not confirmed to threshold \
                 {confirmation_threshold} (status: {status:?})"
            ),
        }

        let confirmation = WithdrawalConfirmation {
            withdrawal_id: txn.id,
        };

        self.sign_message_proto(&confirmation)
    }

    // --- Guardian: validate and BLS-sign a `StandardWithdrawalRequest` ---

    /// Reject a leader-supplied `timestamp_secs` that skews beyond the tolerance
    /// from this node's checkpoint clock.
    fn bound_leader_timestamp(&self, timestamp_secs: u64) -> anyhow::Result<()> {
        let latest_checkpoint_secs = self.onchain_state().latest_checkpoint_timestamp_ms() / 1000;
        let drift = timestamp_secs.abs_diff(latest_checkpoint_secs);
        anyhow::ensure!(
            drift <= GUARDIAN_TIMESTAMP_TOLERANCE_SECS,
            "Withdrawal timestamp {timestamp_secs} is {drift}s away from local checkpoint \
             {latest_checkpoint_secs} (tolerance: {GUARDIAN_TIMESTAMP_TOLERANCE_SECS}s)"
        );
        Ok(())
    }

    #[tracing::instrument(level = "info", skip_all, fields(%withdrawal_txn_id, seq))]
    pub fn validate_and_sign_guardian_withdrawal_request(
        &self,
        withdrawal_txn_id: &Address,
        timestamp_secs: u64,
        seq: u64,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        self.bound_leader_timestamp(timestamp_secs)?;

        let txn = self
            .onchain_state()
            .withdrawal_txn(withdrawal_txn_id)
            .ok_or_else(|| {
                anyhow!("WithdrawalTransaction {withdrawal_txn_id} not found on-chain")
            })?;
        ensure_ready_to_finalize(&txn)
            .inspect_err(|e| tracing::info!("Refusing guardian withdrawal request: {e}"))?;

        let guardian_request = build_guardian_withdrawal_request(self, &txn, timestamp_secs, seq)?;

        self.sign_message_proto(&guardian_request)
    }

    // --- Step 3: Sign withdrawal (store witness signatures on-chain) ---

    fn unfinalized_withdrawal_txn(
        &self,
        withdrawal_id: &Address,
    ) -> anyhow::Result<WithdrawalTransaction> {
        let txn = self
            .onchain_state()
            .withdrawal_txn(withdrawal_id)
            .ok_or_else(|| anyhow!("WithdrawalTransaction {withdrawal_id} not found on-chain"))?;
        if txn.is_fully_signed() {
            return Err(WithdrawalAlreadyFinalized(*withdrawal_id).into());
        }
        Ok(txn)
    }

    pub fn check_withdrawal_tx_signing_request(
        &self,
        message: &WithdrawalTxSigning,
    ) -> anyhow::Result<WithdrawalTransaction> {
        let txn = self.unfinalized_withdrawal_txn(&message.withdrawal_id)?;
        check_withdrawal_tx_signing_shape(
            &message.signatures,
            &message.guardian_signatures,
            txn.inputs.len(),
        )?;
        Ok(txn)
    }

    #[tracing::instrument(level = "info", skip_all, fields(withdrawal_id = %message.withdrawal_id))]
    pub fn verify_withdrawal_tx_signing(
        &self,
        message: WithdrawalTxSigning,
        expected_limiter_seq: Option<u64>,
        timestamp_secs: Option<u64>,
    ) -> anyhow::Result<VerifiedWithdrawalTxSigning> {
        let txn = self.check_withdrawal_tx_signing_request(&message)?;

        // Single committee-side rate-limit gate: signing is driven unconditionally,
        // so the committee independently re-validates the limit once here, before
        // certifying the finalize — refusing to sign blocks an over-limit broadcast
        // even if the guardian co-signed. Validate-only: the watcher advances the
        // limiter on `WithdrawalSigned`, never from this path.
        //
        // TODO(guardian-seq-durability): this gate is necessarily *after* the
        // guardian co-signed (the cert binds the guardian sigs), so a rejection
        // here — which only happens when this mirror disagrees with the guardian
        // (the defense-in-depth case) — leaves the guardian's seq consumed with no
        // on-chain finalize, nudging that gap wider. It self-heals via the
        // reconcile loop and fires only when catching a guardian/mirror divergence,
        // so likely fine as-is; if it ever proves to matter, one option worth
        // exploring would be a separate committee limiter check *before* the
        // guardian co-signs (extra round-trip, but no consumed-but-not-finalized gap).
        match (self.local_limiter(), expected_limiter_seq) {
            (Some(limiter), Some(expected_seq)) => {
                let amount_sats = withdrawal_limiter_consumption_amount(&txn);
                // Leader's live checkpoint time (drift-bounded); pre-upgrade leaders omit it.
                let timestamp_secs = match timestamp_secs {
                    Some(ts) => {
                        self.bound_leader_timestamp(ts)?;
                        ts
                    }
                    None => txn.created_timestamp_ms / 1000,
                };
                let result = limiter.validate_consume(expected_seq, timestamp_secs, amount_sats);
                self.metrics.record_limiter_validate(
                    &result,
                    metrics::GUARDIAN_LIMITER_CALLSITE_FINALIZE_CERT,
                );
                result.map_err(|e| {
                    anyhow!("Limiter rejected withdrawal {}: {e}", message.withdrawal_id)
                })?;
            }
            (None, None) => {}
            (Some(_), None) => anyhow::bail!(
                "Local limiter is configured but finalize request for withdrawal {} lacks expected_limiter_seq",
                message.withdrawal_id
            ),
            (None, Some(_)) => anyhow::bail!(
                "Finalize request for withdrawal {} carries expected_limiter_seq but local limiter is not configured",
                message.withdrawal_id
            ),
        }

        let tx = self.build_unsigned_withdrawal_tx(&txn.inputs, &txn.all_outputs())?;
        let signing_messages = self.withdrawal_signing_messages(&tx, &txn.inputs)?;
        let guardian_btc_pubkey = self.guardian_btc_pubkey().copied().ok_or_else(|| {
            anyhow!("Guardian BTC pubkey not yet pinned; cannot validate withdrawal")
        })?;
        let guardian_schnorr_pk =
            SchnorrPublicKey::from_byte_array(&guardian_btc_pubkey.serialize())
                .map_err(|e| anyhow!("Failed to convert guardian BTC pubkey: {e}"))?;

        for (i, ((mpc_sig_bytes, guardian_sig_bytes), sighash)) in message
            .signatures
            .iter()
            .zip(message.guardian_signatures.iter())
            .zip(signing_messages.iter())
            .enumerate()
        {
            // MPC: verify against the derived hashi child key.
            let mpc_arr: &[u8; 64] = mpc_sig_bytes.as_slice().try_into().map_err(|_| {
                anyhow!(
                    "MPC signature {i} is not 64 bytes for WithdrawalTransaction {}",
                    message.withdrawal_id
                )
            })?;
            let mpc_sig = SchnorrSignature::from_byte_array(mpc_arr)
                .map_err(|e| anyhow!("Invalid MPC Schnorr signature at input {i}: {e}"))?;
            let input_pubkey = self.deposit_pubkey(txn.inputs[i].derivation_path.as_ref())?;
            let mpc_schnorr_pk = SchnorrPublicKey::from_byte_array(&input_pubkey.serialize())
                .map_err(|e| anyhow!("Failed to convert mpc pubkey for input {i}: {e}"))?;
            mpc_schnorr_pk
                .verify(sighash, &mpc_sig)
                .map_err(|e| anyhow!("MPC signature verification failed for input {i}: {e}"))?;

            // Guardian: verify against the on-chain enclave BTC pubkey.
            // Same sighash — both sigs commit to the same multi_a leaf.
            let guardian_arr: &[u8; 64] =
                guardian_sig_bytes.as_slice().try_into().map_err(|_| {
                    anyhow!(
                        "Guardian signature {i} is not 64 bytes for WithdrawalTransaction {}",
                        message.withdrawal_id
                    )
                })?;
            let guardian_sig = SchnorrSignature::from_byte_array(guardian_arr)
                .map_err(|e| anyhow!("Invalid guardian Schnorr signature at input {i}: {e}"))?;
            guardian_schnorr_pk
                .verify(sighash, &guardian_sig)
                .map_err(|e| {
                    anyhow!("Guardian signature verification failed for input {i}: {e}")
                })?;
        }
        ensure_committed_txid(&txn, &tx)?;
        let txid = tx.compute_txid();
        let signed =
            self.signed_withdrawal_tx(&txn, tx, &message.signatures, &message.guardian_signatures);
        Ok(VerifiedWithdrawalTxSigning {
            message,
            txid,
            signed,
        })
    }

    pub async fn sign_verified_withdrawal_tx_signing(
        &self,
        verified: VerifiedWithdrawalTxSigning,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        let VerifiedWithdrawalTxSigning {
            message,
            txid,
            signed,
        } = verified;
        let verdict = match signed {
            Ok(signed) => {
                let monitor = self.btc_monitor().clone();
                self.finalize_bitcoin_check
                    .check(message.withdrawal_id, signed, move |tx| async move {
                        monitor.test_mempool_accept(tx).await
                    })
                    .await
            }
            Err(e) => self
                .finalize_bitcoin_check
                .unavailable(message.withdrawal_id, format!("{e:#}")),
        };
        verdict.ensure_signable(message.withdrawal_id, txid)?;
        if self
            .onchain_state()
            .withdrawal_txn(&message.withdrawal_id)
            .is_some_and(|latest| latest.is_fully_signed())
        {
            return Err(WithdrawalAlreadyFinalized(message.withdrawal_id).into());
        }
        self.sign_message_proto(&message)
    }

    pub fn check_mpc_input_signatures_request(
        &self,
        message: &MpcInputSignaturesMessage,
    ) -> anyhow::Result<WithdrawalTransaction> {
        let txn = self.unfinalized_withdrawal_txn(&message.withdrawal_id)?;
        check_mpc_input_signatures_shape(&message.indices, &message.signatures, txn.inputs.len())?;
        Ok(txn)
    }

    /// Validate and BLS-sign one incremental chunk of per-input MPC signatures
    /// (`MpcInputSignaturesMessage`). Each `(index, signature)` is verified
    /// against that input's sighash before the member signs the chunk cert, so a
    /// leader cannot obtain a cert over signatures the committee hasn't checked.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(withdrawal_id = %message.withdrawal_id, chunk_size = message.indices.len()),
    )]
    pub fn validate_and_sign_mpc_input_signatures(
        &self,
        message: &MpcInputSignaturesMessage,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        let txn = self.check_mpc_input_signatures_request(message)?;

        let tx = self.build_unsigned_withdrawal_tx(&txn.inputs, &txn.all_outputs())?;
        let signing_messages = self.withdrawal_signing_messages(&tx, &txn.inputs)?;

        for (chunk_pos, (&input_index, mpc_sig_bytes)) in message
            .indices
            .iter()
            .zip(message.signatures.iter())
            .enumerate()
        {
            let i = input_index as usize;
            anyhow::ensure!(
                i < txn.inputs.len(),
                "Chunk input index {i} out of range ({}) for WithdrawalTransaction {}",
                txn.inputs.len(),
                message.withdrawal_id
            );
            let sighash = &signing_messages[i];
            let mpc_arr: &[u8; 64] = mpc_sig_bytes.as_slice().try_into().map_err(|_| {
                anyhow!("MPC signature at chunk position {chunk_pos} (input {i}) is not 64 bytes")
            })?;
            let mpc_sig = SchnorrSignature::from_byte_array(mpc_arr)
                .map_err(|e| anyhow!("Invalid MPC Schnorr signature at input {i}: {e}"))?;
            let input_pubkey = self.deposit_pubkey(txn.inputs[i].derivation_path.as_ref())?;
            let mpc_schnorr_pk = SchnorrPublicKey::from_byte_array(&input_pubkey.serialize())
                .map_err(|e| anyhow!("Failed to convert mpc pubkey for input {i}: {e}"))?;
            mpc_schnorr_pk
                .verify(sighash, &mpc_sig)
                .map_err(|e| anyhow!("MPC signature verification failed for input {i}: {e}"))?;
        }

        self.sign_message_proto(message)
    }

    // --- Generic BLS signing helper ---

    /// Proto-format BLS signing helper. Signs at the current on-chain epoch.
    fn sign_message_proto<T: hashi_types::intent::IntentMessage>(
        &self,
        message: &T,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        self.sign_message_proto_at_epoch(message, self.onchain_state().epoch())
    }

    /// Sign at a specific historical `epoch` using that epoch's DB key.
    pub(crate) fn sign_message_proto_at_epoch<T: hashi_types::intent::IntentMessage>(
        &self,
        message: &T,
        epoch: u64,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        let validator_address = self
            .config
            .validator_address()
            .map_err(|e| anyhow!("No validator address configured: {e}"))?;
        let committee = self
            .onchain_state()
            .state()
            .hashi()
            .committees
            .committees()
            .get(&epoch)
            .cloned()
            .ok_or_else(|| anyhow!("no committee for epoch {epoch}"))?;
        let private_key =
            self.find_signing_key_for_committee(&committee, validator_address, epoch)?;
        let public_key_bytes = private_key.public_key().as_bytes().to_vec().into();
        let signature_bytes = private_key
            .sign(
                self.config.hashi_ids().hashi_object_id,
                epoch,
                validator_address,
                message,
            )
            .signature()
            .as_bytes()
            .to_vec()
            .into();

        Ok(hashi_types::proto::MemberSignature {
            epoch: Some(epoch),
            address: Some(validator_address.to_string()),
            public_key: Some(public_key_bytes),
            signature: Some(signature_bytes),
        })
    }

    // --- Guardian: validate and BLS-sign a `CommitteeTransitionRequest` ---

    /// Rebuild the transition from on-chain state and sign with the historical key.
    #[tracing::instrument(level = "info", skip_all, fields(from_epoch))]
    pub fn validate_and_sign_committee_transition(
        &self,
        from_epoch: u64,
        caller: Address,
    ) -> anyhow::Result<hashi_types::proto::MemberSignature> {
        let validator_address = self
            .config
            .validator_address()
            .map_err(|e| anyhow!("No validator address configured: {e}"))?;

        let (from_committee, new_committee) = self
            .onchain_state()
            .committee_transition(from_epoch)
            .ok_or_else(|| anyhow!("no on-chain committee transition from epoch {from_epoch}"))?;
        if !from_committee
            .members()
            .iter()
            .any(|m| m.validator_address() == caller)
        {
            anyhow::bail!("caller {caller} is not a member of the committee at epoch {from_epoch}");
        }
        if !from_committee
            .members()
            .iter()
            .any(|m| m.validator_address() == validator_address)
        {
            anyhow::bail!("not a member of the committee at epoch {from_epoch}");
        }

        // The verbatim on-chain committee: Move's
        // `submit_committee_handoff` verifies the aggregated cert over a
        // `CommitteeTransitionRequest` it rebuilds from the stored
        // committee, so these are the only bytes worth signing.
        let transition = hashi_types::guardian::CommitteeTransitionRequest { new_committee };

        self.sign_message_proto_at_epoch(&transition, from_epoch)
    }

    // --- MPC BTC tx signing ---

    fn require_signing_manager(
        &self,
        epoch: u64,
    ) -> anyhow::Result<Arc<crate::mpc::SigningManager>> {
        self.signing_manager_for(epoch).ok_or_else(|| {
            anyhow::anyhow!(
                "SigningManager not available for epoch {epoch}; \
                 reconciliation may be catching up"
            )
        })
    }

    pub fn check_withdrawal_signing_request(
        &self,
        withdrawal_txn_id: &Address,
        requested_input_indices: &[u64],
    ) -> anyhow::Result<()> {
        let txn = self
            .onchain_state()
            .withdrawal_txn(withdrawal_txn_id)
            .ok_or_else(|| {
                anyhow!("WithdrawalTransaction {withdrawal_txn_id} not found on-chain")
            })?;
        let epoch = self.onchain_state().epoch();
        ensure_current_signing_epoch(&txn, epoch)?;
        self.require_signing_manager(epoch)?;
        let selected = select_withdrawal_signing_indices(&txn.signing, requested_input_indices)?;
        anyhow::ensure!(
            !selected.is_empty(),
            "WithdrawalTransaction {withdrawal_txn_id} has no unsigned input to sign"
        );
        Ok(())
    }

    #[tracing::instrument(level = "info", skip_all, fields(withdrawal_txn_id = %withdrawal_txn_id))]
    pub fn prepare_withdrawal_signing(
        &self,
        withdrawal_txn_id: &Address,
        requested_input_indices: &[u64],
    ) -> anyhow::Result<PreparedWithdrawalSigning> {
        let txn = self
            .onchain_state()
            .withdrawal_txn(withdrawal_txn_id)
            .ok_or_else(|| {
                anyhow!("WithdrawalTransaction {withdrawal_txn_id} not found on-chain")
            })?;

        // Rebuild the unsigned BTC tx and verify the txid matches
        let unsigned_tx = self.build_unsigned_withdrawal_tx(&txn.inputs, &txn.all_outputs())?;
        ensure_committed_txid(&txn, &unsigned_tx)?;

        let epoch = self.onchain_state().epoch();
        ensure_current_signing_epoch(&txn, epoch)?;
        let signing_manager = self.require_signing_manager(epoch)?;
        let randomness: &[u8; 32] = txn
            .randomness
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Withdrawal {} randomness is not 32 bytes", txn.id))?;
        let signing_messages = self.withdrawal_signing_messages(&unsigned_tx, &txn.inputs)?;
        let txn_id = txn.id;
        // Presig indices come from the current on-chain slots, so signing can resume in any order.
        let signing = &txn.signing;
        let inputs = &txn.inputs;
        let selected_input_indices =
            select_withdrawal_signing_indices(signing, requested_input_indices)?;
        let mut requests = Vec::with_capacity(selected_input_indices.len());
        let mut index_by_id: HashMap<Address, usize> =
            HashMap::with_capacity(selected_input_indices.len());
        for input_index in selected_input_indices {
            let message = signing_messages
                .get(input_index)
                .expect("validated input_index is in range for signing_messages");
            let global_presig_index = signing
                .pending_index(input_index)
                .expect("validated input_index is pending");
            let signing_id = withdrawal_input_signing_id(&txn_id, input_index as u32);
            let derivation_address = inputs
                .get(input_index)
                .map(withdrawal_input_derivation_address)
                .expect("validated input_index is in range for txn.inputs");
            index_by_id.insert(signing_id, input_index);
            requests.push(crate::mpc::SignInput {
                signing_id,
                message: message.to_vec(),
                global_presig_index,
                derivation_address: Some(derivation_address),
                message_delta: crate::mpc::types::message_delta(
                    randomness,
                    input_index as u32,
                    message,
                ),
            });
        }
        Ok(PreparedWithdrawalSigning {
            epoch,
            signing_manager,
            requests,
            index_by_id,
        })
    }

    pub(crate) fn signed_withdrawal_tx(
        &self,
        txn: &WithdrawalTransaction,
        mut tx: bitcoin::Transaction,
        mpc_signatures: &[Vec<u8>],
        guardian_signatures: &[Vec<u8>],
    ) -> anyhow::Result<bitcoin::Transaction> {
        ensure_committed_txid(txn, &tx)?;
        anyhow::ensure!(
            mpc_signatures.len() == tx.input.len(),
            "MPC signature count mismatch: tx has {} inputs, got {} signatures",
            tx.input.len(),
            mpc_signatures.len()
        );
        anyhow::ensure!(
            guardian_signatures.len() == tx.input.len(),
            "Guardian signature count mismatch: tx has {} inputs, got {} signatures",
            tx.input.len(),
            guardian_signatures.len()
        );
        anyhow::ensure!(
            tx.input.len() == txn.inputs.len(),
            "Input count mismatch: tx has {} inputs, txn has {}",
            tx.input.len(),
            txn.inputs.len()
        );

        for (((input, txn_input), mpc_sig), guardian_sig) in tx
            .input
            .iter_mut()
            .zip(txn.inputs.iter())
            .zip(mpc_signatures)
            .zip(guardian_signatures)
        {
            input.witness = self.withdrawal_input_witness(
                txn_input.derivation_path.as_ref(),
                mpc_sig,
                guardian_sig,
            )?;
        }

        Ok(tx)
    }

    pub(crate) fn withdrawal_input_witness(
        &self,
        derivation_path: Option<&Address>,
        mpc_signature: &[u8],
        guardian_signature: &[u8],
    ) -> anyhow::Result<bitcoin::Witness> {
        let (script, control_block, _) = self.deposit_spend_artifacts(derivation_path)?;
        let mut witness = bitcoin::Witness::new();
        witness.push(mpc_signature);
        witness.push(guardian_signature);
        witness.push(script.to_bytes());
        witness.push(control_block.serialize());
        Ok(witness)
    }

    pub(crate) fn sign_withdrawal_locally(
        &self,
        prepared: PreparedWithdrawalSigning,
    ) -> LocalWithdrawalSigning {
        let PreparedWithdrawalSigning {
            epoch,
            signing_manager,
            requests,
            index_by_id,
        } = prepared;
        let seals = self.onchain_state().presig_seals(epoch);
        let (result_tx, result_rx) = tokio::sync::mpsc::unbounded_channel();
        let batch_start = std::time::Instant::now();
        let span = tracing::info_span!(
            target: "hashi::mpc::signing",
            "sign",
            num_inputs = requests.len()
        );
        let local = span.in_scope(|| {
            signing_manager.prepare_local(
                requests,
                &seals,
                WITHDRAWAL_SIGNING_TIMEOUT,
                &self.metrics,
                &result_tx,
            )
        });
        self.onchain_state()
            .ask_tob_unsealed_batches(epoch, &local.unsealed);
        LocalWithdrawalSigning {
            epoch,
            signing_manager,
            index_by_id,
            local,
            batch_start,
            span,
            result_tx,
            result_rx,
        }
    }

    pub(crate) async fn mpc_sign_withdrawal_tx(
        &self,
        signing: LocalWithdrawalSigning,
        gate: &RunGate,
        sink: tokio::sync::mpsc::Sender<
            Result<hashi_types::proto::SignWithdrawalTransactionPartial, tonic::Status>,
        >,
    ) -> anyhow::Result<()> {
        let LocalWithdrawalSigning {
            epoch,
            signing_manager,
            index_by_id,
            local,
            batch_start,
            span,
            result_tx,
            mut result_rx,
        } = signing;
        let p2p_channel = RpcP2PChannel::new(
            self.onchain_state().clone(),
            epoch,
            crate::metrics::MPC_LABEL_SIGNING,
        )
        .with_max_owned_shares(signing_manager.max_owned_count());
        let metrics = &*self.metrics;
        let collect = signing_manager
            .complete(&p2p_channel, local, gate, metrics, result_tx)
            .instrument(span);
        let forward = forward_signing_results(
            &mut result_rx,
            &index_by_id,
            &sink,
            metrics,
            batch_start,
            || signing_manager.presignatures_remaining() as i64,
        );
        tokio::join!(collect, forward);
        Ok(())
    }

    pub(crate) fn withdrawal_signing_messages(
        &self,
        unsigned_tx: &bitcoin::Transaction,
        inputs: &[Utxo],
    ) -> anyhow::Result<Vec<[u8; 32]>> {
        let spend_inputs = inputs
            .iter()
            .map(|input| {
                let address = self.get_deposit_address(input.derivation_path.as_ref())?;
                let (_, _, leaf_hash) =
                    self.deposit_spend_artifacts(input.derivation_path.as_ref())?;
                Ok((
                    TxOut {
                        value: Amount::from_sat(input.amount),
                        script_pubkey: address.script_pubkey(),
                    },
                    leaf_hash,
                ))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let prevouts = spend_inputs
            .iter()
            .map(|(txout, _)| txout.clone())
            .collect::<Vec<_>>();
        let leaf_hashes = spend_inputs
            .iter()
            .map(|(_, leaf_hash)| *leaf_hash)
            .collect::<Vec<TapLeafHash>>();

        Ok(hashi_bitcoin::taproot_script_spend_sighashes(
            unsigned_tx,
            &prevouts,
            &leaf_hashes,
        ))
    }

    // --- UTXO selection and tx crafting ---

    /// Build an unsigned Bitcoin transaction for a withdrawal. This is used both
    /// by the leader when initially crafting the tx, and by validators when
    /// verifying that a proposed `WithdrawalTxCommitment` produces the expected txid.
    pub fn build_unsigned_withdrawal_tx(
        &self,
        selected_utxos: &[Utxo],
        outputs: &[OutputUtxo],
    ) -> anyhow::Result<bitcoin::Transaction> {
        // Output addresses are checked upstream, so a bad one is a bug.
        Ok(
            hashi_bitcoin::unsigned_withdrawal_tx(selected_utxos, outputs)
                .expect("invalid bitcoin address in output"),
        )
    }

    /// Build a withdrawal commitment for a batch of approved requests: select
    /// UTXOs using the batching-aware coin selection algorithm, build the
    /// unsigned BTC tx, and return a `WithdrawalTxCommitment` covering the
    /// selected requests. Coin selection never picks an input in
    /// `excluded_inputs`.
    #[tracing::instrument(level = "debug", skip_all, fields(request_count = requests.len()))]
    pub async fn build_withdrawal_tx_commitment(
        &self,
        requests: &[WithdrawalRequest],
        excluded_inputs: &BTreeSet<UtxoId>,
    ) -> Result<WithdrawalTxCommitment, WithdrawalCommitmentError> {
        let fee_rate = self
            .withdrawal_commitment_fee_rate(None)
            .await
            .map_err(WithdrawalCommitmentError::FeeEstimateFailed)?;
        let min_fee_rate = self.config.withdrawal_min_fee_rate();

        let change_address = self
            .get_deposit_address(None)
            .map_err(WithdrawalCommitmentError::BtcTxBuildFailed)?;

        let configured_max_inputs = CoinSelectionParams::DEFAULT_MAX_INPUTS;
        let configured_long_term_fee_rate = CoinSelectionParams::DEFAULT_LONG_TERM_FEE_RATE;

        // Snapshot both maps under a single read-lock so they are always
        // mutually consistent (e.g., a WithdrawalConfirmed cannot update
        // one map but not the other between the two reads).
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
        let confirmed_unlocked_ids = confirmed_unlocked_utxo_ids(&utxo_records, &withdrawal_txns);
        let confirmation_ages = if fee_rate < CoinSelectionParams::DEFAULT_HIGH_FEE_RATE_THRESHOLD {
            self.resolve_confirmed_utxo_ages(&confirmed_unlocked_ids)
                .await
        } else {
            BTreeMap::new()
        };

        // Query Bitcoin in parallel for the confirmation count of every
        // pending withdrawal so we can accurately fill AncestorTx::confirmations
        // instead of always hardcoding 0.
        let tx_confirmations = fetch_withdrawal_tx_confirmations(self, &withdrawal_txns).await;

        // Map available (unlocked) UTXOs to UtxoCandidates.
        let candidates: Vec<UtxoCandidate> = utxo_records
            .values()
            .filter(|r| r.spent_by.is_none() && !excluded_inputs.contains(&r.utxo.id))
            .filter_map(|r| {
                let status =
                    build_utxo_status(self, r, &withdrawal_txns, &tx_confirmations, &utxo_records);
                if !fits_pending_package_limit(status.chain_depth()) {
                    return None;
                }
                Some(UtxoCandidate {
                    id: r.utxo.id,
                    amount: r.utxo.amount,
                    confirmation_age_blocks: confirmation_ages.get(&r.utxo.id).copied(),
                    spend_path: SpendPath::TaprootScriptPath2of2,
                    status,
                })
            })
            .collect();

        // Drain versus consolidate: size the batch cap by comparing the
        // queue depth to the available pool. `candidates` is the set coin
        // selection draws from.
        let batch_request_cap = withdrawal_batch_request_cap(requests.len(), candidates.len());
        let configured_max_requests = self
            .config
            .withdrawal_max_batch_size()
            .min(batch_request_cap)
            .min(requests.len());
        tracing::debug!(
            pending_requests = requests.len(),
            available_utxos = candidates.len(),
            batch_request_cap,
            configured_max_requests,
            "Sized the withdrawal batch cap from queue depth versus pool size",
        );

        // Map on-chain WithdrawalRequests to the coin-selector view.
        // btc_amount is the full withdrawal amount.
        let mut mapped_requests: Vec<utxo_pool::WithdrawalRequest> = requests
            .iter()
            .map(|r| utxo_pool::WithdrawalRequest {
                id: r.id,
                recipient: r.bitcoin_address.clone(),
                amount: r.btc_amount,
                timestamp_ms: r.created_timestamp_ms,
            })
            .collect();

        let mut last_selection_error = None;
        let mut result = None;
        let mut attempt_error_counts = BTreeMap::<&'static str, usize>::new();
        let mut representative_errors = BTreeMap::<&'static str, String>::new();
        let mut attempted_request_counts = 0usize;
        let mut request_count = configured_max_requests;
        while request_count > 0 {
            let max_inputs = safe_withdrawal_flow_max_inputs(request_count, configured_max_inputs);
            if max_inputs == 0 {
                request_count -= 1;
                continue;
            }

            let params = CoinSelectionParams {
                max_inputs,
                min_fee_rate,
                long_term_fee_rate: configured_long_term_fee_rate,
                max_fee_per_request: self.onchain_state().worst_case_network_fee(),
                max_withdrawal_requests: request_count,
                max_mempool_chain_depth: self.config.max_mempool_chain_depth(),
                ..CoinSelectionParams::new(change_address.clone())
            };

            attempted_request_counts += 1;

            match utxo_pool::select_coins(
                &candidates,
                &mapped_requests[..request_count],
                &params,
                fee_rate,
            ) {
                Ok(selection) => {
                    if request_count < configured_max_requests {
                        tracing::info!(
                            selected_requests = selection.selected_requests.len(),
                            selected_inputs = selection.inputs.len(),
                            configured_max_requests,
                            configured_max_inputs,
                            max_inputs,
                            "Reduced withdrawal batch to stay within Sui commit limits",
                        );
                    }
                    result = Some(selection);
                    break;
                }
                Err(e) => {
                    let error_kind = e.metric_label();
                    *attempt_error_counts.entry(error_kind).or_default() += 1;
                    self.metrics
                        .utxo_selection_attempt_failures_total
                        .with_label_values(&[error_kind])
                        .inc();
                    tracing::debug!(
                        request_count,
                        max_inputs,
                        error_kind,
                        error = %e,
                        "UTXO selection attempt failed",
                    );
                    representative_errors.entry(error_kind).or_insert_with(|| {
                        format!("request_count={request_count}, max_inputs={max_inputs}, error={e}")
                    });
                    let next = next_request_count(&e, &mut mapped_requests, request_count);
                    last_selection_error = Some((request_count, max_inputs, e));
                    request_count = next;
                }
            }
        }

        let result = result.ok_or_else(|| {
            let last_error =
                last_selection_error
                    .as_ref()
                    .map(|(request_count, max_inputs, error)| {
                        (*request_count, *max_inputs, error.to_string())
                    });
            tracing::warn!(
                configured_max_requests,
                configured_max_inputs,
                attempted_request_counts,
                error_counts = ?attempt_error_counts,
                representative_errors = ?representative_errors,
                last_error = ?last_error,
                "No withdrawal request count passed UTXO selection",
            );
            WithdrawalCommitmentError::UtxoSelectionFailed(anyhow!(
                last_selection_error
                    .map(|(_, _, e)| e.to_string())
                    .unwrap_or_else(|| "no withdrawal request count fits Sui commit limits".into())
            ))
        })?;

        // Build outputs: one per selected request (net amount already deducted),
        // plus an optional change output.
        let mut outputs: Vec<OutputUtxo> = result
            .withdrawal_outputs
            .iter()
            .map(|o| OutputUtxo {
                amount: o.amount,
                bitcoin_address: o.recipient.clone(),
            })
            .collect();

        if let Some(change_amount) = result.change {
            outputs.push(OutputUtxo {
                amount: change_amount,
                bitcoin_address: hashi_bitcoin::witness_program_from_address(&change_address)
                    .map_err(WithdrawalCommitmentError::BtcTxBuildFailed)?,
            });
        }

        let selected_utxos: Vec<UtxoId> = result.inputs.iter().map(|u| u.id).collect();
        let request_ids: Vec<Address> = result.selected_requests.iter().map(|r| r.id).collect();

        // Resolve UtxoCandidates back to full Utxo objects for tx building.
        let selected_input_utxos: Vec<Utxo> = result
            .inputs
            .iter()
            .map(|c| self.onchain_state().active_utxo(&c.id))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                WithdrawalCommitmentError::BtcTxBuildFailed(anyhow!(
                    "a selected UTXO disappeared from the pool between selection and tx build"
                ))
            })?;

        let tx = self
            .build_unsigned_withdrawal_tx(&selected_input_utxos, &outputs)
            .map_err(WithdrawalCommitmentError::BtcTxBuildFailed)?;
        let txid = BitcoinTxid::from(tx.compute_txid());

        Ok(WithdrawalTxCommitment {
            request_ids,
            selected_utxos,
            outputs,
            txid,
        })
    }

    /// Resolve confirmation ages for confirmed unlocked UTXOs from one stable
    /// Bitcoin height snapshot.
    ///
    /// Best-effort: resolution failures degrade to an empty map so withdrawal
    /// funding and ordinary smallest-first consolidation remain available.
    async fn resolve_confirmed_utxo_ages(&self, ids: &[UtxoId]) -> BTreeMap<UtxoId, u32> {
        if ids.is_empty() {
            return BTreeMap::new();
        }
        let txids: BTreeSet<bitcoin::Txid> = ids.iter().map(|id| id.txid.into()).collect();
        let result = self
            .btc_monitor()
            .resolve_utxo_confirmation_heights(txids)
            .await
            .and_then(|snapshot| confirmation_age_blocks_by_utxo_id(ids, &snapshot));
        match result {
            Ok(ages) => ages,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "Failed to resolve confirmed UTXO ages; using ordinary consolidation order",
                );
                self.metrics
                    .utxo_confirmation_age_resolution_failures_total
                    .inc();
                BTreeMap::new()
            }
        }
    }

    #[tracing::instrument(level = "debug", skip_all, fields(request_id = %request.id))]
    pub(crate) async fn screen_withdrawal(
        &self,
        request: &WithdrawalRequest,
        caller: trm::Caller,
    ) -> Result<(), WithdrawalApprovalError> {
        let Some(trm) = self.trm_client() else {
            return Ok(());
        };
        let bitcoin_address = hashi_bitcoin::address_string_from_witness_program(
            &request.bitcoin_address,
            self.config.bitcoin_network(),
        )
        .map_err(WithdrawalApprovalError::NeverRetry)?;
        let started = std::time::Instant::now();
        let result = trm
            .screen_withdrawal(&bitcoin_address, request.sender, caller)
            .await;
        self.metrics.record_trm_screening(
            metrics::TRM_FLOW_WITHDRAWAL,
            &result,
            started.elapsed().as_secs_f64(),
        );
        withdrawal_screening_outcome(request.id, result)
    }
}

fn withdrawal_screening_outcome(
    request_id: Address,
    result: Result<trm::Verdict, trm::TrmError>,
) -> Result<(), WithdrawalApprovalError> {
    match result {
        Ok(trm::Verdict::Approved) => Ok(()),
        Ok(trm::Verdict::Pending) => {
            let e = anyhow!("TRM has not finished screening withdrawal request {request_id}");
            tracing::info!(request_id = %request_id, "{e}");
            Err(WithdrawalApprovalError::AmlServiceError(e))
        }
        Ok(trm::Verdict::Rejected(reason)) => {
            tracing::warn!(
                request_id = %request_id,
                "TRM rejected withdrawal request: {reason}"
            );
            Err(WithdrawalApprovalError::SanctionsCheckRejected(anyhow!(
                reason
            )))
        }
        Err(trm::TrmError::Transient(e)) => {
            tracing::warn!(
                request_id = %request_id,
                "TRM is unavailable to screen withdrawal request: {e:#}"
            );
            Err(WithdrawalApprovalError::AmlServiceError(e))
        }
        Err(trm::TrmError::Permanent(e)) => {
            tracing::warn!(
                request_id = %request_id,
                "TRM could not screen withdrawal request: {e:#}"
            );
            Err(WithdrawalApprovalError::SanctionsCheckRejected(e))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WithdrawalApprovalErrorKind {
    AlreadyApproved,
    AmlServiceError,
    FailedQuorum,
    SubmitFailed,
    TimedOut,
    TaskFailed,
    NeverRetry,
}

impl RetryPolicy for WithdrawalApprovalErrorKind {
    fn retry_base_delay_ms(self) -> u64 {
        match self {
            Self::AlreadyApproved
            | Self::AmlServiceError
            | Self::FailedQuorum
            | Self::SubmitFailed
            | Self::TaskFailed
            | Self::TimedOut => 5 * 1000,
            Self::NeverRetry => u64::MAX,
        }
    }

    fn max_delay_ms(self) -> u64 {
        2 * 60 * 1000
    }

    fn max_retries(self) -> u32 {
        match self {
            Self::AlreadyApproved
            | Self::AmlServiceError
            | Self::FailedQuorum
            | Self::SubmitFailed
            | Self::TaskFailed
            | Self::TimedOut => u32::MAX,
            Self::NeverRetry => 0,
        }
    }
}

#[derive(Debug, Error)]
pub enum WithdrawalApprovalError {
    #[error("Already approved: {0}")]
    AlreadyApproved(#[source] anyhow::Error),

    #[error("AML service error: {0}")]
    AmlServiceError(#[source] anyhow::Error),

    #[error("Sanctions check rejected withdrawal request: {0}")]
    SanctionsCheckRejected(#[source] anyhow::Error),

    #[error("Never retry: {0}")]
    NeverRetry(#[source] anyhow::Error),
}

impl WithdrawalApprovalError {
    pub fn kind(&self) -> WithdrawalApprovalErrorKind {
        match self {
            Self::AlreadyApproved(_) => WithdrawalApprovalErrorKind::AlreadyApproved,
            Self::AmlServiceError(_) => WithdrawalApprovalErrorKind::AmlServiceError,
            Self::SanctionsCheckRejected(_) | Self::NeverRetry(_) => {
                WithdrawalApprovalErrorKind::NeverRetry
            }
        }
    }
}

#[derive(Debug, Error)]
#[error("WithdrawalTransaction {0} is already finalized")]
pub struct WithdrawalAlreadyFinalized(pub Address);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct MalformedSigningRequest(String);

pub struct VerifiedWithdrawalTxSigning {
    message: WithdrawalTxSigning,
    txid: bitcoin::Txid,
    signed: anyhow::Result<bitcoin::Transaction>,
}

pub struct PreparedWithdrawalSigning {
    epoch: u64,
    signing_manager: Arc<crate::mpc::SigningManager>,
    requests: Vec<crate::mpc::SignInput>,
    index_by_id: HashMap<Address, usize>,
}

pub(crate) struct LocalWithdrawalSigning {
    epoch: u64,
    signing_manager: Arc<crate::mpc::SigningManager>,
    index_by_id: HashMap<Address, usize>,
    local: LocalSigning,
    batch_start: std::time::Instant,
    span: tracing::Span,
    result_tx: tokio::sync::mpsc::UnboundedSender<(
        Address,
        crate::mpc::types::SigningResult<SchnorrSignature>,
    )>,
    result_rx: tokio::sync::mpsc::UnboundedReceiver<(
        Address,
        crate::mpc::types::SigningResult<SchnorrSignature>,
    )>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WithdrawalCommitmentErrorKind {
    BtcTxBuildFailed,
    CommitmentCheckFailed,
    NotOldest,
    OverCapacity,
    FailedQuorum,
    SubmitFailed,
    FeeEstimateFailed,
    UtxoSelectionFailed,
    TimedOut,
}

impl RetryPolicy for WithdrawalCommitmentErrorKind {
    fn retry_base_delay_ms(self) -> u64 {
        5 * 1000
    }

    fn max_delay_ms(self) -> u64 {
        60 * 1000
    }

    fn max_retries(self) -> u32 {
        u32::MAX
    }
}

#[derive(Debug, Error)]
pub enum WithdrawalCommitmentError {
    #[error("BTC tx build failed: {0}")]
    BtcTxBuildFailed(#[source] anyhow::Error),

    #[error("Fee estimate failed: {0}")]
    FeeEstimateFailed(#[source] anyhow::Error),

    #[error("UTXO selection failed: {0}")]
    UtxoSelectionFailed(#[source] anyhow::Error),

    #[error("Commitment check failed: {0}")]
    CommitmentCheckFailed(#[source] anyhow::Error),

    #[error("Commitment check refused the batch: {0}")]
    NotOldest(#[source] anyhow::Error),

    #[error("Commitment check refused the batch: {0}")]
    OverCapacity(#[source] anyhow::Error),
}

impl WithdrawalCommitmentError {
    pub fn kind(&self) -> WithdrawalCommitmentErrorKind {
        match self {
            Self::BtcTxBuildFailed(_) => WithdrawalCommitmentErrorKind::BtcTxBuildFailed,
            Self::FeeEstimateFailed(_) => WithdrawalCommitmentErrorKind::FeeEstimateFailed,
            Self::UtxoSelectionFailed(_) => WithdrawalCommitmentErrorKind::UtxoSelectionFailed,
            Self::CommitmentCheckFailed(_) => WithdrawalCommitmentErrorKind::CommitmentCheckFailed,
            Self::NotOldest(_) => WithdrawalCommitmentErrorKind::NotOldest,
            Self::OverCapacity(_) => WithdrawalCommitmentErrorKind::OverCapacity,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WithdrawalBroadcastErrorKind {
    BitcoinRpc,
    SuiConfirmation,
    TaskFailed,
}

impl RetryPolicy for WithdrawalBroadcastErrorKind {
    fn retry_base_delay_ms(self) -> u64 {
        30 * 1000
    }

    fn max_delay_ms(self) -> u64 {
        10 * 60 * 1000
    }

    fn max_retries(self) -> u32 {
        u32::MAX
    }
}

#[derive(Debug, Error)]
#[error("{kind:?}: {source}")]
pub struct WithdrawalBroadcastError {
    kind: WithdrawalBroadcastErrorKind,
    #[source]
    source: anyhow::Error,
}

impl WithdrawalBroadcastError {
    pub fn new(kind: WithdrawalBroadcastErrorKind, source: anyhow::Error) -> Self {
        Self { kind, source }
    }

    pub fn kind(&self) -> WithdrawalBroadcastErrorKind {
        self.kind
    }
}

pub(crate) fn withdrawal_input_derivation_address(input: &Utxo) -> [u8; 32] {
    crate::deposits::normalized_derivation_path(input.derivation_path.as_ref()).into_inner()
}

fn withdrawal_input_signing_id(withdrawal_txn_id: &Address, input_index: u32) -> Address {
    let bytes =
        bcs::to_bytes(&(withdrawal_txn_id, input_index)).expect("serialization should succeed");
    Address::new(Blake2b256::digest(&bytes).digest)
}

/// Return the unlocked UTXOs that are known to be confirmed by the on-chain
/// snapshot.
///
/// Change outputs are pending while their producing withdrawal remains in the
/// same snapshot. Once that withdrawal has been removed, they are promoted to
/// confirmed, matching [`build_utxo_status`].
pub(crate) fn confirmed_unlocked_utxo_ids(
    records: &BTreeMap<UtxoId, UtxoRecord>,
    withdrawal_txns: &BTreeMap<Address, WithdrawalTransaction>,
) -> Vec<UtxoId> {
    records
        .values()
        .filter(|record| {
            record.spent_by.is_none()
                && record
                    .produced_by
                    .is_none_or(|producer| !withdrawal_txns.contains_key(&producer))
        })
        .map(|record| record.utxo.id)
        .collect()
}

fn confirmation_age_blocks_by_utxo_id(
    ids: &[UtxoId],
    snapshot: &UtxoHeightSnapshot,
) -> anyhow::Result<BTreeMap<UtxoId, u32>> {
    ids.iter()
        .map(|&id| {
            let txid: bitcoin::Txid = id.txid.into();
            let confirmation_height = snapshot
                .confirmation_height_by_txid
                .get(&txid)
                .copied()
                .ok_or_else(|| anyhow!("missing confirmation height for UTXO {id:?}"))?;
            Ok((id, snapshot.tip.height.saturating_sub(confirmation_height)))
        })
        .collect()
}

/// Query Bitcoin in parallel for the confirmation count of every pending
/// withdrawal transaction. Returns a map from withdrawal ID to confirmation
/// count. Withdrawals that are in the mempool, not found, or whose RPC call
/// fails are mapped to 0 (treated as unconfirmed).
async fn fetch_withdrawal_tx_confirmations(
    hashi: &Hashi,
    withdrawal_txns: &BTreeMap<Address, WithdrawalTransaction>,
) -> HashMap<Address, u32> {
    let futures: Vec<_> = withdrawal_txns
        .iter()
        .map(|(id, txn)| async {
            let btc_txid = txn.txid.into();
            let confs = match hashi
                .btc_monitor()
                .get_transaction_status(btc_txid, None)
                .await
            {
                Ok(TxStatus::Confirmed { confirmations }) => confirmations,
                // Mempool, not found, or RPC error — treat as unconfirmed.
                _ => 0,
            };
            (*id, confs)
        })
        .collect();
    futures::future::join_all(futures)
        .await
        .into_iter()
        .collect()
}

/// Build the [`UtxoStatus`] for a UTXO record using a pre-fetched snapshot.
///
/// For confirmed UTXOs (`produced_by = None`) this is simply
/// [`UtxoStatus::Confirmed`]. For unconfirmed change outputs
/// (`produced_by = Some(withdrawal_id)`) we walk the full ancestor chain
/// so that CPFP weight and mempool depth are accurately computed even for
/// multi-level chains. If the producing withdrawal has already been removed
/// from `withdrawal_txns` (confirmed and cleared), we promote the UTXO
/// to `Confirmed` — it is safe to spend immediately.
fn build_utxo_status(
    hashi: &Hashi,
    record: &UtxoRecord,
    withdrawal_txns: &BTreeMap<Address, WithdrawalTransaction>,
    tx_confirmations: &HashMap<Address, u32>,
    utxo_records: &BTreeMap<UtxoId, UtxoRecord>,
) -> UtxoStatus {
    let Some(producing_id) = record.produced_by else {
        return UtxoStatus::Confirmed;
    };

    let chain = build_ancestor_chain(
        hashi,
        producing_id,
        withdrawal_txns,
        tx_confirmations,
        utxo_records,
    );

    if chain.is_empty() {
        // The producing withdrawal was confirmed and removed from
        // withdrawal_txns. The UTXO is safe to spend.
        UtxoStatus::Confirmed
    } else {
        UtxoStatus::Pending { chain }
    }
}

/// Maximum pending transaction package size permitted by Bitcoin Core's
/// relay policy (`DEFAULT_ANCESTOR_LIMIT = 25`). Bitcoin Core counts the
/// candidate transaction itself plus all of its unique unconfirmed
/// ancestors across every input, so at most `MAX_PENDING_PACKAGE_TXS - 1`
/// unique pending ancestors are allowed in aggregate.
pub const MAX_PENDING_PACKAGE_TXS: usize = 25;

/// Returns whether `pending_ancestors` plus the new withdrawal transaction
/// fits within [`MAX_PENDING_PACKAGE_TXS`].
pub(crate) const fn fits_pending_package_limit(pending_ancestors: usize) -> bool {
    // Bitcoin Core counts the new transaction itself toward its ancestor limit
    let package_txs = pending_ancestors.saturating_add(1);
    package_txs <= MAX_PENDING_PACKAGE_TXS
}

struct UnconfirmedAncestry<'a> {
    withdrawal_txns: &'a BTreeMap<Address, WithdrawalTransaction>,
    utxo_records: &'a BTreeMap<UtxoId, UtxoRecord>,
    pending_txids: Option<HashSet<BitcoinTxid>>,
    walked: HashMap<Address, Ancestor>,
}

struct Ancestor {
    weight: Weight,
    fee: u64,
}

impl<'a> UnconfirmedAncestry<'a> {
    fn new(
        withdrawal_txns: &'a BTreeMap<Address, WithdrawalTransaction>,
        utxo_records: &'a BTreeMap<UtxoId, UtxoRecord>,
    ) -> Self {
        Self {
            withdrawal_txns,
            utxo_records,
            pending_txids: None,
            walked: HashMap::new(),
        }
    }

    fn walk(&mut self, record: &UtxoRecord) {
        if let Some(producing_id) = record.produced_by {
            self.walk_txn(producing_id);
        }
    }

    fn ancestor_count(&self) -> usize {
        self.walked.len()
    }

    fn package(&self) -> (Weight, u64) {
        self.walked
            .values()
            .fold((Weight::ZERO, 0), |(weight, fee), ancestor| {
                (weight + ancestor.weight, fee.saturating_add(ancestor.fee))
            })
    }

    fn walk_txn(&mut self, wid: Address) {
        if self.walked.contains_key(&wid) {
            return;
        }
        let Some(txn) = self.withdrawal_txns.get(&wid) else {
            return;
        };
        let (weight, fee) = withdrawal_txn_weight(txn).map_or((Weight::ZERO, 0), |weight| {
            (weight, withdrawal_txn_fee(txn))
        });
        self.walked.insert(wid, Ancestor { weight, fee });
        for input in &txn.inputs {
            if let Some(parent) = self.parent(input) {
                self.walk_txn(parent);
            }
        }
    }

    fn parent(&mut self, input: &Utxo) -> Option<Address> {
        let withdrawal_txns = self.withdrawal_txns;
        let pending_txids = self
            .pending_txids
            .get_or_insert_with(|| withdrawal_txns.values().map(|txn| txn.txid).collect());
        if !pending_txids.contains(&input.id.txid) {
            return None;
        }
        self.utxo_records.get(&input.id)?.produced_by
    }
}

fn withdrawal_txn_weight(txn: &WithdrawalTransaction) -> anyhow::Result<Weight> {
    estimated_withdrawal_tx_weight(
        txn.inputs.len(),
        txn.withdrawal_outputs.iter().chain(&txn.change_outputs),
    )
}

fn withdrawal_txn_fee(txn: &WithdrawalTransaction) -> u64 {
    let input_total: u64 = txn.inputs.iter().map(|u| u.amount).sum();
    let output_total: u64 = txn
        .withdrawal_outputs
        .iter()
        .chain(&txn.change_outputs)
        .map(|o| o.amount)
        .sum();
    input_total.saturating_sub(output_total)
}

/// Weight of a withdrawal transaction once signed.
///
/// [`Hashi::build_unsigned_withdrawal_tx`] leaves witnesses empty, so its
/// `weight()` is base-only — 127,060 wu for a 700-input settlement that
/// weighs 314,662 wu on-chain. Sizing a CPFP deficit against that would
/// badly underpay. Adds each input's satisfaction weight plus the 2 wu
/// segwit marker and flag that an empty-witness transaction omits.
fn signed_weight_of(unsigned: &bitcoin::Transaction, input_count: usize) -> Weight {
    let satisfaction = SpendPath::TaprootScriptPath2of2
        .satisfaction_weight()
        .checked_mul(input_count as u64)
        .expect("ancestor satisfaction weight overflow");
    unsigned.weight() + satisfaction + Weight::from_wu(2)
}

async fn forward_signing_results(
    results: &mut tokio::sync::mpsc::UnboundedReceiver<(
        Address,
        crate::mpc::types::SigningResult<SchnorrSignature>,
    )>,
    index_by_id: &HashMap<Address, usize>,
    sink: &tokio::sync::mpsc::Sender<
        Result<hashi_types::proto::SignWithdrawalTransactionPartial, tonic::Status>,
    >,
    metrics: &crate::metrics::Metrics,
    batch_start: std::time::Instant,
    presigs_remaining: impl Fn() -> i64,
) {
    let mut deferred_failure: Option<tonic::Status> = None;
    while let Some((signing_id, sign_result)) = results.recv().await {
        let input_index = index_by_id[&signing_id];
        let sign_duration = batch_start.elapsed().as_secs_f64();
        match &sign_result {
            Ok(_) => {
                metrics
                    .mpc_sign_duration_seconds
                    .with_label_values(&["success"])
                    .observe(sign_duration);
                metrics.presig_pool_remaining.set(presigs_remaining());
            }
            Err(e) => {
                metrics
                    .mpc_sign_duration_seconds
                    .with_label_values(&["failure"])
                    .observe(sign_duration);
                let reason = match e {
                    crate::mpc::types::SigningError::Timeout { .. } => "timeout",
                    crate::mpc::types::SigningError::PoolExhausted => "pool_exhausted",
                    crate::mpc::types::SigningError::TooManyInvalidSignatures { .. } => {
                        "not_enough_usable"
                    }
                    crate::mpc::types::SigningError::CryptoError(_) => "crypto_error",
                    crate::mpc::types::SigningError::RequestChanged { .. } => "request_changed",
                    crate::mpc::types::SigningError::PresigBatchNotSealed { .. } => "not_sealed",
                    crate::mpc::types::SigningError::SealDealerSetMismatch { .. } => {
                        "seal_mismatch"
                    }
                    crate::mpc::types::SigningError::PresigBatchSkipped { .. } => "batch_skipped",
                    _ => "other",
                };
                metrics
                    .mpc_sign_failures_total
                    .with_label_values(&[reason])
                    .inc();
            }
        }
        match sign_result {
            Ok(sig) => {
                let partial = hashi_types::proto::SignWithdrawalTransactionPartial {
                    input_index: input_index as u32,
                    signature: sig.to_byte_array().to_vec().into(),
                };
                let _ = sink.send(Ok(partial)).await;
            }
            Err(e) => {
                deferred_failure
                    .get_or_insert_with(|| withdrawal_input_signing_status(input_index, e));
            }
        }
    }
    if let Some(status) = deferred_failure {
        let _ = sink.send(Err(status)).await;
    }
}

fn withdrawal_input_signing_status(
    input_index: usize,
    err: crate::mpc::types::SigningError,
) -> tonic::Status {
    let status = crate::mpc::rpc::signing_error_to_status(err);
    tonic::Status::new(
        status.code(),
        format!(
            "Failed to sign withdrawal transaction input {input_index}: {}",
            status.message()
        ),
    )
}

fn build_ancestor_chain(
    hashi: &Hashi,
    producing_id: Address,
    withdrawal_txns: &BTreeMap<Address, WithdrawalTransaction>,
    tx_confirmations: &HashMap<Address, u32>,
    utxo_records: &BTreeMap<UtxoId, UtxoRecord>,
) -> Vec<AncestorTx> {
    let mut chain = Vec::new();
    let mut seen: std::collections::HashSet<Address> = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((producing_id, 0usize));

    while let Some((wid, depth)) = queue.pop_front() {
        if depth >= MAX_PENDING_PACKAGE_TXS {
            continue;
        }

        // A DAG, not a tree: spending two change outputs of one parent
        // would otherwise record it twice.
        if !seen.insert(wid) {
            continue;
        }

        let Some(txn) = withdrawal_txns.get(&wid) else {
            continue;
        };

        let Ok(tx) = hashi.build_unsigned_withdrawal_tx(&txn.inputs, &txn.all_outputs()) else {
            continue;
        };

        let confirmations = tx_confirmations.get(&wid).copied().unwrap_or(0);
        let input_total: u64 = txn.inputs.iter().map(|u| u.amount).sum();
        let output_total: u64 = txn.all_outputs().iter().map(|o| o.amount).sum();

        chain.push(AncestorTx {
            id: wid,
            confirmations,
            tx_weight: signed_weight_of(&tx, txn.inputs.len()),
            tx_fee: input_total.saturating_sub(output_total),
        });

        for input_utxo in &txn.inputs {
            if let Some(input_record) = utxo_records.get(&input_utxo.id)
                && let Some(parent_id) = input_record.produced_by
            {
                queue.push_back((parent_id, depth + 1));
            }
        }
    }

    chain
}

/// Deterministic from on-chain state and the leader-supplied
/// `(timestamp_secs, seq)`, so every validator reconstructs the same request.
pub fn build_guardian_withdrawal_request(
    hashi: &Hashi,
    txn: &WithdrawalTransaction,
    timestamp_secs: u64,
    seq: u64,
) -> anyhow::Result<hashi_types::guardian::StandardWithdrawalRequest> {
    let utxos = hashi_bitcoin::TxUTXOs::from_withdrawal_txn(txn, hashi.config.bitcoin_network())?;

    // The on-chain `WithdrawalTransaction` UID doubles as the guardian-side `wid`.
    let wid: hashi_types::guardian::WithdrawalID = txn.id;

    Ok(hashi_types::guardian::StandardWithdrawalRequest::new(
        wid,
        utxos,
        timestamp_secs,
        seq,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpc::types::SigningError;
    use crate::onchain::types::OutputUtxo;
    use crate::onchain::types::Utxo;
    use crate::onchain::types::UtxoId;
    use crate::utxo_pool::CoinSelectionParams;
    use bitcoin::hashes::Hash as _;
    use hashi_types::bitcoin_txid::BitcoinTxid;
    use hashi_types::guardian::LimiterConfig;
    use hashi_types::guardian::LimiterState;

    fn a_signature() -> SchnorrSignature {
        let bytes = hex::decode(
            "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8\
             585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367",
        )
        .unwrap();
        SchnorrSignature::from_byte_array(&bytes.try_into().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn forward_signing_results_sends_the_failure_last() {
        let (result_tx, mut result_rx) = tokio::sync::mpsc::unbounded_channel();
        let (sink, mut sink_rx) = tokio::sync::mpsc::channel(8);

        let exhausted = Address::new([1u8; 32]);
        let signed_a = Address::new([2u8; 32]);
        let signed_b = Address::new([3u8; 32]);
        let index_by_id: HashMap<Address, usize> = [(exhausted, 0), (signed_a, 1), (signed_b, 2)]
            .into_iter()
            .collect();

        result_tx
            .send((exhausted, Err(SigningError::PoolExhausted)))
            .unwrap();
        result_tx.send((signed_a, Ok(a_signature()))).unwrap();
        result_tx.send((signed_b, Ok(a_signature()))).unwrap();
        drop(result_tx);

        forward_signing_results(
            &mut result_rx,
            &index_by_id,
            &sink,
            &metrics::Metrics::new(&prometheus::Registry::new()),
            std::time::Instant::now(),
            || 0,
        )
        .await;
        drop(sink);

        let mut sent = Vec::new();
        while let Some(item) = sink_rx.recv().await {
            sent.push(item);
        }
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0].as_ref().unwrap().input_index, 1);
        assert_eq!(sent[1].as_ref().unwrap().input_index, 2);
        assert_eq!(
            sent[2].as_ref().unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );
    }

    #[test]
    fn withdrawal_input_signing_status_keeps_the_error_code() {
        let status = withdrawal_input_signing_status(7, SigningError::PoolExhausted);
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        assert!(
            status.message().contains("input 7")
                && status.message().contains("Presignature pool exhausted"),
            "lost message detail: {}",
            status.message()
        );

        let status =
            withdrawal_input_signing_status(7, SigningError::CryptoError("boom".to_string()));
        assert_eq!(status.code(), tonic::Code::Internal);

        let status =
            withdrawal_input_signing_status(7, SigningError::PresigBatchSkipped { batch_index: 3 });
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
    }

    #[tracing_test::traced_test]
    #[test]
    fn screening_details_are_logged_here_and_never_sent_to_peers() {
        use crate::grpc::bridge_service::SANCTIONS_CHECK_REFUSAL_MSG;
        use crate::grpc::bridge_service::withdrawal_approval_refusal_status;

        let details =
            "bitcoin address bc1qx is attributed to Ransomware (7) (https://trm.example/bc1qx)";
        let request_id = Address::new([1; 32]);
        assert!(withdrawal_screening_outcome(request_id, Ok(trm::Verdict::Approved)).is_ok());
        for (result, logged, kind) in [
            (
                Ok(trm::Verdict::Rejected(details.to_owned())),
                details,
                WithdrawalApprovalErrorKind::NeverRetry,
            ),
            (
                Err(trm::TrmError::Transient(anyhow!(
                    "TRM returned 401 Unauthorized: {details}"
                ))),
                "TRM returned 401 Unauthorized",
                WithdrawalApprovalErrorKind::AmlServiceError,
            ),
            (
                Err(trm::TrmError::Permanent(anyhow!(
                    "TRM returned no screening result for bitcoin address bc1qx"
                ))),
                "TRM returned no screening result",
                WithdrawalApprovalErrorKind::NeverRetry,
            ),
        ] {
            let err = withdrawal_screening_outcome(request_id, result).unwrap_err();
            assert_eq!(err.kind(), kind, "{err:#}");
            assert!(logs_contain(logged), "not logged: {logged}");
            let status = withdrawal_approval_refusal_status(err);
            assert_eq!(status.code(), tonic::Code::FailedPrecondition);
            assert_eq!(status.message(), SANCTIONS_CHECK_REFUSAL_MSG);
        }

        let status = withdrawal_approval_refusal_status(WithdrawalApprovalError::NeverRetry(
            anyhow!("Withdrawal request {request_id} not found in queue"),
        ));
        assert!(status.message().contains("not found in queue"), "{status}");
    }

    fn input(amount: u64) -> Utxo {
        Utxo {
            id: UtxoId {
                txid: BitcoinTxid::ZERO,
                vout: 0,
            },
            amount,
            derivation_path: None,
        }
    }

    fn output(amount: u64) -> OutputUtxo {
        OutputUtxo {
            amount,
            bitcoin_address: vec![0; 32],
        }
    }

    #[test]
    fn withdrawal_outputs_below_move_dust_floor_are_refused() {
        assert!(below_withdrawal_dust(545));
        assert!(!below_withdrawal_dust(546));
    }

    #[test]
    fn ancestor_depth_does_not_walk_every_path() {
        let depth = 24u8;
        let mut withdrawal_txns = BTreeMap::new();
        let mut utxo_records = BTreeMap::new();
        for level in 1..=depth {
            let wid = Address::new([level; 32]);
            let mut txn = make_txn(vec![1; 3], vec![1], vec![1; 3]);
            txn.id = wid;
            txn.txid = BitcoinTxid::new([level; 32]);
            txn.inputs = (0..3)
                .map(|vout| Utxo {
                    id: test_utxo_id(level - 1, vout),
                    amount: 1,
                    derivation_path: None,
                })
                .collect();
            withdrawal_txns.insert(wid, txn);
            for vout in 0..3 {
                let id = test_utxo_id(level, vout);
                utxo_records.insert(id, test_utxo_record(id, Some(wid), None));
            }
        }

        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let tip = &utxo_records[&test_utxo_id(depth, 0)];
            let mut ancestry = UnconfirmedAncestry::new(&withdrawal_txns, &utxo_records);
            ancestry.walk(tip);
            let _ = sender.send(ancestry.ancestor_count());
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(10)),
            Ok(usize::from(depth))
        );
    }

    fn change_chain(
        levels: u8,
    ) -> (
        BTreeMap<Address, WithdrawalTransaction>,
        BTreeMap<UtxoId, UtxoRecord>,
    ) {
        let mut withdrawal_txns = BTreeMap::new();
        let mut utxo_records = BTreeMap::new();
        for level in 1..=levels {
            let wid = Address::new([level; 32]);
            let mut txn = make_txn(vec![10_000], vec![1_000], vec![8_000]);
            txn.id = wid;
            txn.txid = BitcoinTxid::new([level; 32]);
            txn.inputs[0].id = test_utxo_id(level - 1, 1);
            withdrawal_txns.insert(wid, txn);
            let change = test_utxo_id(level, 1);
            let spender = (level < levels).then(|| Address::new([level + 1; 32]));
            utxo_records.insert(change, test_utxo_record(change, Some(wid), spender));
        }
        (withdrawal_txns, utxo_records)
    }

    #[test]
    fn selected_inputs_reach_every_ancestor_through_change() {
        let (mut withdrawal_txns, utxo_records) = change_chain(2);
        let expected_weight = withdrawal_txns
            .values()
            .map(|txn| {
                let unsigned =
                    hashi_bitcoin::unsigned_withdrawal_tx(&txn.inputs, &txn.all_outputs()).unwrap();
                signed_weight_of(&unsigned, txn.inputs.len())
            })
            .fold(Weight::ZERO, |sum, weight| sum + weight);
        let mut unrelated = make_txn(vec![10_000], vec![1_000], vec![8_000]);
        unrelated.id = Address::new([9; 32]);
        unrelated.txid = BitcoinTxid::new([9; 32]);
        withdrawal_txns.insert(unrelated.id, unrelated);
        let InputCheck::Passed { utxos, ancestors } = check_selected_inputs(
            &[test_utxo_id(2, 1)],
            &utxo_records,
            &withdrawal_txns,
            vec![],
        ) else {
            panic!("a change input two levels deep passes");
        };
        assert_eq!(utxos.len(), 1);
        assert_eq!(ancestors, (expected_weight, 2_000));

        let (withdrawal_txns, utxo_records) = change_chain(25);
        let InputCheck::TooManyAncestors { count } = check_selected_inputs(
            &[test_utxo_id(25, 1)],
            &utxo_records,
            &withdrawal_txns,
            vec![],
        ) else {
            panic!("a change input 25 levels deep exceeds the package limit");
        };
        assert_eq!(count, 25);

        let (withdrawal_txns, utxo_records) = change_chain(2);
        let request = RefusedItem::new(
            CommitmentItem::Request(Address::new([7; 32])),
            "request_missing",
            String::new(),
        );
        let InputCheck::Refused(refused) = check_selected_inputs(
            &[test_utxo_id(2, 1)],
            &utxo_records,
            &withdrawal_txns,
            vec![request],
        ) else {
            panic!("a refused request refuses the commitment");
        };
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].reason, "request_missing");
    }

    fn append_change_chain(
        chain_id: u8,
        levels: u8,
        withdrawal_txns: &mut BTreeMap<Address, WithdrawalTransaction>,
        utxo_records: &mut BTreeMap<UtxoId, UtxoRecord>,
    ) -> UtxoId {
        let bytes = |level: u8| {
            let mut b = [0u8; 32];
            b[0] = chain_id;
            b[1] = level;
            b
        };
        for level in 1..=levels {
            let wid = Address::new(bytes(level));
            let mut txn = make_txn(vec![10_000], vec![1_000], vec![8_000]);
            txn.id = wid;
            txn.txid = BitcoinTxid::new(bytes(level));
            txn.inputs[0].id = UtxoId {
                txid: BitcoinTxid::new(bytes(level - 1)),
                vout: 1,
            };
            withdrawal_txns.insert(wid, txn);
            let change = UtxoId {
                txid: BitcoinTxid::new(bytes(level)),
                vout: 1,
            };
            let spender = (level < levels).then(|| Address::new(bytes(level + 1)));
            utxo_records.insert(change, test_utxo_record(change, Some(wid), spender));
        }
        UtxoId {
            txid: BitcoinTxid::new(bytes(levels)),
            vout: 1,
        }
    }

    #[test]
    fn selected_inputs_reject_aggregate_ancestor_overflow() {
        let mut withdrawal_txns = BTreeMap::new();
        let mut utxo_records = BTreeMap::new();
        let tip_a = append_change_chain(1, 14, &mut withdrawal_txns, &mut utxo_records);
        let tip_b = append_change_chain(2, 14, &mut withdrawal_txns, &mut utxo_records);

        let InputCheck::TooManyAncestors { count } =
            check_selected_inputs(&[tip_a, tip_b], &utxo_records, &withdrawal_txns, vec![])
        else {
            panic!("two independent 14-ancestor chains must exceed the aggregate limit");
        };
        assert_eq!(count, 28);
    }

    #[test]
    fn selected_inputs_aggregate_ancestor_boundary() {
        let mut withdrawal_txns = BTreeMap::new();
        let mut utxo_records = BTreeMap::new();
        let tip_a = append_change_chain(1, 12, &mut withdrawal_txns, &mut utxo_records);
        let tip_b = append_change_chain(2, 12, &mut withdrawal_txns, &mut utxo_records);

        // 12 + 12 + 1 = 25 fits the package limit exactly.
        let InputCheck::Passed { utxos, .. } =
            check_selected_inputs(&[tip_a, tip_b], &utxo_records, &withdrawal_txns, vec![])
        else {
            panic!("24 unique ancestors plus the new transaction must pass");
        };
        assert_eq!(utxos.len(), 2);

        // 12 + 13 + 1 = 26 exceeds the package limit by 1.
        let tip_c = append_change_chain(3, 13, &mut withdrawal_txns, &mut utxo_records);
        let InputCheck::TooManyAncestors { count } =
            check_selected_inputs(&[tip_a, tip_c], &utxo_records, &withdrawal_txns, vec![])
        else {
            panic!("25 unique ancestors plus the new transaction must be rejected");
        };
        assert_eq!(count, 25);
    }

    #[test]
    fn selected_inputs_deduplicate_shared_ancestors() {
        let mut withdrawal_txns = BTreeMap::new();
        let mut utxo_records = BTreeMap::new();
        // 12-tx shared base chain, then two 2-tx branches spending outputs of level 12:
        // each tip has depth 14, but their union has only 12 + 2 + 2 = 16 unique ancestors.
        let base_tip = append_change_chain(1, 12, &mut withdrawal_txns, &mut utxo_records);
        let base_wid = utxo_records[&base_tip].produced_by.unwrap();
        let second_base_output = UtxoId {
            txid: base_tip.txid,
            vout: 2,
        };
        utxo_records.insert(
            second_base_output,
            test_utxo_record(second_base_output, Some(base_wid), None),
        );

        let append_branch =
            |branch_id: u8,
             parent: UtxoId,
             txns: &mut BTreeMap<Address, WithdrawalTransaction>,
             records: &mut BTreeMap<UtxoId, UtxoRecord>| {
                let mut prev = parent;
                for step in 1..=2u8 {
                    let mut b = [0u8; 32];
                    b[0] = branch_id;
                    b[1] = step;
                    let wid = Address::new(b);
                    let mut txn = make_txn(vec![10_000], vec![1_000], vec![8_000]);
                    txn.id = wid;
                    txn.txid = BitcoinTxid::new(b);
                    txn.inputs[0].id = prev;
                    txns.insert(wid, txn);
                    let change = UtxoId {
                        txid: BitcoinTxid::new(b),
                        vout: 1,
                    };
                    records.insert(change, test_utxo_record(change, Some(wid), None));
                    prev = change;
                }
                prev
            };

        let tip_a = append_branch(2, base_tip, &mut withdrawal_txns, &mut utxo_records);
        let tip_b = append_branch(
            3,
            second_base_output,
            &mut withdrawal_txns,
            &mut utxo_records,
        );

        let InputCheck::Passed { utxos, ancestors } =
            check_selected_inputs(&[tip_a, tip_b], &utxo_records, &withdrawal_txns, vec![])
        else {
            panic!("shared ancestors must be deduplicated");
        };
        assert_eq!(utxos.len(), 2);
        // 16 unique ancestors × 1_000 sat fee each.
        assert_eq!(ancestors.1, 16_000);
    }

    #[test]
    fn selected_inputs_reject_single_input_branching_dag_over_limit() {
        let mut withdrawal_txns = BTreeMap::new();
        let mut utxo_records = BTreeMap::new();
        let tip_a = append_change_chain(1, 12, &mut withdrawal_txns, &mut utxo_records);
        let tip_b = append_change_chain(2, 12, &mut withdrawal_txns, &mut utxo_records);

        // Single merge tx spending both chains: longest path is 13 (< 25),
        // but total unique ancestors is 12 + 12 + 1 = 25 (25 + 1 = 26 > 25).
        let merge_bytes = [3u8; 32];
        let merge_wid = Address::new(merge_bytes);
        let mut merge_txn = make_txn(vec![10_000, 10_000], vec![1_000], vec![18_000]);
        merge_txn.id = merge_wid;
        merge_txn.txid = BitcoinTxid::new(merge_bytes);
        merge_txn.inputs[0].id = tip_a;
        merge_txn.inputs[1].id = tip_b;
        withdrawal_txns.insert(merge_wid, merge_txn);
        let merge_change = UtxoId {
            txid: BitcoinTxid::new(merge_bytes),
            vout: 1,
        };
        utxo_records.insert(
            merge_change,
            test_utxo_record(merge_change, Some(merge_wid), None),
        );

        let InputCheck::TooManyAncestors { count } =
            check_selected_inputs(&[merge_change], &utxo_records, &withdrawal_txns, vec![])
        else {
            panic!("single input with 25 unique ancestors in a branching DAG must be rejected");
        };
        assert_eq!(count, 25);
    }

    #[test]
    fn pending_txn_weight_matches_the_built_transaction() {
        for inputs in [1, 252, 253, 400] {
            for (withdrawals, change) in [(1, 0), (1, 2), (251, 1), (251, 2), (252, 2)] {
                let mut txn = make_txn(
                    vec![1_000; inputs],
                    vec![1_000; withdrawals],
                    vec![1_000; change],
                );
                for output in txn.withdrawal_outputs.iter_mut().step_by(2) {
                    output.bitcoin_address = vec![1; 20];
                }
                let unsigned =
                    hashi_bitcoin::unsigned_withdrawal_tx(&txn.inputs, &txn.all_outputs()).unwrap();
                assert_eq!(
                    withdrawal_txn_weight(&txn).unwrap(),
                    signed_weight_of(&unsigned, inputs),
                    "{inputs} inputs, {withdrawals} withdrawal and {change} change outputs",
                );
            }
        }
    }

    #[test]
    fn a_batch_cut_at_capacity_passes_and_one_above_the_slack_is_refused() {
        let view = LimiterView {
            config: LimiterConfig {
                refill_rate: 1_000,
                max_bucket_capacity: 2_000_000,
            },
            state: LimiterState {
                num_tokens_available: 100_000,
                last_updated_at: 1_000,
                next_seq: 0,
            },
        };
        assert!(check_commitment_capacity(100_000, &view, 1_000_000).is_ok());
        assert!(check_commitment_capacity(160_000, &view, 1_000_999).is_ok());
        let refusal = check_commitment_capacity(160_001, &view, 1_000_000).unwrap_err();
        assert!(refusal.to_string().contains(OVER_CAPACITY_REFUSAL_MSG));
    }

    #[test]
    fn commitment_outflow_counts_everything_but_change_against_the_bucket() {
        let change = [output(30_000)];
        assert!(check_commitment_outflow(100_000, &change, Some(70_000)).is_ok());
        assert!(check_commitment_outflow(100_000, &change, Some(69_999)).is_err());
        assert!(check_commitment_outflow(100_000, &change, None).is_err());
    }

    fn approved_request(id: u8, btc_amount: u64, approved_timestamp_ms: u64) -> WithdrawalRequest {
        WithdrawalRequest {
            id: Address::new([id; 32]),
            sender: Address::new([0; 32]),
            btc_amount,
            bitcoin_address: vec![0; 20],
            created_timestamp_ms: 0,
            approval_cert: Some(hashi_types::move_types::CommitteeSignature {
                epoch: 0,
                signature: Vec::new(),
                signers_bitmap: Vec::new(),
            }),
            approved_timestamp_ms: Some(approved_timestamp_ms),
            withdrawal_txn_id: None,
            sui_tx_digest: sui_sdk_types::Digest::new([0; 32]),
            btc: btc_amount,
        }
    }

    #[test]
    fn a_construction_must_hold_the_oldest_request_at_or_above_the_minimum() {
        let id = |i: u8| Address::new([i; 32]);
        let requests = vec![
            approved_request(1, 10_000, 100),
            approved_request(2, 30_000, 200),
            approved_request(3, 200_000, 50),
            approved_request(4, 50_000, 300),
        ];
        let check = |ids: &[Address]| {
            check_commitment_against_queue(ids, false, &requests, 100_000, 30_000)
        };
        check(&[id(2)]).unwrap();
        let refusal = check(&[id(1), id(4)]).unwrap_err();
        assert!(refusal.is::<OldestRequestMissing>(), "{refusal}");
        assert!(
            refusal.to_string().contains(NOT_OLDEST_REFUSAL_MSG),
            "{refusal}"
        );
        assert_eq!(
            oldest_at_minimum(&requests, 100_000, 30_000).map(|r| r.id),
            withdrawal_commit_order(requests.clone(), 100_000, 30_000)
                .first()
                .map(|r| r.id),
        );
        let below_minimum = vec![approved_request(1, 10_000, 100)];
        check_commitment_against_queue(&[id(9)], false, &below_minimum, 100_000, 30_000).unwrap();
    }

    #[test]
    fn a_construction_is_refused_while_a_withdrawal_is_unsigned() {
        let mut committed = approved_request(1, 50_000, 100);
        committed.withdrawal_txn_id = Some(Address::new([9; 32]));
        let requests = vec![committed, approved_request(2, 50_000, 200)];
        let next = [Address::new([2; 32])];
        check_commitment_against_queue(&next, false, &requests, 100_000, 30_000).unwrap();
        let refusal =
            check_commitment_against_queue(&next, true, &requests, 100_000, 30_000).unwrap_err();
        assert!(refusal.is::<WithdrawalStillUnsigned>(), "{refusal}");
        assert!(
            refusal.to_string().contains(UNSIGNED_REFUSAL_MSG),
            "{refusal}"
        );
    }

    #[test]
    fn members_refuse_to_approve_an_approved_withdrawal() {
        let mut request = approved_request(1, 50_000, 100);
        assert!(matches!(
            ensure_awaits_approval(&request),
            Err(WithdrawalApprovalError::AlreadyApproved(_))
        ));
        request.approval_cert = None;
        request.approved_timestamp_ms = None;
        ensure_awaits_approval(&request).unwrap();
    }

    fn make_txn(
        inputs: Vec<u64>,
        withdrawal_outputs: Vec<u64>,
        change: Vec<u64>,
    ) -> WithdrawalTransaction {
        let num_inputs = inputs.len() as u64;
        WithdrawalTransaction {
            id: Address::ZERO,
            txid: BitcoinTxid::ZERO,
            request_ids: vec![],
            inputs: inputs.into_iter().map(input).collect(),
            withdrawal_outputs: withdrawal_outputs.into_iter().map(output).collect(),
            change_outputs: change.into_iter().map(output).collect(),
            created_timestamp_ms: 0,
            signed_timestamp_ms: None,
            confirmed_timestamp_ms: None,
            randomness: vec![],
            signing: hashi_types::move_types::SigningBatch {
                signatures: (0..num_inputs)
                    .map(hashi_types::move_types::MpcSig::Pending)
                    .collect(),
                epoch: 0,
            },
            guardian_signatures: None,
        }
    }

    fn test_utxo_id(txid_byte: u8, vout: u32) -> UtxoId {
        UtxoId {
            txid: BitcoinTxid::new([txid_byte; 32]),
            vout,
        }
    }

    fn test_utxo_record(
        id: UtxoId,
        produced_by: Option<Address>,
        spent_by: Option<Address>,
    ) -> UtxoRecord {
        UtxoRecord {
            utxo: Utxo {
                id,
                amount: 1_000,
                derivation_path: None,
            },
            produced_by,
            spent_by,
            spent_epoch: None,
        }
    }

    fn test_confirmation_heights(entries: &[(UtxoId, u32)]) -> BTreeMap<bitcoin::Txid, u32> {
        entries
            .iter()
            .map(|(id, height)| (id.txid.into(), *height))
            .collect()
    }

    fn test_height_snapshot(tip_height: u32, entries: &[(UtxoId, u32)]) -> UtxoHeightSnapshot {
        UtxoHeightSnapshot {
            tip: kyoto::HashCheckpoint::new(tip_height, bitcoin::BlockHash::all_zeros()),
            confirmation_height_by_txid: test_confirmation_heights(entries),
        }
    }

    #[test]
    fn confirmation_ages_use_one_tip_for_different_heights() {
        let newer = test_utxo_id(1, 0);
        let older = test_utxo_id(2, 0);
        let snapshot = test_height_snapshot(600, &[(newer, 500), (older, 100)]);

        assert_eq!(
            confirmation_age_blocks_by_utxo_id(&[newer, older], &snapshot).unwrap(),
            BTreeMap::from([(newer, 100), (older, 500)])
        );
    }

    #[test]
    fn confirmation_ages_preserve_outputs_sharing_a_txid() {
        let first_output = test_utxo_id(3, 0);
        let second_output = test_utxo_id(3, 1);
        let snapshot = test_height_snapshot(600, &[(first_output, 100)]);

        assert_eq!(
            confirmation_age_blocks_by_utxo_id(&[second_output, first_output], &snapshot,).unwrap(),
            BTreeMap::from([(first_output, 500), (second_output, 500)])
        );
    }

    #[test]
    fn confirmation_age_saturates_when_height_exceeds_tip() {
        let id = test_utxo_id(1, 0);
        let snapshot = test_height_snapshot(100, &[(id, 101)]);

        assert_eq!(
            confirmation_age_blocks_by_utxo_id(&[id], &snapshot).unwrap(),
            BTreeMap::from([(id, 0)])
        );
    }

    #[test]
    fn confirmed_unlocked_utxos_exclude_pending_and_locked_records() {
        let confirmed = test_utxo_id(1, 0);
        let pending = test_utxo_id(2, 0);
        let locked = test_utxo_id(3, 0);
        let pending_producer = Address::new([4; 32]);
        let spender = Address::new([5; 32]);
        let records = BTreeMap::from([
            (confirmed, test_utxo_record(confirmed, None, None)),
            (
                pending,
                test_utxo_record(pending, Some(pending_producer), None),
            ),
            (locked, test_utxo_record(locked, None, Some(spender))),
        ]);
        let withdrawal_txns =
            BTreeMap::from([(pending_producer, make_txn(vec![], vec![], vec![]))]);

        assert_eq!(
            confirmed_unlocked_utxo_ids(&records, &withdrawal_txns),
            vec![confirmed]
        );
    }

    #[test]
    fn confirmed_unlocked_utxos_include_change_with_absent_producer() {
        let promoted = test_utxo_id(1, 0);
        let removed_producer = Address::new([2; 32]);
        let records = BTreeMap::from([(
            promoted,
            test_utxo_record(promoted, Some(removed_producer), None),
        )]);

        assert_eq!(
            confirmed_unlocked_utxo_ids(&records, &BTreeMap::new()),
            vec![promoted]
        );
    }

    #[test]
    fn confirmed_unlocked_and_confirmation_age_helpers_handle_empty_pool() {
        let ids = confirmed_unlocked_utxo_ids(&BTreeMap::new(), &BTreeMap::new());
        let snapshot = test_height_snapshot(600, &[]);

        assert!(ids.is_empty());
        assert!(
            confirmation_age_blocks_by_utxo_id(&ids, &snapshot)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn confirmation_ages_reject_missing_height_for_complete_map() {
        let present = test_utxo_id(1, 0);
        let missing = test_utxo_id(2, 0);
        let snapshot = test_height_snapshot(600, &[(present, 100)]);

        let error = confirmation_age_blocks_by_utxo_id(&[present, missing], &snapshot).unwrap_err();
        assert!(
            error.to_string().contains("missing confirmation height"),
            "unexpected error: {error}"
        );
    }

    fn signing(
        signatures: Vec<hashi_types::move_types::MpcSig>,
    ) -> hashi_types::move_types::SigningBatch {
        hashi_types::move_types::SigningBatch {
            signatures,
            epoch: 7,
        }
    }

    #[test]
    fn batch_cap_drains_when_queue_outnumbers_pool() {
        assert_eq!(
            withdrawal_batch_request_cap(5_000, 1_000),
            CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS
        );
    }

    #[test]
    fn batch_cap_consolidates_when_pool_outnumbers_queue() {
        assert_eq!(
            withdrawal_batch_request_cap(10, 1_000),
            CONSOLIDATION_MODE_MAX_REQUESTS
        );
    }

    #[test]
    fn batch_cap_prefers_consolidation_at_parity() {
        assert_eq!(
            withdrawal_batch_request_cap(500, 500),
            CONSOLIDATION_MODE_MAX_REQUESTS
        );
    }

    #[test]
    fn a_too_small_request_is_skipped_and_other_failures_shrink_the_batch() {
        let request = |byte: u8| crate::utxo_pool::WithdrawalRequest {
            id: Address::new([byte; 32]),
            recipient: vec![byte; 32],
            amount: 10_000,
            timestamp_ms: byte.into(),
        };
        let too_small = |byte: u8| crate::utxo_pool::CoinSelectionError::RequestAmountTooSmall {
            request_id: Address::new([byte; 32]),
            amount: 10_000,
            fee_per_request: 12_000,
        };
        let ids = |requests: &[crate::utxo_pool::WithdrawalRequest]| {
            requests.iter().map(|r| r.id).collect::<Vec<_>>()
        };
        let mut requests = vec![request(1), request(2), request(3), request(4)];

        assert_eq!(next_request_count(&too_small(2), &mut requests, 3), 3);
        assert_eq!(ids(&requests), ids(&[request(1), request(3), request(4)]));

        assert_eq!(next_request_count(&too_small(4), &mut requests, 3), 2);
        assert_eq!(ids(&requests), ids(&[request(1), request(3)]));

        let empty_pool = crate::utxo_pool::CoinSelectionError::EmptyPool;
        assert_eq!(next_request_count(&empty_pool, &mut requests, 2), 1);
        assert_eq!(ids(&requests), ids(&[request(1), request(3)]));

        assert_eq!(next_request_count(&too_small(9), &mut requests, 2), 1);
        assert_eq!(ids(&requests), ids(&[request(1), request(3)]));
    }

    #[test]
    fn guardian_request_is_refused_unless_ready_to_finalize() {
        let mut txn = make_txn(vec![1_000, 2_000], vec![2_500], vec![]);
        txn.signing = signing(vec![
            hashi_types::move_types::MpcSig::Signed(vec![1; 64]),
            hashi_types::move_types::MpcSig::Pending(11),
        ]);
        let refusal = ensure_ready_to_finalize(&txn).unwrap_err().to_string();
        assert!(refusal.contains(NOT_READY_TO_FINALIZE_MSG), "{refusal}");

        txn.signing = signing(vec![
            hashi_types::move_types::MpcSig::Signed(vec![1; 64]),
            hashi_types::move_types::MpcSig::Signed(vec![2; 64]),
        ]);
        ensure_ready_to_finalize(&txn).unwrap();

        txn.guardian_signatures = Some(vec![vec![3; 64], vec![4; 64]]);
        let refusal = ensure_ready_to_finalize(&txn).unwrap_err().to_string();
        assert!(refusal.contains(NOT_READY_TO_FINALIZE_MSG), "{refusal}");
    }

    #[test]
    fn requested_signing_indices_empty_request_defaults_to_unsigned_inputs() {
        let signing = signing(vec![
            hashi_types::move_types::MpcSig::Pending(10),
            hashi_types::move_types::MpcSig::Signed(vec![1; 64]),
            hashi_types::move_types::MpcSig::Pending(12),
        ]);

        let selected = select_withdrawal_signing_indices(&signing, &[]).unwrap();

        assert_eq!(selected, vec![0, 2]);
    }

    #[test]
    fn requested_signing_indices_accepts_pending_subset() {
        let signing = signing(vec![
            hashi_types::move_types::MpcSig::Pending(10),
            hashi_types::move_types::MpcSig::Signed(vec![1; 64]),
            hashi_types::move_types::MpcSig::Pending(12),
        ]);

        let selected = select_withdrawal_signing_indices(&signing, &[2]).unwrap();

        assert_eq!(selected, vec![2]);
    }

    #[test]
    fn requested_signing_indices_rejects_duplicate_indices() {
        let signing = signing(vec![
            hashi_types::move_types::MpcSig::Pending(10),
            hashi_types::move_types::MpcSig::Pending(11),
        ]);

        let err = select_withdrawal_signing_indices(&signing, &[1, 1]).unwrap_err();

        assert!(err.to_string().contains("duplicate input index 1"));
    }

    #[test]
    fn requested_input_indices_refuse_repeats_and_out_of_range() {
        assert!(check_requested_input_indices(&[], 2).is_ok());
        assert!(check_requested_input_indices(&[1, 0], 2).is_ok());
        assert!(check_requested_input_indices(&[1, 1], 2).is_err());
        assert!(check_requested_input_indices(&[2], 2).is_err());
    }

    #[test]
    fn mpc_input_signatures_shape_refuses_malformed_chunks() {
        let sig = vec![0; SIGNATURE_SIZE_IN_BYTES];
        assert!(check_mpc_input_signatures_shape(&[2, 0], &[sig.clone(), sig.clone()], 3).is_ok());
        assert!(check_mpc_input_signatures_shape(&[], &[], 3).is_err());
        assert!(check_mpc_input_signatures_shape(&[0, 1], std::slice::from_ref(&sig), 3).is_err());
        assert!(check_mpc_input_signatures_shape(&[0, 0], &[sig.clone(), sig.clone()], 3).is_err());
        assert!(check_mpc_input_signatures_shape(&[3], std::slice::from_ref(&sig), 3).is_err());
        assert!(check_mpc_input_signatures_shape(&[0], &[vec![0; 63]], 3).is_err());
    }

    #[test]
    fn withdrawal_tx_signing_shape_needs_one_signature_of_each_kind_per_input() {
        let sig = vec![0; SIGNATURE_SIZE_IN_BYTES];
        let two = vec![sig.clone(); 2];
        assert!(check_withdrawal_tx_signing_shape(&two, &two, 2).is_ok());
        assert!(check_withdrawal_tx_signing_shape(&two[..1], &two, 2).is_err());
        assert!(check_withdrawal_tx_signing_shape(&two, &two[..1], 2).is_err());
        assert!(check_withdrawal_tx_signing_shape(&two, &[sig, vec![0; 65]], 2).is_err());
    }

    #[test]
    fn requested_signing_indices_rejects_already_signed_indices() {
        let signing = signing(vec![
            hashi_types::move_types::MpcSig::Pending(10),
            hashi_types::move_types::MpcSig::Signed(vec![1; 64]),
        ]);

        let err = select_withdrawal_signing_indices(&signing, &[1]).unwrap_err();

        assert!(err.to_string().contains("input index 1 is already signed"));
    }

    #[test]
    fn requested_signing_indices_rejects_out_of_range_indices() {
        let signing = signing(vec![hashi_types::move_types::MpcSig::Pending(10)]);

        let err = select_withdrawal_signing_indices(&signing, &[1]).unwrap_err();

        assert!(err.to_string().contains("input index 1 out of range"));
    }

    #[test]
    fn consumption_amount_no_change() {
        // 1_000 input, 950 to user, 50 fee, no change.
        let txn = make_txn(vec![1_000], vec![950], vec![]);
        assert_eq!(withdrawal_limiter_consumption_amount(&txn), 1_000);
    }

    #[test]
    fn consumption_amount_with_change() {
        // 10_000 input, 7_000 to user, 50 fee, 2_950 change.
        let txn = make_txn(vec![10_000], vec![7_000], vec![2_950]);
        assert_eq!(withdrawal_limiter_consumption_amount(&txn), 7_050);
    }

    #[test]
    fn consumption_amount_multi_input_multi_output() {
        // Two inputs: 6_000 + 4_000. Three users: 2_000 + 1_500 + 5_500. Fee 100, change 900.
        let txn = make_txn(vec![6_000, 4_000], vec![2_000, 1_500, 5_500], vec![900]);
        let expected = 10_000 - 900; // inputs - change
        let by_outputs = 9_000 + 100; // user_outputs + fee
        assert_eq!(expected, by_outputs);
        assert_eq!(withdrawal_limiter_consumption_amount(&txn), expected);
    }

    #[test]
    fn consumption_amount_multiple_change() {
        // 10_000 input, 3_000 to user, two change outputs (2_000 + 4_900), fee 100.
        let txn = make_txn(vec![10_000], vec![3_000], vec![2_000, 4_900]);
        let expected = 10_000 - 6_900; // inputs - total change
        let by_outputs = 3_000 + 100; // user_output + fee
        assert_eq!(expected, by_outputs);
        assert_eq!(withdrawal_limiter_consumption_amount(&txn), expected);
    }

    #[test]
    fn consumption_amount_no_inputs_returns_zero() {
        let txn = make_txn(vec![], vec![], vec![]);
        assert_eq!(withdrawal_limiter_consumption_amount(&txn), 0);
    }

    #[test]
    fn withdrawal_flow_budget_at_absolute_cap() {
        assert_eq!(CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS, 447);
        assert_eq!(CoinSelectionParams::DEFAULT_MAX_INPUTS, 400);
        // Both caps leave exactly the funding-input reserve under their own
        // commit coefficients: 922 - 12 - 2*447 = 922 - 12 - 3*298 = 16.
        assert_eq!(
            safe_withdrawal_commit_max_inputs(
                CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS,
                CoinSelectionParams::DEFAULT_MAX_INPUTS,
            ),
            WITHDRAWAL_COMMIT_MIN_FUNDING_INPUTS,
            "at the request cap, the commit object budget leaves exactly \
             the funding-input reserve",
        );
        assert_eq!(
            safe_withdrawal_flow_max_inputs(
                CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS,
                CoinSelectionParams::DEFAULT_MAX_INPUTS,
            ),
            WITHDRAWAL_COMMIT_MIN_FUNDING_INPUTS,
            "a full drain-mode batch spends the object budget on requests, \
             not inputs",
        );
    }

    /// The pre-drain-mode production shape (40 requests / 400 inputs) must
    /// keep working unchanged: at 40 requests, the per-request input budget
    /// and the configured input cap both allow 400 inputs, and the commit
    /// object budget does not bind.
    #[test]
    fn withdrawal_flow_budget_at_legacy_batch_size() {
        assert_eq!(
            safe_withdrawal_flow_max_inputs(40, CoinSelectionParams::DEFAULT_MAX_INPUTS),
            400,
            "40 requests × 10 inputs/request still fills the configured input cap",
        );
    }

    #[test]
    fn withdrawal_flow_budget_scales_inputs_with_request_count() {
        assert_eq!(
            safe_withdrawal_flow_max_inputs(10, CoinSelectionParams::DEFAULT_MAX_INPUTS),
            10 * CoinSelectionParams::DEFAULT_INPUT_BUDGET,
            "at low request counts, the per-request input budget is binding",
        );
    }

    /// One P2TR withdrawal output (32-byte witness program) per request,
    /// the worst-case output shape a commitment can declare per request.
    fn p2tr_outputs(count: usize) -> Vec<OutputUtxo> {
        (0..count)
            .map(|_| OutputUtxo {
                amount: 100_000,
                bitcoin_address: vec![0u8; 32],
            })
            .collect()
    }

    #[test]
    fn commitment_shape_accepts_production_envelopes() {
        // (requests, inputs): the consolidation-heavy legacy shape, the
        // drain-mode shapes at both request caps, and a minimal batch.
        for (requests, inputs) in [(40, 400), (298, 16), (447, 16), (1, 10)] {
            validate_commitment_shape(requests, inputs, &p2tr_outputs(requests + 1))
                .unwrap_or_else(|e| panic!("{requests} requests / {inputs} inputs rejected: {e}"));
        }
        // An unresolved version keeps the legacy envelope and refuses the larger one.
    }

    #[test]
    fn commitment_shape_rejects_request_count_above_cap() {
        let err = validate_commitment_shape(448, 1, &p2tr_outputs(448)).unwrap_err();
        assert!(err.to_string().contains("exceeding the batch cap"), "{err}");
    }

    #[test]
    fn commitment_shape_rejects_inputs_above_flow_cap() {
        // One over the per-request consolidation budget, the configured
        // input cap, and the commit object budget's funding reserve.
        for (requests, inputs) in [(1, 11), (40, 401), (447, 17)] {
            let err =
                validate_commitment_shape(requests, inputs, &p2tr_outputs(requests)).unwrap_err();
            assert!(
                err.to_string().contains("exceeding the flow cap"),
                "{requests} requests / {inputs} inputs: {err}"
            );
        }
    }

    #[test]
    fn commitment_shape_rejects_unrelayable_weight() {
        // Request and input counts inside their caps, but enough change
        // outputs to push the transaction past the 400 kWU standardness
        // limit (~2,300 P2TR outputs).
        let err = validate_commitment_shape(447, 16, &p2tr_outputs(3_000)).unwrap_err();
        assert!(err.to_string().contains("standardness limit"), "{err}");
    }

    #[test]
    fn commitment_shape_accepts_change_outputs_at_cap() {
        validate_commitment_shape(40, 400, &p2tr_outputs(40 + WITHDRAWAL_MAX_CHANGE_OUTPUTS))
            .expect("a commitment at the change-output cap must validate");
    }

    #[test]
    fn commitment_shape_rejects_change_outputs_above_cap() {
        let err = validate_commitment_shape(
            447,
            16,
            &p2tr_outputs(447 + WITHDRAWAL_MAX_CHANGE_OUTPUTS + 1),
        )
        .unwrap_err();
        assert!(err.to_string().contains("change outputs"), "{err}");
    }

    #[test]
    fn withdrawal_fee_rate_floors_the_estimate_without_capping_it() {
        let sat_per_vb = FeeRate::from_sat_per_vb_unchecked;
        let mut config = crate::config::Config::new_for_testing();
        config.bitcoin_chain_id = Some(crate::constants::BITCOIN_REGTEST_CHAIN_ID.to_string());
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(1)), sat_per_vb(3));
        assert_eq!(
            withdrawal_fee_rate(&config, sat_per_vb(2_000)),
            sat_per_vb(2_000)
        );

        config.withdrawal_min_fee_rate_sat_vb = Some(50);
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(10)), sat_per_vb(50));
    }

    #[test]
    fn withdrawal_fee_rate_caps_the_mainnet_estimate_but_not_the_floor() {
        let sat_per_vb = FeeRate::from_sat_per_vb_unchecked;
        let mut config = crate::config::Config::new_for_testing();
        config.bitcoin_chain_id = Some(crate::constants::BITCOIN_MAINNET_CHAIN_ID.to_string());
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(1)), sat_per_vb(3));
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(70)), sat_per_vb(70));
        assert_eq!(
            withdrawal_fee_rate(&config, sat_per_vb(2_000)),
            sat_per_vb(100)
        );

        config.withdrawal_min_fee_rate_sat_vb = Some(150);
        assert_eq!(
            withdrawal_fee_rate(&config, sat_per_vb(2_000)),
            sat_per_vb(150)
        );
    }

    #[test]
    fn withdrawal_fee_rate_caps_the_signet_estimate_but_not_the_floor() {
        let sat_per_vb = FeeRate::from_sat_per_vb_unchecked;
        let mut config = crate::config::Config::new_for_testing();
        config.bitcoin_chain_id = Some(crate::constants::BITCOIN_SIGNET_CHAIN_ID.to_string());
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(1)), sat_per_vb(3));
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(4)), sat_per_vb(4));
        assert_eq!(withdrawal_fee_rate(&config, sat_per_vb(200)), sat_per_vb(9));

        config.withdrawal_min_fee_rate_sat_vb = Some(50);
        assert_eq!(
            withdrawal_fee_rate(&config, sat_per_vb(200)),
            sat_per_vb(50)
        );
    }

    #[test]
    fn estimated_weight_includes_count_varints() {
        // 16 inputs encode as a 1-byte varint (4 WU) and 299 outputs as a
        // 3-byte varint (12 WU); the fixed overhead alone would undercount
        // the drain-mode shape by 16 WU.
        let weight = estimated_withdrawal_tx_weight(16, &p2tr_outputs(299)).unwrap();
        let expected = hashi_bitcoin::TX_FIXED_WEIGHT_WU
            + 16 * hashi_bitcoin::SCRIPT_PATH_2OF2_TXIN_WEIGHT
            + 299 * hashi_bitcoin::P2TR_OUTPUT_WEIGHT_WU
            + 4
            + 12;
        assert_eq!(weight, Weight::from_wu(expected));
    }

    /// The confirm model has a lower per-request cost (2 versus 3) but a
    /// higher fixed cost (43 versus 12) than the commit model, so it only
    /// undercuts commit below 31 requests — where the 10-inputs-per-request
    /// budget is far more restrictive anyway. Verify confirm never binds,
    /// at any request count, so adding it to the flow minimum is a pure
    /// safety net.
    #[test]
    fn withdrawal_confirm_budget_never_binds() {
        for request_count in 1..=1000 {
            let configured = CoinSelectionParams::DEFAULT_MAX_INPUTS;
            let without_confirm = configured
                .min(request_count * CoinSelectionParams::DEFAULT_INPUT_BUDGET)
                .min(safe_withdrawal_commit_max_inputs(request_count, configured));
            assert_eq!(
                safe_withdrawal_flow_max_inputs(request_count, configured),
                without_confirm,
                "confirm budget unexpectedly binds at {request_count} requests",
            );
        }
    }

    /// The settlement that stalled on signet: 314,662 wu on-chain
    /// against 127,060 wu unsigned.
    #[test]
    fn test_signed_weight_matches_onchain_weight() {
        use bitcoin::Amount;
        use bitcoin::OutPoint;
        use bitcoin::ScriptBuf;
        use bitcoin::Sequence;
        use bitcoin::TxIn;
        use bitcoin::TxOut;
        use bitcoin::Witness;

        const INPUTS: usize = 700;
        const OUTPUTS: usize = 71;
        const ONCHAIN_WEIGHT_WU: u64 = 314_662;

        let unsigned = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: (0..INPUTS)
                .map(|_| TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::default(),
                })
                .collect(),
            output: (0..OUTPUTS)
                .map(|_| TxOut {
                    value: Amount::from_sat(28_876),
                    // P2TR: OP_1 <32-byte x-only key> = 34 bytes.
                    script_pubkey: ScriptBuf::from_bytes(
                        [vec![0x51, 0x20], vec![0u8; 32]].concat(),
                    ),
                })
                .collect(),
        };

        assert_eq!(
            unsigned.weight().to_wu(),
            127_060,
            "unsigned weight is base-only, as expected"
        );
        assert_eq!(
            signed_weight_of(&unsigned, INPUTS).to_wu(),
            ONCHAIN_WEIGHT_WU,
            "signed weight must match the transaction actually broadcast"
        );
    }
}
