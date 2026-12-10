// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! UTXO pool management and coin selection for Bitcoin withdrawal transactions.
//!
//! This module provides a coin selection algorithm that simultaneously:
//! - Selects UTXOs to fund one or more withdrawal requests in a single transaction.
//! - Amortises UTXO pool maintenance by aggressively consolidating inputs back
//!   into a small target number of UTXOs via a change output.
//!
//! The miner fee is split equally among the selected withdrawal requests and
//! deducted from each request's output amount. The fee must not exceed a
//! configurable per-request cap (`CoinSelectionParams::max_fee_per_request`),
//! and is sourced entirely from the request amounts. When spending
//! unconfirmed change (CPFP), the per-request deduction also includes any
//! deficit needed to bring the ancestor package fee rate up to the target.
//! The fund balance decreases by `sum(request.amounts)` for confirmed inputs
//! and by `sum(request.amounts) + cpfp_deficit` when ancestor boosting is
//! needed.

use bitcoin::FeeRate;
use bitcoin::Weight;
use hashi_types::bitcoin::BitcoinAddress;
use sui_sdk_types::Address;
use thiserror::Error;

use crate::onchain::types::UtxoId;
use crate::withdrawals::MAX_PENDING_PACKAGE_TXS;
use crate::withdrawals::fits_pending_package_limit;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sim;

// ── Constants ────────────────────────────────────────────────────────────────

/// Base weight of a segwit transaction input (non-witness portion).
///
/// nSequence(4) + prevout_txid(32) + prevout_vout(4) + script_sig_len(1)
///   = 41 bytes × 4 = 164 WU
const TXIN_BASE_WEIGHT: Weight = Weight::from_wu(164);

/// Base weight of a transaction output (amount + script-length varint).
///
/// amount(8) + script_len_varint(1) = 9 bytes × 4 = 36 WU.
/// The scriptPubKey weight is added separately.
const TXOUT_BASE_WEIGHT: Weight = Weight::from_wu(36);

/// Minimum value (sat) for a P2PKH or P2SH output to be above the dust
/// relay threshold at Bitcoin's default dust relay fee of 3 sat/vByte.
/// This is the legacy dust limit and the highest of the three thresholds.
const DUST_RELAY_MIN_VALUE: u64 = 546;

/// Minimum value (sat) for a P2TR (or P2WSH) output to be above the dust
/// relay threshold at Bitcoin's default dust relay fee of 3 sat/vByte.
/// Outputs below this value will not be relayed by default Bitcoin nodes.
pub const TR_DUST_RELAY_MIN_VALUE: u64 = 330;

/// Minimum value (sat) for a P2WPKH output to be above the dust relay
/// threshold at Bitcoin's default dust relay fee of 3 sat/vByte.
const WPKH_DUST_RELAY_MIN_VALUE: u64 = 294;

/// 4,320 blocks is a ten-minute-target estimate of half the fixed 60-day
/// time-based CSV delay, not consensus recovery eligibility.
const RECOVERY_PRIORITY_AGE_BLOCKS: u32 = 30 * 24 * 6;

// ── Spend Path ───────────────────────────────────────────────────────────────

/// Describes the spend path for a UTXO, used to calculate the witness
/// satisfaction weight and thus the full input weight contribution to a
/// transaction.
#[derive(Clone, Debug)]
pub enum SpendPath {
    /// Taproot script-path 2-of-2 multisig spend.
    ///
    /// Witness items:
    ///   items_count(1) + sig1_len(1) + sig1(64) + sig2_len(1) + sig2(64)
    ///     + script_len(1) + script(70) + control_block_len(1) + control_block(65)
    ///   = 268 WU
    TaprootScriptPath2of2,

    /// Taproot key-path spend (single x-only Schnorr signature).
    ///
    /// Witness items:
    ///   items_count(1) + sig_len(1) + sig(64) = 66 WU
    TaprootKeyPath,

    /// Custom witness satisfaction weight, for non-standard spend paths.
    Custom(Weight),
}

impl SpendPath {
    /// Returns the witness-only satisfaction weight.
    pub fn satisfaction_weight(&self) -> Weight {
        match self {
            SpendPath::TaprootScriptPath2of2 => Weight::from_wu(268),
            SpendPath::TaprootKeyPath => Weight::from_wu(66),
            SpendPath::Custom(w) => *w,
        }
    }

    /// Returns the total input weight: `TXIN_BASE_WEIGHT` (164 WU) + satisfaction weight.
    pub fn input_weight(&self) -> Weight {
        TXIN_BASE_WEIGHT
            .checked_add(self.satisfaction_weight())
            .expect("input weight overflow")
    }
}

// ── UTXO Status ──────────────────────────────────────────────────────────────

/// An ancestor transaction in an unconfirmed UTXO's chain.
///
/// Each entry represents a transaction that must confirm before the
/// UTXO is fully settled. The chain is ordered from the UTXO's
/// creating transaction (index 0) back to the oldest unconfirmed
/// ancestor.
#[derive(Clone, Debug)]
pub struct AncestorTx {
    /// Identity of the withdrawal that produced this transaction.
    /// Inputs can share a parent; the CPFP arithmetic is only correct
    /// if it is counted once.
    pub id: Address,
    /// Number of confirmations. `0` means the transaction is in the
    /// mempool only (not yet included in a block). Values `1..N`
    /// mean it has been included but has not yet reached the
    /// finality threshold.
    pub confirmations: u32,
    /// The total weight of this transaction.
    pub tx_weight: Weight,
    /// The total fee paid by this transaction in satoshis.
    pub tx_fee: u64,
}

/// The confirmation status of a UTXO.
#[derive(Clone, Debug)]
pub enum UtxoStatus {
    /// The UTXO and all of its ancestors have reached the finality
    /// threshold (e.g., 6 confirmations). Safe to spend without any
    /// concern for reorgs or rebroadcasting.
    Confirmed,

    /// The UTXO has an unconfirmed or insufficiently confirmed
    /// ancestor chain.
    ///
    /// `chain[0]` is the transaction that created this UTXO.
    /// `chain[1]` is its parent (if unconfirmed), and so on back to
    /// the oldest unconfirmed ancestor. The chain is empty only for
    /// `Confirmed` UTXOs (which use the `Confirmed` variant instead).
    ///
    /// This information is used to:
    /// - Compute the **package fee rate** for CPFP: the effective
    ///   rate of a new transaction spending this UTXO is
    ///   `(sum(chain.tx_fee) + new_fee) / (sum(chain.tx_weight) + new_weight)`.
    /// - Enforce a **maximum chain depth** policy (e.g., never chain
    ///   deeper than 3 unconfirmed transactions).
    /// - Determine how much extra fee a child transaction must pay
    ///   to boost underpaying ancestors.
    Pending {
        /// The ancestor chain, from this UTXO's creating transaction
        /// back to the oldest unconfirmed ancestor.
        chain: Vec<AncestorTx>,
    },
}

impl UtxoStatus {
    /// Returns the full depth of the ancestor chain (both mempool and
    /// insufficiently confirmed). `0` for confirmed UTXOs,
    /// `chain.len()` for pending ones.
    pub fn chain_depth(&self) -> usize {
        match self {
            UtxoStatus::Confirmed => 0,
            UtxoStatus::Pending { chain } => chain.len(),
        }
    }

    /// Returns the number of ancestors still in the mempool (0
    /// confirmations). This is the depth that matters for Bitcoin
    /// relay policy limits. Ancestors with 1+ confirmations are
    /// already in blocks and don't count toward the mempool chain
    /// limit.
    pub fn mempool_chain_depth(&self) -> usize {
        match self {
            UtxoStatus::Confirmed => 0,
            UtxoStatus::Pending { chain } => chain.iter().filter(|a| a.confirmations == 0).count(),
        }
    }

    /// Returns the total weight of all unconfirmed ancestors
    /// (transactions with 0 confirmations).
    pub fn unconfirmed_ancestor_weight(&self) -> Weight {
        match self {
            UtxoStatus::Confirmed => Weight::ZERO,
            UtxoStatus::Pending { chain } => chain
                .iter()
                .filter(|a| a.confirmations == 0)
                .map(|a| a.tx_weight)
                .sum(),
        }
    }
}

// ── UTXO Candidate ───────────────────────────────────────────────────────────

/// A UTXO available for selection as a transaction input.
#[derive(Clone, Debug)]
pub struct UtxoCandidate {
    /// The on-chain identifier for this UTXO (txid + vout).
    pub id: UtxoId,
    /// The value of this UTXO in satoshis.
    pub amount: u64,
    /// Best-effort confirmation age sampled from one stable Bitcoin height
    /// snapshot. Pending or unavailable ages are `None`.
    pub confirmation_age_blocks: Option<u32>,
    /// The spend path for this UTXO, used to compute the weight contribution
    /// of this input to the transaction.
    pub spend_path: SpendPath,
    /// Whether this UTXO is confirmed on-chain or still pending/unconfirmed.
    pub status: UtxoStatus,
}

// ── Withdrawal Request ───────────────────────────────────────────────────────

/// A withdrawal request candidate for inclusion in a Bitcoin transaction.
///
/// This is the coin-selection view of a withdrawal; it contains only the
/// fields needed by the algorithm. Callers should construct this from the
/// on-chain [`crate::onchain::types::WithdrawalRequest`].
#[derive(Clone, Debug)]
pub struct WithdrawalRequest {
    /// Unique identifier for this withdrawal (Sui object ID / request ID).
    pub id: Address,
    /// Raw witness-program bytes of the recipient Bitcoin address.
    ///
    /// Used to build the output scriptPubKey and to compute the output weight
    /// contribution to the transaction.
    pub recipient: Vec<u8>,
    /// Withdrawal amount in satoshis. This is the exact amount the fund
    /// releases; the miner fee is deducted from it before the remainder is
    /// sent to `recipient`.  The fund balance decreases by exactly this value
    /// regardless of the fee rate.
    pub amount: u64,
    /// Unix timestamp in milliseconds when the withdrawal was submitted.
    /// Used to prioritise older requests over newer ones.
    pub timestamp_ms: u64,
}

// ── Algorithm Parameters ─────────────────────────────────────────────────────

/// Tuning parameters for the coin selection algorithm.
#[derive(Clone, Debug)]
pub struct CoinSelectionParams {
    /// Upper bound on transaction weight. The algorithm will not propose a
    /// transaction that exceeds this limit.
    pub max_tx_weight: Weight,

    /// Upper bound on this transaction plus all of its unconfirmed
    /// ancestors, keeping the mempool cluster inside Bitcoin's 101 kvB
    /// limit. `max_tx_weight` alone does not constrain this.
    pub max_ancestor_package_weight: Weight,

    /// Hard cap on the total number of transaction inputs, covering both the
    /// primary inputs selected in Step 2 and any consolidation inputs added in
    /// Step 3.
    pub max_inputs: usize,

    /// Maximum number of withdrawal requests that may be batched into a single
    /// transaction.
    pub max_withdrawal_requests: usize,

    /// Maximum miner fee in satoshis that may be deducted from any single
    /// request's amount. The batch is rejected if `total_fee / N` would exceed
    /// this value for the selected set of N requests. Sourced from
    /// [`crate::onchain::types::Config::worst_case_network_fee`] (the on-chain
    /// withdrawal minimum less dust), which bounds the fee at any fee rate.
    pub max_fee_per_request: u64,

    /// Absolute minimum fee rate (floor). The actual fee rate passed to
    /// [`select_coins`] should be clamped to at least this value before the
    /// call; it is also used as the lower bound when computing the available
    /// consolidation budget.
    pub min_fee_rate: FeeRate,

    /// Expected long-term average fee rate (e.g., 10 sat/vB, matching
    /// Bitcoin Core's `-consolidatefeerate` default). Divides the fee
    /// environment into two regimes:
    ///
    /// - **Below this rate:** consolidation is cheap. The algorithm
    ///   aggressively pulls in extra inputs (up to `max_inputs`) to
    ///   reduce the UTXO set while fees are favourable.
    /// - **At or above this rate:** input selection is aggressively
    ///   minimized. Consolidation is capped at `input_budget` extra
    ///   inputs per request, and no pool consolidation is performed
    ///   beyond what is strictly required to fund the withdrawals.
    pub long_term_fee_rate: FeeRate,

    /// The fee rate threshold at which the algorithm aggressively
    /// minimizes inputs and performs no pool consolidation. Also the
    /// reference point for scaling the consolidation budget:
    /// `max_fee_per_request` is proportionally scaled from this rate to
    /// `long_term_fee_rate` when computing the low-fee consolidation
    /// budget.
    pub high_fee_rate_threshold: FeeRate,

    /// Maximum number of extra consolidation inputs per request when the
    /// fee rate is at or above `long_term_fee_rate`. At high fee rates,
    /// consolidation is capped at `input_budget × N` extra inputs; below
    /// the long-term rate the cap is lifted (bounded only by `max_inputs`).
    /// Matches the on-chain `input_budget` config parameter.
    pub input_budget: usize,

    /// Maximum number of mempool-only (0-confirmation) ancestors a
    /// UTXO may have and still be eligible as an input. This
    /// constrains how deep the chain of unconfirmed transactions can
    /// grow, staying within Bitcoin's relay policy limits.
    ///
    /// Only ancestors with 0 confirmations count toward this limit.
    /// Ancestors already included in a block (1+ confirmations, even
    /// if below the 6-confirmation finality threshold) do not count
    /// — they are settled from a mempool policy perspective.
    ///
    /// A value of 0 means only confirmed UTXOs (or those whose
    /// entire ancestor chain has at least 1 confirmation) are
    /// eligible. A value of 3 allows spending UTXOs with up to 3
    /// mempool-only ancestors.
    pub max_mempool_chain_depth: usize,

    /// Bitcoin address to receive the consolidation/change output.
    pub change_address: BitcoinAddress,
}

impl CoinSelectionParams {
    /// Default maximum transaction weight (400 kWU). This matches
    /// Bitcoin Core's `MAX_STANDARD_TX_WEIGHT` policy limit — the
    /// maximum weight a transaction can have and still be relayed by
    /// default nodes. It is 10% of the 4 MWU block weight consensus
    /// limit. Transactions exceeding this are valid per consensus but
    /// will not propagate through the standard P2P network.
    pub const DEFAULT_MAX_TX_WEIGHT: Weight = Weight::from_wu(400_000);

    /// Default cap on this transaction plus its unconfirmed ancestors
    /// (400 kWU = 100 kvB), just under the 101 kvB mempool cluster limit
    /// (`getmempoolinfo.limitclustersize`) that Bitcoin rejects above.
    ///
    /// [`Self::DEFAULT_MAX_TX_WEIGHT`] bounds only the transaction, so it
    /// cannot catch a batch whose ancestors push the cluster over — which
    /// is how one stalled settlement blocks every batch behind it.
    ///
    /// This tracks what the network accepts rather than reserving CPFP
    /// headroom. A rescue child is subject to this same bound, so holding
    /// weight back here would block the rescues it is meant to enable.
    /// Headroom comes from [`Self::MAX_WITHDRAWAL_REQUESTS`] and
    /// [`Self::DEFAULT_MAX_INPUTS`] keeping each settlement well under the
    /// cluster budget.
    pub const DEFAULT_MAX_ANCESTOR_PACKAGE_WEIGHT: Weight = Weight::from_wu(400_000);

    /// Default maximum total inputs selected for a withdrawal transaction,
    /// including both funding inputs and consolidation inputs.
    pub const DEFAULT_MAX_INPUTS: usize = 400;

    /// Maximum number of withdrawal requests per batch, derived from the
    /// Sui commit transaction's runtime-object budget: at the v2 (in-place
    /// commit) cost of 2 runtime objects per request, `(922 budget - 12
    /// fixed - 16 reserved funding inputs) / 2 = 447`. The reserve keeps
    /// room for the largest-first funding
    /// inputs when a batch is at this cap (a compile-time assertion in
    /// `withdrawals.rs` ties this value to those constants); the descending
    /// retry loop in `build_withdrawal_tx_commitment` shrinks the batch if
    /// even the reserve is not enough.
    ///
    /// Bitcoin-side limits do not bind here: a 447-output batch with 16
    /// taproot script-path inputs is ~58 kWU, well under the 400 kWU
    /// standardness cap, and leaves ample room under the 101 kvB mempool
    /// cluster budget for a direct child.
    ///
    /// Together with the per-request input budget this makes the batch
    /// shape adapt to load. A shallow queue produces small batches with up
    /// to `input_budget` consolidation inputs per request (optimizing the
    /// UTXO pool); a deep queue fills the batch with requests, and the
    /// commit budget in `safe_withdrawal_flow_max_inputs` automatically
    /// squeezes the input side down toward the funding reserve (optimizing
    /// withdrawal throughput).
    /// The deferred-archival cap: commit writes request status in place
    /// (2 runtime objects per request) and the archival GC chunks oversized
    /// txns, so the commit budget alone binds.
    pub const MAX_WITHDRAWAL_REQUESTS: usize = 447;

    /// Default minimum fee rate floor (3 sat/vB), deliberately above
    /// Bitcoin Core's 1 sat/vB relay minimum.
    ///
    /// A batched withdrawal at the relay floor is both the largest and
    /// the cheapest mempool entry, so it is evicted first and nothing
    /// re-announces it. The floor must also exceed what an unconfirmed
    /// parent already paid, or the CPFP deficit is zero and a stalled
    /// settlement cannot be rescued.
    pub const DEFAULT_MIN_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_unchecked(3);

    /// Default long-term average fee rate (10 sat/vB), matching
    /// Bitcoin Core's `-consolidatefeerate` default. Below this rate,
    /// the algorithm aggressively consolidates; at or above, it
    /// minimizes inputs.
    pub const DEFAULT_LONG_TERM_FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_unchecked(10);

    /// Default high fee rate threshold (30 sat/vB). Matches Bitcoin
    /// Core's CoinGrinder activation threshold (3× the long-term
    /// consolidation fee rate). At or above this rate, the algorithm
    /// aggressively minimizes inputs and performs no pool
    /// consolidation.
    pub const DEFAULT_HIGH_FEE_RATE_THRESHOLD: FeeRate = FeeRate::from_sat_per_vb_unchecked(30);

    /// Default input budget per request at or above the long-term fee
    /// rate (10 extra inputs per request). Matches the on-chain
    /// `input_budget` config parameter.
    pub const DEFAULT_INPUT_BUDGET: usize = 10;

    /// Default maximum mempool chain depth (5). Allows spending
    /// change from up to 5 levels of mempool-only ancestors. At
    /// 5-minute batching intervals this covers ~25 minutes of
    /// batches before a confirmation is needed, well within
    /// Bitcoin's cluster mempool limit of 64 and the pre-cluster
    /// limit of 25.
    pub const DEFAULT_MAX_MEMPOOL_CHAIN_DEPTH: usize = 5;

    /// Creates a new `CoinSelectionParams` with sensible defaults.
    ///
    /// The `change_address` must be provided; all other parameters
    /// use their `DEFAULT_*` values and can be overridden via struct
    /// update syntax:
    ///
    /// ```ignore
    /// let params = CoinSelectionParams {
    ///     max_withdrawal_requests: 20,
    ///     ..CoinSelectionParams::new(change_addr)
    /// };
    /// ```
    ///
    /// `max_fee_per_request` is derived from
    /// `DEFAULT_HIGH_FEE_RATE_THRESHOLD` and a worst-case transaction
    /// shape of `DEFAULT_INPUT_BUDGET` inputs, mirroring the on-chain
    /// `worst_case_network_fee` formula.
    pub fn new(change_address: BitcoinAddress) -> Self {
        // Mirror the on-chain worst_case_network_fee formula:
        //   tx_vbytes = TX_FIXED_VB + (input_budget * INPUT_VB) + (OUTPUT_BUDGET * OUTPUT_VB)
        //   max_fee_per_request = high_fee_rate_threshold * tx_vbytes
        //
        // Using the on-chain constants: TX_FIXED_VB=11, INPUT_VB=100,
        // OUTPUT_BUDGET=2, OUTPUT_VB=43.
        const TX_FIXED_VB: u64 = 11;
        const INPUT_VB: u64 = 100;
        const OUTPUT_BUDGET: u64 = 2;
        const OUTPUT_VB: u64 = 43;

        let tx_vbytes = TX_FIXED_VB
            + (Self::DEFAULT_INPUT_BUDGET as u64 * INPUT_VB)
            + (OUTPUT_BUDGET * OUTPUT_VB);
        let max_fee_per_request =
            Self::DEFAULT_HIGH_FEE_RATE_THRESHOLD.to_sat_per_vb_floor() * tx_vbytes;

        Self {
            max_tx_weight: Self::DEFAULT_MAX_TX_WEIGHT,
            max_ancestor_package_weight: Self::DEFAULT_MAX_ANCESTOR_PACKAGE_WEIGHT,
            max_inputs: Self::DEFAULT_MAX_INPUTS,
            max_withdrawal_requests: Self::MAX_WITHDRAWAL_REQUESTS,
            max_fee_per_request,
            min_fee_rate: Self::DEFAULT_MIN_FEE_RATE,
            long_term_fee_rate: Self::DEFAULT_LONG_TERM_FEE_RATE,
            high_fee_rate_threshold: Self::DEFAULT_HIGH_FEE_RATE_THRESHOLD,
            input_budget: Self::DEFAULT_INPUT_BUDGET,
            max_mempool_chain_depth: Self::DEFAULT_MAX_MEMPOOL_CHAIN_DEPTH,
            change_address,
        }
    }
}

// ── Output Types ─────────────────────────────────────────────────────────────

/// A single withdrawal output in the proposed transaction.
#[derive(Clone, Debug)]
pub struct WithdrawalOutput {
    /// The ID of the withdrawal request this output satisfies.
    pub request_id: Address,
    /// Raw witness-program bytes of the recipient Bitcoin address.
    pub recipient: Vec<u8>,
    /// Net amount in satoshis delivered to `recipient`: the request amount
    /// minus this request's equal share of the total miner fee.
    pub amount: u64,
}

/// The result produced by a successful call to [`select_coins`].
#[derive(Debug)]
pub struct CoinSelectionResult {
    /// UTXOs selected as transaction inputs.
    ///
    /// Includes both the minimum inputs required to fund the selected
    /// withdrawal requests and any additional consolidation inputs pulled in
    /// for pool maintenance.
    pub inputs: Vec<UtxoCandidate>,

    /// Withdrawal outputs, one per selected request, in the same order as
    /// `selected_requests`.
    pub withdrawal_outputs: Vec<WithdrawalOutput>,

    /// Change output amount in satoshis, or `None` when the selected inputs
    /// exactly match the requested amount. When `Some`, the change is sent to
    /// the `change_address` passed to [`select_coins`].
    pub change: Option<u64>,

    /// Total miner fee in satoshis:
    /// `sum(inputs.amount) − sum(withdrawal_outputs.amount) − change.unwrap_or(0)`.
    ///
    /// Computed as `ceil(required_fee / N) × N`, where `required_fee` is the
    /// transaction fee plus any CPFP deficit and N is the number of selected
    /// requests.
    pub fee: u64,

    /// The withdrawal requests included in this transaction, in the same
    /// order as `withdrawal_outputs`.
    pub selected_requests: Vec<WithdrawalRequest>,
}

// ── Error Types ──────────────────────────────────────────────────────────────

/// Errors that can be returned by [`select_coins`].
#[derive(Debug, Error)]
pub enum CoinSelectionError {
    /// The UTXO pool is empty; there are no inputs available to fund any
    /// transaction.
    #[error("UTXO pool is empty")]
    EmptyPool,

    /// No withdrawal requests were provided to the algorithm.
    #[error("no withdrawal requests provided")]
    NoRequests,

    /// The final per-request fee share exceeds `params.max_fee_per_request`.
    ///
    /// Expected while the fee rate or a CPFP deficit is more than the batch
    /// can absorb; the leader retries until fees fall or more requests share them.
    #[error(
        "per-request deduction {fee_per_request} sat exceeds the configured cap \
         {max_fee_per_request} sat (total deduction {total_deduction} sat across \
         {n_requests} requests: transaction fee {transaction_fee} sat, CPFP deficit \
         {cpfp_deficit} sat; {selected_inputs} inputs, {pending_inputs} pending, \
         {unconfirmed_ancestors} unique unconfirmed ancestors)"
    )]
    FeeExceedsCap {
        /// `ceil(total_deduction / N)` — the equal share charged to each
        /// request.
        fee_per_request: u64,
        /// The configured per-request fee cap (`params.max_fee_per_request`).
        max_fee_per_request: u64,
        /// Total deduction in satoshis (miner fee + CPFP deficit).
        total_deduction: u64,
        /// Number of selected requests (N).
        n_requests: usize,
        /// Fee required by the withdrawal transaction itself, excluding CPFP.
        transaction_fee: u64,
        /// Extra fee required to bring unconfirmed ancestors up to the target
        /// package fee rate.
        cpfp_deficit: u64,
        /// Number of selected transaction inputs.
        selected_inputs: usize,
        /// Number of selected inputs created by pending transactions.
        pending_inputs: usize,
        /// Number of unique unconfirmed ancestor transactions.
        unconfirmed_ancestors: usize,
    },

    /// The selected inputs would create a non-zero change output below the
    /// dust relay threshold.
    #[error("change output {change} sat is below the dust threshold {dust_threshold} sat")]
    SubDustChange {
        /// Exact excess of selected input value over requested output value.
        change: u64,
        /// Dust relay threshold for the configured change address.
        dust_threshold: u64,
    },

    /// The total available UTXO value is insufficient to cover the total
    /// requested withdrawal amounts. All fees come from request amounts, so
    /// inputs only need to cover `sum(request.amount)`; no extra for fees.
    #[error(
        "insufficient funds: selected {selected} sat from {selected_inputs}/{max_inputs} \
         permitted inputs, {required} sat required; {available} sat available across all \
         eligible confirmed and pending UTXOs"
    )]
    InsufficientFunds {
        /// Total satoshis available across confirmed and pending UTXOs.
        available: u64,
        /// Total satoshis reachable using at most `max_inputs` UTXOs.
        selected: u64,
        /// Sum of the selected withdrawal request amounts.
        required: u64,
        /// Number of inputs selected before reaching the input limit or
        /// exhausting the eligible pool.
        selected_inputs: usize,
        /// Maximum number of transaction inputs permitted for this attempt.
        max_inputs: usize,
    },

    /// The transaction weight exceeds `params.max_tx_weight`. Step 1 takes
    /// `min(requests.len(), max_withdrawal_requests)` oldest requests; Step 2
    /// checks the resulting weight and returns this error if it is too high.
    #[error(
        "single-request transaction weight {weight:#} exceeds the configured \
         maximum {max_weight:#}"
    )]
    ExceedsMaxWeight {
        /// Estimated weight of a single-request transaction.
        weight: Weight,
        /// Configured maximum (`params.max_tx_weight`).
        max_weight: Weight,
    },

    /// The transaction plus its unconfirmed ancestors exceeds
    /// `params.max_ancestor_package_weight`. Refused before signing
    /// rather than after, since Bitcoin would reject the broadcast.
    #[error(
        "transaction weight {weight:#} plus unconfirmed ancestor weight \
         {ancestor_weight:#} exceeds the configured package maximum {max_weight:#} \
         ({selected_inputs} inputs, {pending_inputs} pending, \
         {unconfirmed_ancestors} unique unconfirmed ancestors)"
    )]
    ExceedsMaxAncestorPackageWeight {
        /// Weight of the candidate transaction itself.
        weight: Weight,
        /// Combined weight of its unconfirmed ancestors.
        ancestor_weight: Weight,
        /// Configured maximum (`params.max_ancestor_package_weight`).
        max_weight: Weight,
        /// Number of selected transaction inputs.
        selected_inputs: usize,
        /// Number of selected inputs created by pending transactions.
        pending_inputs: usize,
        /// Number of unique unconfirmed ancestor transactions.
        unconfirmed_ancestors: usize,
    },

    /// The transaction plus its unique pending ancestors across all selected
    /// inputs would exceed Bitcoin Core's ancestor limit
    /// (`MAX_PENDING_PACKAGE_TXS`).
    #[error(
        "could not fund batch without exceeding the {max_package_txs}-tx pending package limit \
         (accepted {selected_inputs} inputs, {pending_inputs} pending, {pending_ancestors} unique \
         pending ancestors; next candidate would reach {attempted_package_txs} txs)"
    )]
    ExceedsMaxAncestorCount {
        /// Maximum transactions allowed in the pending ancestor package (including this tx).
        max_package_txs: usize,
        /// Number of inputs accepted before skipping overflowing candidates.
        selected_inputs: usize,
        /// Number of accepted inputs created by pending transactions.
        pending_inputs: usize,
        /// Number of unique pending ancestor transactions across accepted inputs.
        pending_ancestors: usize,
        /// Pending package size (including this tx) that the first overflowing candidate would have reached.
        attempted_package_txs: usize,
    },

    /// A selected request's amount is smaller than the per-request fee share,
    /// which would produce a zero-value or negative output.
    ///
    /// This can occur when a request amount is less than
    /// `ceil(total_fee / N)`. Callers should ensure request amounts exceed
    /// `params.max_fee_per_request` before submitting them.
    #[error(
        "withdrawal request {request_id} amount {amount} sat is less than the \
         per-request fee share {fee_per_request} sat"
    )]
    RequestAmountTooSmall {
        /// ID of the offending withdrawal request.
        request_id: Address,
        /// The request's withdrawal amount.
        amount: u64,
        /// The fee share that would be deducted.
        fee_per_request: u64,
    },
}

impl CoinSelectionError {
    pub(crate) const fn metric_label(&self) -> &'static str {
        match self {
            Self::EmptyPool => "empty_pool",
            Self::NoRequests => "no_requests",
            Self::FeeExceedsCap { .. } => "fee_exceeds_cap",
            Self::SubDustChange { .. } => "sub_dust_change",
            Self::InsufficientFunds { .. } => "insufficient_funds",
            Self::ExceedsMaxWeight { .. } => "exceeds_max_weight",
            Self::ExceedsMaxAncestorPackageWeight { .. } => "exceeds_max_ancestor_package_weight",
            Self::ExceedsMaxAncestorCount { .. } => "exceeds_max_ancestor_count",
            Self::RequestAmountTooSmall { .. } => "request_amount_too_small",
        }
    }
}

// ── Private helpers ───────────────────────────────────────────────────────────

/// Output weight for a withdrawal request's recipient.
///
/// Assumes recipient addresses have been validated upstream. Uses the
/// cheaper P2WPKH weight for 20-byte witness programs and the P2TR
/// weight for 32-byte programs. Any other length conservatively uses
/// the P2TR weight (the more expensive of the two).
fn output_weight_for_recipient(request: &WithdrawalRequest) -> Weight {
    match request.recipient.len() {
        // P2WPKH: OP_0 OP_PUSHBYTES_20 <20 bytes> → 22-byte scriptPubKey → 124 WU
        20 => TXOUT_BASE_WEIGHT + Weight::from_wu(22 * 4),
        // P2TR (or unknown): OP_1 OP_PUSHBYTES_32 <32 bytes> → 34-byte scriptPubKey → 172 WU
        _ => TXOUT_BASE_WEIGHT + Weight::from_wu(34 * 4),
    }
}

/// Output weight for an arbitrary scriptPubKey.
///
/// Assumes the script-length varint fits in one byte, which holds for all
/// standard scripts (length < 252).
fn output_weight_for_script(script: &bitcoin::Script) -> Weight {
    Weight::from_wu((8u64 + 1 + script.len() as u64) * 4)
}

/// Minimum change output value (sat) above Bitcoin's dust relay threshold for
/// the given change scriptPubKey.
///
/// Uses the standard script lengths to identify the output type:
/// - 22 bytes → P2WPKH (294 sat at 3 sat/vByte min relay fee)
/// - 34 bytes → P2TR / P2WSH (330 sat)
/// - 23 or 25 bytes → P2SH / P2PKH (546 sat)
/// - anything else → conservative legacy value (546 sat)
fn dust_threshold_for_change(script: &bitcoin::Script) -> u64 {
    match script.len() {
        22 => WPKH_DUST_RELAY_MIN_VALUE,
        34 => TR_DUST_RELAY_MIN_VALUE,
        _ => DUST_RELAY_MIN_VALUE,
    }
}

/// Fee in satoshis for a given weight at the given fee rate.
///
/// Uses `FeeRate::fee_wu` which rounds up to the next whole satoshi to
/// avoid underpaying relay fees.
fn fee_for_weight(fee_rate: FeeRate, weight: Weight) -> u64 {
    fee_rate
        .fee_wu(weight)
        .map(|a| a.to_sat())
        .expect("fee computation overflow: fee rate or weight is unreasonably large")
}

struct FundingAttempt<'a> {
    inputs: Vec<&'a UtxoCandidate>,
    input_total: u64,
    pending_ancestors: usize,
    overflow_package_txs: Option<usize>,
}

fn select_funding_inputs<'a>(
    candidates: &[&'a UtxoCandidate],
    max_inputs: usize,
    total_requested: u64,
) -> FundingAttempt<'a> {
    let mut inputs = Vec::new();
    let mut input_total = 0u64;
    let mut selected_ancestors = std::collections::HashSet::<Address>::new();
    let mut overflow_package_txs: Option<usize> = None;

    for &utxo in candidates {
        if inputs.len() >= max_inputs || input_total >= total_requested {
            break;
        }
        if let UtxoStatus::Pending { chain } = &utxo.status {
            let new_ancestors = chain
                .iter()
                .filter(|a| !selected_ancestors.contains(&a.id))
                .count();
            let combined = selected_ancestors.len() + new_ancestors;
            if !fits_pending_package_limit(combined) {
                overflow_package_txs.get_or_insert(combined.saturating_add(1));
                continue;
            }
            selected_ancestors.extend(chain.iter().map(|a| a.id));
        }
        inputs.push(utxo);
        input_total += utxo.amount;
    }

    FundingAttempt {
        inputs,
        input_total,
        pending_ancestors: selected_ancestors.len(),
        overflow_package_txs,
    }
}

/// Select UTXOs and plan a batched withdrawal transaction.
///
/// Uses a `TransactionBuilder` to construct the transaction
/// incrementally, with CPFP-aware fee management for spending
/// unconfirmed change outputs.
///
/// # Algorithm
///
/// 1. **Request selection** — up to `max_withdrawal_requests` requests
///    are taken oldest-first by timestamp.
///
/// 2. **Input selection** — UTXOs are sorted largest-first, then selected
///    greedily until `input_total >= total_requested`. Both confirmed and
///    pending UTXOs are eligible, subject to `max_mempool_chain_depth` and
///    `MAX_PENDING_PACKAGE_TXS`. Confirmation age never affects funding order.
///
/// 3. **Consolidation** — if there is change (excess input value) and
///    the fee rate is favourable, extra *confirmed* UTXOs are pulled in to
///    reduce the UTXO set. Recovery-risk candidates older than 4,320 blocks
///    are considered oldest-first, then ordinary candidates smallest-first.
///    Aggressiveness depends on the fee environment:
///    - Below `long_term_fee_rate`: up to `input_budget × N` extras.
///    - Between long-term and `high_fee_rate_threshold`: up to
///      `input_budget × N / 2` extras.
///    - At or above high threshold: no consolidation.
///
/// 4. **Fee allocation** — `finalize_fees` rejects sub-dust change, computes
///    the total deduction (own fee + CPFP deficit), checks it against the
///    per-request cap, verifies each output stays above dust, assigns net
///    amounts, and derives the actual miner fee from conservation.
///
/// # Preconditions
///
/// The caller must provide a **consistent, non-overlapping UTXO set**.
/// See the module-level documentation for details.
pub fn select_coins(
    utxos: &[UtxoCandidate],
    requests: &[WithdrawalRequest],
    params: &CoinSelectionParams,
    fee_rate: FeeRate,
) -> Result<CoinSelectionResult, CoinSelectionError> {
    // ── Early validation ────────────────────────────────────────────────────
    if utxos.is_empty() {
        return Err(CoinSelectionError::EmptyPool);
    }
    if requests.is_empty() {
        return Err(CoinSelectionError::NoRequests);
    }
    if params.max_withdrawal_requests == 0 {
        return Err(CoinSelectionError::NoRequests);
    }

    // clamp fee rate floor
    let fee_rate = fee_rate.max(params.min_fee_rate);

    let mut builder = TransactionBuilder {
        fee_rate,
        params,
        inputs: Vec::new(),
        outputs: Vec::new(),
        raw_change: None,
        final_change: None,
    };

    // ── Step 1: Request selection ───────────────────────────────────────────
    // Take up to max_withdrawal_requests oldest requests.

    let mut requests: Vec<&WithdrawalRequest> = requests.iter().collect();
    requests.sort_by_key(|r| r.timestamp_ms);

    for r in requests.iter().take(params.max_withdrawal_requests) {
        builder.outputs.push(PendingOutput {
            request: r,
            net_amount: 0,
        });
    }
    let total_requested = builder.total_requested();

    // ── Step 2: Input selection (largest-first) ─────────────────────────────
    //
    // Sort all UTXOs by descending value, then by id for determinism. Both
    // confirmed and pending UTXOs are eligible — pending ones may require CPFP
    // fee boosting, accounted for in Step 4. UTXOs with too many mempool-only
    // (0-confirmation) ancestors are excluded to stay within Bitcoin's relay
    // policy limits.
    let mut pool: Vec<&UtxoCandidate> = utxos
        .iter()
        .filter(|u| {
            u.status.mempool_chain_depth() <= params.max_mempool_chain_depth
                && fits_pending_package_limit(u.status.chain_depth())
                // Unspendable: its ancestors plus the lower-bound transaction
                // weight containing this input exceed the package budget. Skipped rather
                // than left to fail the selection, since largest-first would pick it
                // on every retry and block withdrawals the others could fund.
                && u.status.unconfirmed_ancestor_weight()
                    + builder.weight_with_candidate(u, total_requested)
                    <= params.max_ancestor_package_weight
                // Likewise unaffordable: that transaction cannot also pay its
                // ancestors' CPFP deficit within the per-request fee cap.
                && builder.candidate_fits_fee_budget(u, total_requested)
        })
        .collect();
    pool.sort_by(|a, b| b.amount.cmp(&a.amount).then_with(|| a.id.cmp(&b.id)));

    let mut attempt = select_funding_inputs(&pool, params.max_inputs, total_requested);
    if attempt.input_total < total_requested {
        let reachable: u64 = pool.iter().take(params.max_inputs).map(|u| u.amount).sum();
        let Some(attempted_package_txs) = attempt
            .overflow_package_txs
            .filter(|_| reachable >= total_requested)
        else {
            return Err(CoinSelectionError::InsufficientFunds {
                available: pool.iter().map(|u| u.amount).sum(),
                selected: attempt.input_total,
                required: total_requested,
                selected_inputs: attempt.inputs.len(),
                max_inputs: params.max_inputs,
            });
        };

        // Largest-first can spend the package budget on one deep input; retry fewest ancestors first
        pool.sort_by_key(|u| (u.status.chain_depth(), std::cmp::Reverse(u.amount), u.id));
        let retry = select_funding_inputs(&pool, params.max_inputs, total_requested);
        if retry.input_total < total_requested {
            let pending_inputs = attempt
                .inputs
                .iter()
                .filter(|u| matches!(u.status, UtxoStatus::Pending { .. }))
                .count();
            return Err(CoinSelectionError::ExceedsMaxAncestorCount {
                max_package_txs: MAX_PENDING_PACKAGE_TXS,
                selected_inputs: attempt.inputs.len(),
                pending_inputs,
                pending_ancestors: attempt.pending_ancestors,
                attempted_package_txs,
            });
        }
        attempt = retry;
    }
    builder.inputs = attempt.inputs;

    let raw_change = builder.compute_raw_change();

    // Verify the base transaction (before consolidation) is within fee
    // and weight limits. Bail out early if even the minimum inputs
    // exceed limits.
    builder.check_fees()?;
    builder.check_weight()?;

    // ── Step 3: Consolidation ──────────────────────────────────────────
    //
    // Pull in extra *confirmed* inputs to reduce the UTXO set toward a single
    // output. Recovery-risk UTXOs are considered oldest-first before ordinary
    // candidates are considered smallest-first. Pending UTXOs remain
    // ineligible because they would add unaccounted ancestors to the CPFP
    // calculation. Consolidation only runs when there is already a change
    // output (raw_change > 0).
    //
    // The aggressiveness depends on the fee environment:
    // - Below long-term rate: up to `input_budget × N` extras.
    // - Between long-term and high threshold: up to
    //   `input_budget × N / 2` extras.
    // - At or above high threshold: no consolidation.
    let max_consolidation = if fee_rate < params.long_term_fee_rate {
        (params.max_inputs.saturating_sub(builder.inputs.len()))
            .min(builder.outputs.len() * params.input_budget)
    } else if fee_rate < params.high_fee_rate_threshold {
        (params.max_inputs.saturating_sub(builder.inputs.len()))
            .min(builder.outputs.len() * params.input_budget / 2)
    } else {
        0
    };

    if max_consolidation > 0 && raw_change > 0 {
        let mut remaining: Vec<&UtxoCandidate> = pool
            .iter()
            .filter(|u| {
                matches!(u.status, UtxoStatus::Confirmed)
                    && !builder.inputs.iter().any(|s| s.id == u.id)
            })
            .copied()
            .collect();
        remaining.sort_by(|a, b| {
            let a_urgent = a
                .confirmation_age_blocks
                .is_some_and(|age| age > RECOVERY_PRIORITY_AGE_BLOCKS);
            let b_urgent = b
                .confirmation_age_blocks
                .is_some_and(|age| age > RECOVERY_PRIORITY_AGE_BLOCKS);
            match (a_urgent, b_urgent) {
                (true, true) => b
                    .confirmation_age_blocks
                    .cmp(&a.confirmation_age_blocks)
                    .then_with(|| a.amount.cmp(&b.amount))
                    .then_with(|| a.id.cmp(&b.id)),
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                (false, false) => a.amount.cmp(&b.amount).then_with(|| a.id.cmp(&b.id)),
            }
        });

        for utxo in remaining.into_iter().take(max_consolidation) {
            if builder.inputs.len() >= params.max_inputs {
                break;
            }
            builder.inputs.push(utxo);
            builder.compute_raw_change();

            // If adding this input pushed fees or weight over the
            // limit, undo it and stop consolidating. This is a
            // greedy heuristic: prioritized inputs are deterministic and
            // transaction weight increases monotonically.
            if builder.check_fees().is_err() || builder.exceeds_any_weight_limit() {
                builder.inputs.pop();
                builder.compute_raw_change();
                break;
            }
        }
    }

    // ── Step 4: Fee allocation ──────────────────────────────────────────
    //
    // Recompute raw_change (consolidation may have added inputs),
    // then finalize: reject sub-dust change, check fee caps, assign net
    // output amounts, and derive the actual miner fee from conservation.
    builder.compute_raw_change();
    let miner_fee = builder.finalize_fees()?;

    Ok(CoinSelectionResult {
        inputs: builder.inputs.iter().map(|u| (*u).clone()).collect(),
        withdrawal_outputs: builder
            .outputs
            .iter()
            .map(|o| WithdrawalOutput {
                request_id: o.request.id,
                recipient: o.request.recipient.clone(),
                amount: o.net_amount,
            })
            .collect(),
        change: builder.final_change,
        fee: miner_fee,
        selected_requests: builder.outputs.iter().map(|o| o.request.clone()).collect(),
    })
}

struct TransactionBuilder<'a> {
    // Fixed from the Params
    fee_rate: FeeRate,
    params: &'a CoinSelectionParams,

    // Values that are built up
    inputs: Vec<&'a UtxoCandidate>,
    outputs: Vec<PendingOutput<'a>>,
    /// The raw excess of input value over requested value. `None` means
    /// not yet computed; `Some(0)` means
    /// exact match (no change output); `Some(n)` means `n` sats of
    /// change.
    raw_change: Option<u64>,
    final_change: Option<u64>,
}

struct PendingOutput<'a> {
    request: &'a WithdrawalRequest,
    net_amount: u64,
}

impl<'a> PendingOutput<'a> {
    /// The dust relay threshold for this output's recipient address type.
    fn dust_threshold(&self) -> u64 {
        match self.request.recipient.len() {
            20 => WPKH_DUST_RELAY_MIN_VALUE,
            _ => TR_DUST_RELAY_MIN_VALUE,
        }
    }
}

impl<'a> TransactionBuilder<'a> {
    /// Compute the total transaction weight based on the current inputs,
    /// outputs, and change state.
    ///
    /// When `raw_change` is `None` (not yet computed), the change output is
    /// conservatively assumed to be present. This overestimates weight
    /// slightly, which is the safe direction: a weight check that passes
    /// with a change output included will still pass if no change output
    /// ends up being emitted.
    fn weight(&self) -> Weight {
        let input_count = self.inputs.len();
        let has_change = self.raw_change.is_none_or(|v| v > 0);
        let input_weight = self
            .inputs
            .iter()
            .map(|u| u.spend_path.input_weight())
            .sum();

        self.weight_for(input_count, input_weight, has_change)
    }

    /// Lower-bound transaction weight containing `candidate` and all selected outputs.
    /// Includes change when the candidate alone overfunds the selected requests.
    fn weight_with_candidate(&self, candidate: &UtxoCandidate, total_requested: u64) -> Weight {
        self.weight_for(
            1,
            candidate.spend_path.input_weight(),
            candidate.amount > total_requested,
        )
    }

    /// Whether the lower-bound transaction spending a pending `candidate` passes
    /// the fee checks once it pays that candidate's CPFP deficit.
    fn candidate_fits_fee_budget(&self, candidate: &UtxoCandidate, total_requested: u64) -> bool {
        if matches!(candidate.status, UtxoStatus::Confirmed) {
            return true;
        }
        TransactionBuilder {
            fee_rate: self.fee_rate,
            params: self.params,
            inputs: vec![candidate],
            outputs: self
                .outputs
                .iter()
                .map(|o| PendingOutput {
                    request: o.request,
                    net_amount: 0,
                })
                .collect(),
            raw_change: Some(candidate.amount.saturating_sub(total_requested)),
            final_change: None,
        }
        .check_fees()
        .is_ok()
    }

    fn weight_for(&self, input_count: usize, input_weight: Weight, has_change: bool) -> Weight {
        let output_count = self.outputs.len() + if has_change { 1 } else { 0 };

        // Non-witness fixed fields (scaled ×4):
        //   nVersion(4) + nLockTime(4) = 8 bytes × 4 = 32 WU
        //   vin_count varint + vout_count varint (scaled ×4)
        //
        // Witness fixed fields (scaled ×1):
        //   segwit_marker(1) + segwit_flag(1) = 2 WU
        let fixed = Weight::from_wu(32 + 2)
            + varint_weight(input_count as u64)
            + varint_weight(output_count as u64);

        // Sum of all withdrawal output weights.
        let outputs: Weight = self
            .outputs
            .iter()
            .map(|o| output_weight_for_recipient(o.request))
            .sum();

        // Change output weight (if present).
        let change = if has_change {
            output_weight_for_script(&self.change_script())
        } else {
            Weight::ZERO
        };

        fixed + input_weight + outputs + change
    }

    /// The total value of all selected inputs.
    fn input_total(&self) -> u64 {
        self.inputs.iter().map(|u| u.amount).sum()
    }

    /// Compute and set the raw change amount based on the current
    /// inputs and requested outputs. Raw change is the excess of input
    /// value over the total requested amount.
    ///
    /// - `Some(0)` means exact match (no change output).
    /// - `Some(n)` where `n > 0` means `n` sats of raw change.
    ///
    /// Panics if `input_total < total_requested` — the caller must
    /// ensure sufficient inputs have been selected before calling.
    fn compute_raw_change(&mut self) -> u64 {
        let input_total = self.input_total();
        let total_requested = self.total_requested();
        assert!(
            input_total >= total_requested,
            "input_total ({input_total}) < total_requested ({total_requested})"
        );
        let raw_change = input_total - total_requested;
        self.raw_change = Some(raw_change);
        raw_change
    }

    /// Every unconfirmed ancestor of the selected inputs, counted once.
    ///
    /// Counting a shared parent twice re-applies `fee_rate × weight −
    /// fee`, which is negative for one paying above the target: its
    /// surplus is credited twice and can cancel out an underpaying
    /// ancestor, leaving the package short.
    fn unconfirmed_ancestors(&self) -> Vec<&AncestorTx> {
        let mut seen = std::collections::HashSet::new();
        self.inputs
            .iter()
            .filter_map(|u| match &u.status {
                UtxoStatus::Confirmed => None,
                UtxoStatus::Pending { chain } => Some(chain.iter()),
            })
            .flatten()
            .filter(|a| a.confirmations == 0 && seen.insert(a.id))
            .collect()
    }

    /// Combined weight of the unconfirmed ancestors, counted once each.
    fn unconfirmed_ancestor_weight(&self) -> Weight {
        self.unconfirmed_ancestors()
            .iter()
            .map(|a| a.tx_weight)
            .sum()
    }

    /// Whether the transaction weight exceeds the configured maximum.
    fn exceeds_max_weight(&self) -> bool {
        self.weight() > self.params.max_tx_weight
    }

    /// Whether the transaction plus its unconfirmed ancestors exceeds
    /// the configured package maximum.
    fn exceeds_max_ancestor_package_weight(&self) -> bool {
        self.weight() + self.unconfirmed_ancestor_weight() > self.params.max_ancestor_package_weight
    }

    /// Whether either weight bound is exceeded. Used to back off while
    /// adding consolidation inputs.
    fn exceeds_any_weight_limit(&self) -> bool {
        self.exceeds_max_weight() || self.exceeds_max_ancestor_package_weight()
    }

    /// Check that both the transaction weight and the unconfirmed
    /// ancestor package weight are within their configured maximums.
    fn check_weight(&self) -> Result<(), CoinSelectionError> {
        let weight = self.weight();
        if weight > self.params.max_tx_weight {
            return Err(CoinSelectionError::ExceedsMaxWeight {
                weight,
                max_weight: self.params.max_tx_weight,
            });
        }
        let ancestors = self.unconfirmed_ancestors();
        let ancestor_weight = ancestors.iter().map(|ancestor| ancestor.tx_weight).sum();
        if weight + ancestor_weight > self.params.max_ancestor_package_weight {
            return Err(CoinSelectionError::ExceedsMaxAncestorPackageWeight {
                weight,
                ancestor_weight,
                max_weight: self.params.max_ancestor_package_weight,
                selected_inputs: self.inputs.len(),
                pending_inputs: self.pending_input_count(),
                unconfirmed_ancestors: ancestors.len(),
            });
        }
        Ok(())
    }

    /// Compute the CPFP deficit: the extra fee this transaction must
    /// pay to ensure that the unconfirmed ancestor transactions
    /// effectively pay the target `fee_rate`.
    ///
    /// ```text
    /// needed_ancestor_fee = fee_rate × ancestor_weight
    /// deficit = needed_ancestor_fee - ancestor_fee
    /// ```
    ///
    /// This transaction's own fee (for its own weight) is handled
    /// separately by the normal fee calculation. The deficit is purely
    /// the shortfall in what the ancestors should have paid.
    ///
    /// Only mempool-only ancestors (0 confirmations) are included —
    /// ancestors already in a block don't need boosting.
    ///
    /// Returns 0 if the ancestors already pay enough.
    fn cpfp_deficit(&self) -> u64 {
        let ancestors = self.unconfirmed_ancestors();
        let ancestor_weight: Weight = ancestors.iter().map(|a| a.tx_weight).sum();
        let ancestor_fee: u64 = ancestors.iter().map(|a| a.tx_fee).sum();

        let needed_ancestor_fee = fee_for_weight(self.fee_rate, ancestor_weight);
        needed_ancestor_fee.saturating_sub(ancestor_fee)
    }

    /// The total fee this transaction must pay: its own weight-based
    /// fee plus any CPFP deficit to boost underpaying ancestors.
    fn required_fee(&self) -> u64 {
        let own_fee = fee_for_weight(self.fee_rate, self.weight());
        own_fee + self.cpfp_deficit()
    }

    fn pending_input_count(&self) -> usize {
        self.inputs
            .iter()
            .filter(|input| matches!(input.status, UtxoStatus::Pending { .. }))
            .count()
    }

    /// The sum of all withdrawal request amounts.
    fn total_requested(&self) -> u64 {
        self.outputs.iter().map(|o| o.request.amount).sum()
    }

    /// The change script for the pool's change address.
    fn change_script(&self) -> bitcoin::ScriptBuf {
        self.params.change_address.script_pubkey()
    }

    /// The dust threshold for change outputs based on the change
    /// address script type.
    fn change_dust_threshold(&self) -> u64 {
        dust_threshold_for_change(&self.change_script())
    }

    /// Check that the current fee deductions are within bounds:
    /// the per-request cap isn't exceeded, and every request can
    /// absorb its share and still produce a non-dust output.
    ///
    /// This is a read-only check — it does not mutate the builder.
    /// Call it early to bail out before consolidation if the base
    /// transaction already exceeds limits, and again during
    /// consolidation to detect when adding inputs pushes fees over.
    fn check_fees(&self) -> Result<(), CoinSelectionError> {
        let n = self.outputs.len() as u64;
        if n == 0 {
            return Ok(());
        }

        let transaction_fee = fee_for_weight(self.fee_rate, self.weight());
        let cpfp_deficit = self.cpfp_deficit();
        let total_deduction = transaction_fee + cpfp_deficit;
        let deduction_per_request = total_deduction.div_ceil(n);

        if deduction_per_request > self.params.max_fee_per_request {
            return Err(CoinSelectionError::FeeExceedsCap {
                fee_per_request: deduction_per_request,
                max_fee_per_request: self.params.max_fee_per_request,
                total_deduction,
                n_requests: n as usize,
                transaction_fee,
                cpfp_deficit,
                selected_inputs: self.inputs.len(),
                pending_inputs: self.pending_input_count(),
                unconfirmed_ancestors: self.unconfirmed_ancestors().len(),
            });
        }

        for output in self.outputs.iter() {
            if output.request.amount < deduction_per_request + output.dust_threshold() {
                return Err(CoinSelectionError::RequestAmountTooSmall {
                    request_id: output.request.id,
                    amount: output.request.amount,
                    fee_per_request: deduction_per_request,
                });
            }
        }

        Ok(())
    }

    /// Reject sub-dust change, perform final fee checks, assign net output
    /// amounts, compute final change, and return the actual miner fee.
    ///
    /// Requires `compute_raw_change` to have been called first.
    /// Returns the miner fee derived from the conservation identity:
    /// `input_total - sum(net_amounts) - final_change`.
    fn finalize_fees(&mut self) -> Result<u64, CoinSelectionError> {
        let raw_change = self
            .raw_change
            .expect("finalize_fees called before compute_raw_change");

        let dust_threshold = self.change_dust_threshold();
        if raw_change > 0 && raw_change < dust_threshold {
            return Err(CoinSelectionError::SubDustChange {
                change: raw_change,
                dust_threshold,
            });
        }

        // Run the fee checks.
        self.check_fees()?;

        // Assign net amounts using ceiling division so the miner
        // always receives at least the required fee.
        let n = self.outputs.len() as u64;
        let deduction_per_request = self.required_fee().div_ceil(n);
        for output in &mut self.outputs {
            output.net_amount = output.request.amount - deduction_per_request;
        }

        // Return the exact input surplus as change.
        self.final_change = (raw_change > 0).then_some(raw_change);

        // Derive the actual miner fee from the conservation identity:
        //   input_total = sum(net_amounts) + final_change + miner_fee
        let output_total: u64 = self.outputs.iter().map(|o| o.net_amount).sum();
        let change = self.final_change.unwrap_or(0);
        let miner_fee = self.input_total() - output_total - change;

        // With ceiling division, the miner always gets at least the
        // required fee.
        assert!(
            miner_fee >= self.required_fee(),
            "miner_fee ({miner_fee}) < required_fee ({})",
            self.required_fee()
        );

        Ok(miner_fee)
    }
}

/// Weight of a Bitcoin varint encoding for `n`, counted as non-witness
/// data (scaled ×4).
///
/// Varint encoding sizes:
/// - 0–252: 1 byte
/// - 253–0xFFFF: 3 bytes
/// - 0x10000–0xFFFFFFFF: 5 bytes
/// - 0x100000000–: 9 bytes
pub(crate) fn varint_weight(n: u64) -> Weight {
    let bytes = match n {
        0..=252 => 1u64,
        253..=0xFFFF => 3,
        0x10000..=0xFFFFFFFF => 5,
        _ => 9,
    };
    Weight::from_wu(bytes * 4)
}
