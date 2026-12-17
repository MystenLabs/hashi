// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Sui Transaction Executor
//!
//! Provides a reusable executor for submitting Sui transactions with sensible defaults.
//!
//! # Example
//!
//! ```ignore
//! use hashi::sui_tx_executor::SuiTxExecutor;
//! use hashi::sui_tx_executor::draft_check::Caller;
//!
//! // Minimal usage with client, signer, and hashi_ids
//! let mut executor = SuiTxExecutor::new(client, signer, hashi_ids, Caller::Cli);
//!
//! // Or from config and onchain_state (convenience constructor)
//! let mut executor = SuiTxExecutor::from_config(&config, &onchain_state)?;
//!
//! // Or from an Arc<Hashi>
//! let mut executor = SuiTxExecutor::from_hashi(hashi.clone())?;
//!
//! // Execute domain-specific transactions
//! executor.execute_approve_deposit(&deposit_request, signed_message).await?;
//! executor.execute_confirm_deposit(deposit_request.id).await?;
//!
//! // Or build custom transactions
//! let mut builder = TransactionBuilder::new();
//! // ... add inputs and move calls ...
//! let response = executor.execute(builder).await?;
//! ```

pub mod draft_check;

pub use draft_check::Refusal;
pub use draft_check::SimulatedExecutionFailure;

use std::sync::Arc;
use std::time::Duration;

use fastcrypto::serde_helpers::ToFromByteArray;
use futures::TryStreamExt;
use hashi_types::committee::Bls12381PrivateKey;
use hashi_types::committee::CommitteeSignature;
use hashi_types::committee::EncryptionPublicKey;
use hashi_types::committee::SignedMessage;
use hashi_types::move_types::DepositRequested;
use hashi_types::move_types::PresigDealerSetMessage;
use hashi_types::move_types::WithdrawalRequested;

/// Construct a `CommitteeSignature` via a Move call in the PTB.
///
/// Custom structs cannot be passed as pure BCS args in a PTB, so we construct
/// the struct via `committee::new_committee_signature()` and use the result.
fn build_committee_signature_arg(
    builder: &mut TransactionBuilder,
    package_id: Address,
    sig: &CommitteeSignature,
) -> sui_transaction_builder::Argument {
    let epoch_arg = builder.pure(&sig.epoch());
    let signature_arg = builder.pure(&sig.signature_bytes().to_vec());
    let bitmap_arg = builder.pure(&sig.signers_bitmap_bytes().to_vec());
    builder.move_call(
        Function::new(
            package_id,
            Identifier::from_static("committee"),
            Identifier::from_static("new_committee_signature"),
        ),
        vec![epoch_arg, signature_arg, bitmap_arg],
    )
}

/// Arguments of the `submit_committee_handoff` call that precedes
/// `end_reconfig` in the PTB: the target epoch the handoff is for and the
/// outgoing committee's certificate.
struct HandoffCallArgs {
    epoch: sui_transaction_builder::Argument,
    cert: sui_transaction_builder::Argument,
}

fn add_end_reconfig_calls(
    builder: &mut TransactionBuilder,
    package_id: Address,
    hashi_arg: sui_transaction_builder::Argument,
    committee_handoff: Option<HandoffCallArgs>,
    mpc_public_key_arg: sui_transaction_builder::Argument,
    mpc_cert_arg: sui_transaction_builder::Argument,
) {
    if let Some(HandoffCallArgs { epoch, cert }) = committee_handoff {
        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("reconfig"),
                Identifier::from_static("submit_committee_handoff"),
            ),
            vec![hashi_arg, epoch, cert],
        );
    }
    builder.move_call(
        Function::new(
            package_id,
            Identifier::from_static("reconfig"),
            Identifier::from_static("end_reconfig"),
        ),
        vec![hashi_arg, mpc_public_key_arg, mpc_cert_arg],
    );
}

/// Maximum size in bytes for a single pure argument in a Sui PTB.
///
/// Sui enforces a 16 KiB (16384 byte) limit per pure argument. We use a 4 KiB
/// budget per chunk to stay well within the limit and leave headroom for BCS
/// framing overhead (ULEB128 length prefixes).
const MAX_PURE_ARG_CHUNK_SIZE: usize = 4096;

/// Build a `vector<vector<u8>>` PTB argument from a slice of byte vectors,
/// chunking into multiple pure arguments if the BCS-encoded size would exceed
/// the per-argument limit.
///
/// When the data fits in a single chunk, this is equivalent to
/// `builder.pure(&data)`. Otherwise, the first chunk becomes the base vector
/// and subsequent chunks are appended via `0x1::vector::append<vector<u8>>`.
fn build_chunked_vec_vec_u8_arg(
    builder: &mut TransactionBuilder,
    data: &[Vec<u8>],
) -> sui_transaction_builder::Argument {
    let chunks = chunk_vec_vec_u8(data, MAX_PURE_ARG_CHUNK_SIZE);

    let mut iter = chunks.into_iter();
    let first_chunk = iter.next().unwrap_or_default();
    let combined = builder.pure(&first_chunk);

    let vec_u8_type = TypeTag::Vector(Box::new(TypeTag::U8));
    for chunk in iter {
        let chunk_arg = builder.pure(&chunk);
        builder.move_call(
            Function::new(
                MOVE_STDLIB_ADDRESS,
                Identifier::from_static("vector"),
                Identifier::from_static("append"),
            )
            .with_type_args(vec![vec_u8_type.clone()]),
            vec![combined, chunk_arg],
        );
    }

    combined
}

/// Maximum number of arguments to pass to a single `make_move_vec` command.
///
/// Sui enforces a 512-argument limit per PTB command. Keep this well below the
/// ceiling so large withdrawal commits can assemble vectors of custom Move
/// structs without making one command consume hundreds of arguments.
const MAX_MOVE_VEC_ARGS_PER_CHUNK: usize = 250;

/// Build a `vector<T>` PTB argument from existing element arguments, chunking
/// the `make_move_vec` calls so no command gets close to Sui's 512-argument
/// ceiling. Later chunks are appended into the first one with
/// `0x1::vector::append<T>`.
fn build_chunked_move_vec_arg(
    builder: &mut TransactionBuilder,
    elements: Vec<sui_transaction_builder::Argument>,
    element_type: TypeTag,
) -> sui_transaction_builder::Argument {
    let mut iter = elements.chunks(MAX_MOVE_VEC_ARGS_PER_CHUNK);
    let first_chunk = iter.next().unwrap_or_default().to_vec();
    let combined = builder.make_move_vec(Some(element_type.clone()), first_chunk);
    for chunk in iter {
        let chunk_arg = builder.make_move_vec(Some(element_type.clone()), chunk.to_vec());
        builder.move_call(
            Function::new(
                MOVE_STDLIB_ADDRESS,
                Identifier::from_static("vector"),
                Identifier::from_static("append"),
            )
            .with_type_args(vec![element_type.clone()]),
            vec![combined, chunk_arg],
        );
    }

    combined
}

/// Split a `Vec<Vec<u8>>` into chunks whose BCS-serialized size each stays
/// within `max_bytes`.
///
/// BCS encodes `Vec<Vec<u8>>` as: ULEB128(outer_len) followed by each inner
/// vec as ULEB128(inner_len) + raw bytes. This function accumulates entries
/// until adding the next one would push the chunk over the budget.
fn chunk_vec_vec_u8(data: &[Vec<u8>], max_bytes: usize) -> Vec<Vec<Vec<u8>>> {
    if data.is_empty() {
        return vec![vec![]];
    }

    let mut chunks = Vec::new();
    let mut current_chunk: Vec<Vec<u8>> = Vec::new();
    // Start with the ULEB128 length prefix for the outer vector (1 byte for
    // lengths < 128, 2 bytes for < 16384, etc.). We conservatively reserve 3
    // bytes for the outer length prefix.
    let mut current_size: usize = 3;

    for entry in data {
        // BCS size of one inner entry: ULEB128(len) + raw bytes.
        let entry_bcs_size = uleb128_len(entry.len()) + entry.len();

        if !current_chunk.is_empty() && current_size + entry_bcs_size > max_bytes {
            chunks.push(current_chunk);
            current_chunk = Vec::new();
            current_size = 3;
        }

        current_size += entry_bcs_size;
        current_chunk.push(entry.clone());
    }

    chunks.push(current_chunk);
    chunks
}

/// Return the number of bytes needed to encode `value` as a ULEB128 integer.
fn uleb128_len(value: usize) -> usize {
    match value {
        0..=0x7f => 1,
        0x80..=0x3fff => 2,
        0x4000..=0x1f_ffff => 3,
        _ => 4,
    }
}

use sui_crypto::SuiSigner;
use sui_crypto::simple::SimpleKeypair;
use sui_rpc::Client;
use sui_rpc::client::ExecuteAndWaitError;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::ChangedObject;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse;
use sui_rpc::proto::sui::rpc::v2::ExecutionStatus;
use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
use sui_rpc::proto::sui::rpc::v2::Object;
use sui_rpc::proto::sui::rpc::v2::changed_object::IdOperation;
use sui_rpc::proto::sui::rpc::v2::owner::OwnerKind;
use sui_sdk_types::Address;
use sui_sdk_types::Digest;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;
use sui_sdk_types::Transaction;
use sui_sdk_types::TypeTag;
use sui_sdk_types::bcs::FromBcs;
use sui_sdk_types::bcs::ToBcs;
use sui_transaction_builder::Function;
use sui_transaction_builder::ObjectInput;
use sui_transaction_builder::TransactionBuilder;

use crate::Hashi;
use crate::config::Config;
use crate::config::HashiIds;
use crate::metrics::Metrics;
use crate::mpc::types::CertificateV1;
use crate::onchain;
use crate::onchain::OnchainState;
use crate::onchain::types::DepositConfirmationMessage;
use crate::onchain::types::DepositRequest;
use crate::onchain::types::UtxoId;
use crate::verified_reader::EpochRead;
use crate::verified_reader::VerifiedEpochs;
use crate::withdrawals::WithdrawalTxCommitment;

const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Well-known Move stdlib package address (0x1)
const MOVE_STDLIB_ADDRESS: Address = Address::from_static("0x1");

/// Well-known Sui Clock object address (0x6)
pub const SUI_CLOCK_OBJECT_ID: Address = Address::from_static("0x6");
pub const SUI_SYSTEM_STATE_OBJECT_ID: Address = Address::from_static("0x5");
const SUI_RANDOM_OBJECT_ID: Address = Address::from_static("0x8");

pub fn clock_input() -> ObjectInput {
    ObjectInput::shared(SUI_CLOCK_OBJECT_ID, 1, false)
}

fn system_state_input() -> ObjectInput {
    ObjectInput::shared(SUI_SYSTEM_STATE_OBJECT_ID, 1, false)
}

/// How a built transaction should be finalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxMode {
    /// Sign with the local key and submit, waiting for the checkpoint.
    Execute,
    /// Build and dry-run only; report the gas estimate without submitting.
    DryRun,
    /// Build but do not sign: emit the unsigned transaction as base64-encoded
    /// BCS `TransactionData`, ready for offline / multisig signing via
    /// `sui keytool sign` + `sui client execute-signed-tx`.
    SerializeUnsigned,
}

/// Optional manual overrides for the gas payment. Simulation resolves any
/// field left `None` and must keep any that is set.
#[derive(Debug, Clone, Copy, Default)]
pub struct GasOverrides {
    /// Pin a specific gas coin by object id; simulation resolves its version
    /// and digest.
    pub gas_object: Option<Address>,
    /// Fixed gas budget in MIST. When `None`, simulation estimates it.
    pub gas_budget: Option<u64>,
    /// Fixed gas price in MIST/unit. When `None`, the reference price is used.
    pub gas_price: Option<u64>,
}

/// The result of [`finalize`], depending on the [`TxMode`].
pub enum TxOutcome {
    /// `Execute`: the transaction was signed, submitted and executed successfully.
    Executed(Box<ExecuteTransactionResponse>),
    /// `DryRun`: the transaction was built and simulated but not submitted.
    Simulated {
        sender: Address,
        gas_budget: u64,
        gas_price: u64,
    },
    /// `SerializeUnsigned`: base64-encoded BCS `TransactionData` for external signing.
    Serialized(String),
}

/// What is known about the certificate's on-chain fate. Only `Rejected` and `NotSubmitted` are
/// conclusive; the other two mean the entry may or may not exist, so a retry must re-read rather
/// than assume.
#[derive(Debug, thiserror::Error)]
pub enum SubmitCertError {
    #[error("certificate submission rejected: {0:?}")]
    Rejected(Box<ExecutionStatus>),
    #[error("certificate submission failed, on-chain effect unknown: {0}")]
    SubmitFailed(anyhow::Error),
    #[error("certificate submission executed but was not confirmed: {0}")]
    Unconfirmed(anyhow::Error),
    #[error("certificate not submitted: {0}")]
    NotSubmitted(anyhow::Error),
}

fn created_any(changed: &[ChangedObject]) -> bool {
    changed
        .iter()
        .any(|o| o.id_operation() == IdOperation::Created)
}

#[derive(Debug, thiserror::Error)]
pub enum TxFailure {
    #[error("transaction not submitted: {0}")]
    NotSubmitted(anyhow::Error),
    #[error("transaction submission failed: {0}")]
    Submit(#[source] Box<ExecuteAndWaitError>),
    #[error("transaction {digest} failed on chain: {status:?}")]
    Rejected {
        digest: String,
        status: Box<ExecutionStatus>,
    },
}

impl SubmitCertError {
    fn classify(e: anyhow::Error) -> Self {
        match e.downcast_ref::<TxFailure>() {
            // Untagged errors are treated as pre-submit: every path in `execute` that runs after
            // the submit call tags itself, so an untagged error can only come from before it.
            Some(TxFailure::NotSubmitted(_)) | None => Self::NotSubmitted(e),
            Some(TxFailure::Rejected { status, .. }) => Self::Rejected(status.clone()),
            Some(TxFailure::Submit(inner)) => match **inner {
                // Both a failed pre-submit lookup (nothing sent) and a failed execute call
                // (possibly already forwarded to validators) arrive as `RpcError`,
                // indistinguishable here.
                ExecuteAndWaitError::RpcError(_) => Self::SubmitFailed(e),
                ExecuteAndWaitError::MissingTransaction
                | ExecuteAndWaitError::ProtoConversionError(_) => Self::NotSubmitted(e),
                // `ExecuteAndWaitError` is `#[non_exhaustive]`; assume an unknown variant may have
                // landed rather than report a certificate that exists as absent.
                _ => Self::Unconfirmed(e),
            },
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{function} transaction failed: {status:?}")]
pub(crate) struct TransactionExecutionError {
    function: &'static str,
    status: ExecutionStatus,
}

impl TransactionExecutionError {
    pub(crate) fn status(&self) -> &ExecutionStatus {
        &self.status
    }
}

fn simulated_execution_failure(e: &anyhow::Error) -> Option<&SimulatedExecutionFailure> {
    match e.downcast_ref::<TxFailure>() {
        Some(TxFailure::NotSubmitted(inner)) => inner.downcast_ref(),
        Some(TxFailure::Submit(_) | TxFailure::Rejected { .. }) => None,
        None => e.downcast_ref(),
    }
}

/// Return the structured execution error from either transaction simulation or
/// an executed transaction's failed status.
pub(crate) fn transaction_execution_error(
    err: &anyhow::Error,
) -> Option<&sui_rpc::proto::sui::rpc::v2::ExecutionError> {
    if let Some(tx_err) = err.downcast_ref::<TransactionExecutionError>() {
        return tx_err.status().error_opt();
    }
    if let Some(TxFailure::Rejected { status, .. }) = err.downcast_ref::<TxFailure>() {
        return status.error_opt();
    }
    simulated_execution_failure(err).map(|failure| failure.execution_error())
}

/// Whether `code` is a Move clever-error bitset rather than a plain constant.
fn is_clever_bitset(code: u64) -> bool {
    matches!(code >> 60, 0b1000 | 0b1100)
}

pub(crate) fn move_abort_name(err: &anyhow::Error) -> Option<String> {
    use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;

    let error = transaction_execution_error(err)?;
    if error
        .kind
        .and_then(|kind| ExecutionErrorKind::try_from(kind).ok())
        != Some(ExecutionErrorKind::MoveAbort)
    {
        return None;
    }
    let Some(abort) = error.abort_opt() else {
        return Some("unknown".to_owned());
    };
    match abort.clever_error.as_ref() {
        Some(clever) => clever.constant_name.clone().or_else(|| {
            Some(format!(
                "unnamed_in_{}",
                abort.location().module_opt().unwrap_or("unknown")
            ))
        }),
        None => Some(match abort.abort_code {
            Some(code) if !is_clever_bitset(code) => format!(
                "{}_code_{code}",
                abort.location().module_opt().unwrap_or("unknown")
            ),
            Some(_) => format!(
                "unrendered_in_{}",
                abort.location().module_opt().unwrap_or("unknown")
            ),
            None => "unknown".to_owned(),
        }),
    }
}

/// Whether `e` is a failure of transaction *execution* (a failed simulation,
/// or a failed on-chain status) rather than of building or submitting the
/// transaction. [`SuiTxExecutor::execute_destroy_tob_certs`]
/// splits a failing chunk only on these: only execution can reject a chunk
/// for its size, so a build or transport failure is propagated as is.
fn is_execution_failure(e: &anyhow::Error) -> bool {
    e.downcast_ref::<TransactionExecutionError>().is_some()
        || matches!(
            e.downcast_ref::<TxFailure>(),
            Some(TxFailure::Rejected { .. })
        )
        || simulated_execution_failure(e).is_some()
}

fn is_tob_bucket_abort(e: &anyhow::Error) -> bool {
    use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;

    transaction_execution_error(e).is_some_and(|error| {
        error
            .kind
            .and_then(|kind| ExecutionErrorKind::try_from(kind).ok())
            == Some(ExecutionErrorKind::MoveAbort)
            && error
                .abort_opt()
                .and_then(|abort| abort.location().module_opt())
                .is_some_and(|module| matches!(module, "cert_submission" | "tob" | "dynamic_field"))
    })
}

/// Run `builder` through [`checked_cli_transaction`], then finish it according
/// to `mode`: serialize it unsigned, dry-run it, or sign and submit it.
///
/// The sender is taken from `sender` if provided, otherwise derived from
/// `signer`; if neither is available this errors. `signer` is only *required*
/// for [`TxMode::Execute`] — the serialize and dry-run paths need only the
/// sender address (no private key), which is what lets us produce an unsigned
/// transaction for a multisig sender.
#[allow(clippy::too_many_arguments)]
pub async fn finalize(
    client: &mut Client,
    signer: Option<&SimpleKeypair>,
    builder: TransactionBuilder,
    sender: Option<Address>,
    gas: &GasOverrides,
    caller: draft_check::Caller,
    mode: TxMode,
    timeout: Duration,
) -> anyhow::Result<TxOutcome> {
    let sender = sender
        .or_else(|| signer.map(|s| s.verifying_key().derive_address()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no sender available: pass --sender <address> \
                 (required when no keypair is configured)"
            )
        })?;
    let no_keypair = || {
        TxFailure::NotSubmitted(anyhow::anyhow!(
            "cannot execute transaction: no keypair configured"
        ))
    };
    if matches!(mode, TxMode::Execute) && signer.is_none() {
        return Err(no_keypair().into());
    }
    let transaction = checked_cli_transaction(client, builder, sender, gas, caller, None)
        .await
        .map_err(TxFailure::NotSubmitted)?;

    match mode {
        TxMode::SerializeUnsigned => Ok(TxOutcome::Serialized(transaction.to_bcs_base64()?)),
        TxMode::DryRun => Ok(TxOutcome::Simulated {
            sender,
            gas_budget: transaction.gas_payment.budget,
            gas_price: transaction.gas_payment.price,
        }),
        TxMode::Execute => {
            let signer = signer.ok_or_else(no_keypair)?;
            let response = sign_and_submit(client, signer, transaction, timeout).await?;
            ensure_success(&response)?;
            Ok(TxOutcome::Executed(Box::new(response)))
        }
    }
}

pub fn is_coin_payment_refusal(error: &anyhow::Error) -> bool {
    let error = match error.downcast_ref() {
        Some(TxFailure::NotSubmitted(inner)) => inner,
        _ => error,
    };
    matches!(error.downcast_ref(), Some(Refusal::CoinPayment(_)))
}

pub async fn checked_cli_transaction(
    client: &mut Client,
    builder: TransactionBuilder,
    sender: Address,
    gas: &GasOverrides,
    caller: draft_check::Caller,
    chain: Option<Digest>,
) -> anyhow::Result<Transaction> {
    let draft = draft_check::Draft::new(builder, sender, caller)?.with_gas(*gas);
    let service_info = client
        .ledger_client()
        .get_service_info(GetServiceInfoRequest::default())
        .await?
        .into_inner();
    let chain = chain.map_or_else(
        || -> anyhow::Result<Digest> {
            let chain_id = service_info.chain_id();
            anyhow::ensure!(
                !chain_id.is_empty(),
                "Sui RPC endpoint reported an empty chain ID"
            );
            Ok(chain_id.parse()?)
        },
        Ok,
    )?;
    let epoch = service_info
        .epoch_opt()
        .ok_or_else(|| anyhow::anyhow!("Sui RPC endpoint reported no epoch"))?;
    checked_transaction(client, &draft, chain, Some(epoch), None, None).await
}

async fn checked_transaction(
    client: &mut Client,
    draft: &draft_check::Draft,
    chain: Digest,
    checkpoint_epoch: Option<u64>,
    metrics: Option<&Metrics>,
    verified_epochs: Option<&Arc<VerifiedEpochs>>,
) -> anyhow::Result<Transaction> {
    let transaction = draft_check::simulate(client, draft).await?;
    let checked = match draft_check::check(draft, chain, checkpoint_epoch, &transaction) {
        Ok(()) => verified_window(verified_epochs, &transaction).await,
        refused => refused,
    };
    if let Err(refusal) = checked {
        if let Refusal::CoinPayment(coins) = refusal {
            if let Some(metrics) = metrics {
                metrics.sui_tx_coin_payment_refusals_total.inc();
            }
            tracing::warn!(
                coins,
                sender = %draft.sender(),
                "refusing a transaction that the simulation paid with coins"
            );
            return Err(refusal.into());
        }
        if let Some(metrics) = metrics {
            metrics.sui_tx_refused_total.inc();
        }
        let simulated_kind = matches!(refusal, Refusal::KindChanged).then(|| {
            format!("{:?}", transaction.kind)
                .chars()
                .take(4096)
                .collect::<String>()
        });
        tracing::error!(
            %refusal,
            sender = %draft.sender(),
            digest = %transaction.digest(),
            ?simulated_kind,
            "refusing to sign a simulated transaction"
        );
        return Err(refusal.into());
    }
    Ok(transaction)
}

async fn verified_window(
    epochs: Option<&Arc<VerifiedEpochs>>,
    transaction: &Transaction,
) -> Result<(), Refusal> {
    let (Some(epochs), Some(start)) = (epochs, draft_check::window_start(&transaction.expiration))
    else {
        return Ok(());
    };
    let described = format!(
        "transaction {} from {}",
        transaction.digest(),
        transaction.sender
    );
    epochs
        .window_start(start, described)
        .await
        .map_err(|epoch| Refusal::WindowStartsAfterVerifiedEpoch { start, epoch })
}

/// Sign and submit `transaction`, waiting for the checkpoint. Returns the
/// response even if execution failed: the executor's callers classify that.
async fn sign_and_submit(
    client: &mut Client,
    signer: &SimpleKeypair,
    transaction: Transaction,
    timeout: Duration,
) -> anyhow::Result<ExecuteTransactionResponse> {
    let signature = signer
        .sign_transaction(&transaction)
        .map_err(|e| TxFailure::NotSubmitted(e.into()))?;
    let response = client
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(transaction.into())
                .with_signatures(vec![signature.into()])
                .with_read_mask(FieldMask::from_str("*")),
            timeout,
        )
        .await
        .map_err(|e| TxFailure::Submit(Box::new(e)))?
        .into_inner();
    Ok(response)
}

fn ensure_success(response: &ExecuteTransactionResponse) -> Result<(), TxFailure> {
    let transaction = response.transaction();
    let status = transaction.effects().status();
    if status.success() {
        return Ok(());
    }
    Err(TxFailure::Rejected {
        digest: transaction.digest().to_owned(),
        status: Box::new(status.clone()),
    })
}

/// A reusable executor for submitting Sui transactions.
pub struct SuiTxExecutor {
    client: Client,
    signer: SimpleKeypair,
    hashi_ids: HashiIds,
    timeout: Duration,
    /// Present for node-internal executors (built via [`SuiTxExecutor::from_config`]
    /// / [`SuiTxExecutor::from_hashi`]). Supplies the call target (see
    /// [`Self::active_call_package_id`]) and refuses to submit when this
    /// binary supports no live on-chain package version. CLI executors attach
    /// a one-shot governance reader via [`SuiTxExecutor::with_onchain_state`]
    /// for the same routing. `None` for ad-hoc executors built via
    /// [`SuiTxExecutor::new`] that never attach one: those are not
    /// version-gated and call `hashi_ids.package_id`, the *original* package,
    /// so on an upgraded chain they run v1 bytecode.
    onchain_state: Option<OnchainState>,
    chain_id: Option<Digest>,
    hashi_initial_shared_version: Option<u64>,
    random_initial_shared_version: Option<u64>,
    caller: draft_check::Caller,
}

impl SuiTxExecutor {
    /// Create a new executor with minimal dependencies.
    pub fn new(
        client: Client,
        signer: SimpleKeypair,
        hashi_ids: HashiIds,
        caller: draft_check::Caller,
    ) -> Self {
        Self {
            client,
            signer,
            hashi_ids,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            onchain_state: None,
            chain_id: None,
            hashi_initial_shared_version: None,
            random_initial_shared_version: None,
            caller,
        }
    }

    /// Create a new executor from config and onchain state.
    ///
    /// This is a convenience constructor for use within the Hashi system. The
    /// executor retains the [`OnchainState`] so [`SuiTxExecutor::execute`] can
    /// refuse to submit when this binary supports no live on-chain package
    /// version.
    pub fn from_config(config: &Config, onchain_state: &OnchainState) -> anyhow::Result<Self> {
        let signer = config.operator_private_key()?;
        let mut executor = Self::new(
            onchain_state.client(),
            signer,
            config.hashi_ids(),
            draft_check::Caller::Node,
        )
        .with_chain_id(config.sui_chain_digest()?);
        executor.onchain_state = Some(onchain_state.clone());
        Ok(executor)
    }

    /// Create a new executor from an `Arc<Hashi>`.
    ///
    /// This is a convenience constructor that extracts the config and onchain_state
    /// from the Hashi instance.
    pub fn from_hashi(hashi: Arc<Hashi>) -> anyhow::Result<Self> {
        Self::from_config(&hashi.config, hashi.onchain_state())
    }

    /// Override the signer and the caller it signs as.
    pub fn with_signer(mut self, signer: SimpleKeypair, caller: draft_check::Caller) -> Self {
        self.signer = signer;
        self.caller = caller;
        self
    }

    /// Override the execution timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_onchain_state(mut self, onchain_state: &OnchainState) -> Self {
        self.onchain_state = Some(onchain_state.clone());
        self
    }

    pub fn with_chain_id(mut self, chain_id: Digest) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    async fn chain_id(&mut self) -> anyhow::Result<Digest> {
        if let Some(chain_id) = self.chain_id {
            return Ok(chain_id);
        }
        let chain_id = self
            .client
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner()
            .chain_id()
            .parse()?;
        self.chain_id = Some(chain_id);
        Ok(chain_id)
    }

    pub async fn hashi_initial_shared_version(&mut self) -> anyhow::Result<u64> {
        if let Some(version) = self.hashi_initial_shared_version {
            return Ok(version);
        }
        let version = crate::cli::client::fetch_initial_shared_version(
            &mut self.client,
            self.hashi_ids.hashi_object_id,
        )
        .await?;
        Ok(*self.hashi_initial_shared_version.insert(version))
    }

    pub async fn hashi_input(&mut self) -> anyhow::Result<ObjectInput> {
        let version = self.hashi_initial_shared_version().await?;
        Ok(ObjectInput::shared(
            self.hashi_ids.hashi_object_id,
            version,
            true,
        ))
    }

    async fn random_input(&mut self) -> anyhow::Result<ObjectInput> {
        let version = match self.random_initial_shared_version {
            Some(version) => version,
            None => *self.random_initial_shared_version.insert(
                crate::cli::client::fetch_initial_shared_version(
                    &mut self.client,
                    SUI_RANDOM_OBJECT_ID,
                )
                .await?,
            ),
        };
        Ok(ObjectInput::shared(SUI_RANDOM_OBJECT_ID, version, false))
    }

    /// Get the sender address (derived from the signer's public key).
    pub fn sender(&self) -> Address {
        self.signer.verifying_key().derive_address()
    }

    /// Borrow the signer (e.g. so a shared finalizer can sign on this
    /// executor's behalf).
    pub fn signer(&self) -> &SimpleKeypair {
        &self.signer
    }

    // ========================================================================
    // Generic execution methods
    // ========================================================================

    /// Execute a transaction built with `TransactionBuilder`, whose inputs
    /// must all be resolved. The endpoint's simulation chooses gas and expiry,
    /// and is signed only if it passes [`Refusal`]'s checks.
    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(sui_digest = tracing::field::Empty),
    )]
    pub async fn execute(
        &mut self,
        builder: TransactionBuilder,
    ) -> anyhow::Result<ExecuteTransactionResponse> {
        self.ensure_supported_version()?;
        let draft = draft_check::Draft::new(builder, self.sender(), self.caller)
            .map_err(TxFailure::NotSubmitted)?;
        let chain_id = self.chain_id().await.map_err(TxFailure::NotSubmitted)?;
        let checkpoint_epoch = self.checkpoint_epoch();
        let metrics = self.metrics();
        let verified_epochs = self.verified_epochs().cloned();
        let transaction = checked_transaction(
            &mut self.client,
            &draft,
            chain_id,
            checkpoint_epoch,
            metrics.as_deref(),
            verified_epochs.as_ref(),
        )
        .await
        .inspect_err(|e| self.request_sweep_on_coin_payment(e))
        .map_err(TxFailure::NotSubmitted)?;
        self.sign_and_submit(transaction).await
    }

    fn verified_epochs(&self) -> Option<&Arc<VerifiedEpochs>> {
        self.onchain_state
            .as_ref()
            .and_then(OnchainState::verified_epochs)
    }

    fn request_sweep_on_coin_payment(&self, error: &anyhow::Error) {
        if let Some(onchain_state) = &self.onchain_state
            && is_coin_payment_refusal(error)
        {
            onchain_state.request_sweep();
        }
    }

    fn metrics(&self) -> Option<Arc<Metrics>> {
        self.onchain_state
            .as_ref()
            .and_then(OnchainState::metrics)
            .cloned()
    }

    fn checkpoint_epoch(&self) -> Option<u64> {
        self.onchain_state
            .as_ref()
            .map(OnchainState::latest_checkpoint_epoch)
    }

    fn ensure_supported_version(&self) -> anyhow::Result<()> {
        // Node-internal executors refuse to submit when the chain is running
        // package versions this binary doesn't support — fail fast rather than
        // burn a doomed transaction (the on-chain `assert_version_enabled` would
        // reject it) or act on state we can't interpret. Operator/CLI executors
        // (built via `new`, no `onchain_state`) are exempt.
        if let Some(onchain_state) = &self.onchain_state {
            let support = onchain_state.version_support();
            if support.must_halt() {
                anyhow::bail!(
                    "refusing to submit hashi transaction: this binary supports no enabled \
                     on-chain package version ({support:?}) — a binary upgrade is required"
                );
            }
        }
        Ok(())
    }

    async fn sign_and_submit(
        &mut self,
        transaction: Transaction,
    ) -> anyhow::Result<ExecuteTransactionResponse> {
        let response =
            sign_and_submit(&mut self.client, &self.signer, transaction, self.timeout).await?;

        tracing::Span::current().record(
            "sui_digest",
            tracing::field::display(response.transaction().digest()),
        );

        Ok(response)
    }

    // ========================================================================
    // Domain-specific execution methods
    // ========================================================================

    pub async fn build_approve_deposit(
        &mut self,
        deposit_request: &DepositRequest,
        signed_message: SignedMessage<DepositConfirmationMessage>,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let request_id_arg = builder.pure(&deposit_request.id);
        let cert_arg = build_committee_signature_arg(
            &mut builder,
            package_id,
            signed_message.committee_signature(),
        );
        let clock_arg = builder.object(clock_input());

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("deposit"),
                Identifier::from_static("approve_deposit"),
            ),
            vec![hashi_arg, request_id_arg, cert_arg, clock_arg],
        );

        Ok(builder)
    }

    /// Execute the first phase of deposit confirmation: record the
    /// committee certificate against the deposit request via
    /// `deposit::approve_deposit`. The deposit is not yet final — it
    /// must still pass `confirm_deposit` after the configured time-delay
    /// window has elapsed. Returns the checkpoint containing the transaction.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(deposit_id = %deposit_request.id),
    )]
    pub async fn execute_approve_deposit(
        &mut self,
        deposit_request: &DepositRequest,
        signed_message: SignedMessage<DepositConfirmationMessage>,
    ) -> anyhow::Result<u64> {
        let builder = self
            .build_approve_deposit(deposit_request, signed_message)
            .await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Transaction failed to approve deposit for request {:?}",
                deposit_request.id
            );
        }
        response
            .transaction()
            .checkpoint_opt()
            .ok_or_else(|| anyhow::anyhow!("approve_deposit response missing checkpoint"))
    }

    pub async fn build_confirm_deposit(
        &mut self,
        request_id: Address,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let request_id_arg = builder.pure(&request_id);
        let clock_arg = builder.object(clock_input());

        builder.move_call(
            Function::new(
                self.active_call_package_id(),
                Identifier::from_static("deposit"),
                Identifier::from_static("confirm_deposit"),
            ),
            vec![hashi_arg, request_id_arg, clock_arg],
        );

        Ok(builder)
    }

    /// Execute the second phase of deposit confirmation: finalize a
    /// previously-approved deposit via `deposit::confirm_deposit`. The
    /// on-chain function re-verifies the stored committee certificate
    /// against the current committee and asserts that the configured
    /// time-delay since approval has elapsed. Returns the checkpoint containing
    /// the transaction.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(deposit_id = %request_id),
    )]
    pub async fn execute_confirm_deposit(&mut self, request_id: Address) -> anyhow::Result<u64> {
        let builder = self.build_confirm_deposit(request_id).await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Transaction failed to confirm deposit for request {request_id:?}: {:?}",
                response.transaction().effects().status()
            );
        }
        response
            .transaction()
            .checkpoint_opt()
            .ok_or_else(|| anyhow::anyhow!("confirm_deposit response missing checkpoint"))
    }

    pub async fn build_delete_expired_deposit_requests(
        &mut self,
        expired_requests: &[DepositRequest],
    ) -> anyhow::Result<TransactionBuilder> {
        // Build a PTB that calls delete_expired_deposit for each expired request
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let clock_arg = builder.object(clock_input());

        // Add a move call for each expired deposit request
        for deposit_request in expired_requests {
            let request_id_arg = builder.pure(&deposit_request.id);

            builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("deposit"),
                    Identifier::from_static("delete_expired_deposit"),
                ),
                vec![hashi_arg, request_id_arg, clock_arg],
            );
        }

        Ok(builder)
    }

    /// Execute a batch deletion of expired deposit requests.
    ///
    /// This builds and executes a PTB that calls `deposit::delete_expired_deposit`
    /// for each expired request in the batch.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(expired_count = expired_requests.len()),
    )]
    pub async fn execute_delete_expired_deposit_requests(
        &mut self,
        expired_requests: &[DepositRequest],
    ) -> anyhow::Result<()> {
        let builder = self
            .build_delete_expired_deposit_requests(expired_requests)
            .await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!("Transaction failed to delete expired deposit requests");
        }
        Ok(())
    }

    pub async fn build_create_deposit_request(
        &mut self,
        txid: Address,
        vout: u32,
        amount_sats: u64,
        derivation_path: Option<Address>,
    ) -> anyhow::Result<TransactionBuilder> {
        let hashi_initial_shared_version = self.hashi_initial_shared_version().await?;
        let builder = crate::sui_tx_executor::build_create_deposit_request(
            self.hashi_ids,
            hashi_initial_shared_version,
            self.active_call_package_id(),
            txid,
            vout,
            amount_sats,
            derivation_path,
        );

        Ok(builder)
    }

    /// Execute a deposit request transaction.
    ///
    /// Creates a deposit request on-chain by:
    /// 1. Creating a UTXO object (txid, vout, amount, derivation_path)
    /// 2. Splitting SUI for the deposit fee
    /// 3. Calling deposit(hashi, utxo, fee, clock) which creates the DepositRequest on-chain
    ///
    /// Returns the deposit request ID on success.
    ///
    /// Note: The `txid` parameter should be the Bitcoin transaction ID converted to a Sui Address
    /// (i.e., the 32-byte txid interpreted as a Sui address).
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(bitcoin_txid = %txid, vout, amount = amount_sats),
    )]
    pub async fn execute_create_deposit_request(
        &mut self,
        txid: Address,
        vout: u32,
        amount_sats: u64,
        derivation_path: Option<Address>,
    ) -> anyhow::Result<Address> {
        let builder = self
            .build_create_deposit_request(txid, vout, amount_sats, derivation_path)
            .await?;
        let response = self.execute(builder).await?;

        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Deposit request transaction failed: {:?}",
                response.transaction().effects().status()
            );
        }

        deposit_request_id_from_response(&response)
    }

    pub async fn build_create_deposit_requests_batch(
        &mut self,
        txid: Address,
        utxos: &[(u32, u64)],
        derivation_path: Option<Address>,
    ) -> anyhow::Result<TransactionBuilder> {
        anyhow::ensure!(!utxos.is_empty(), "No UTXOs to deposit");

        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let clock_arg = builder.object(clock_input());

        for &(vout, amount_sats) in utxos {
            let txid_arg = builder.pure(&txid);
            let vout_arg = builder.pure(&vout);
            let amount_arg = builder.pure(&amount_sats);
            let derivation_path_arg = builder.pure(&derivation_path);

            // 1. Create UtxoId
            let utxo_id_arg = builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("utxo"),
                    Identifier::from_static("utxo_id"),
                ),
                vec![txid_arg, vout_arg],
            );

            // 2. Create Utxo
            let utxo_arg = builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("utxo"),
                    Identifier::from_static("utxo"),
                ),
                vec![utxo_id_arg, amount_arg, derivation_path_arg],
            );

            // 3. Call deposit(hashi, utxo, clock)
            builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("deposit"),
                    Identifier::from_static("deposit"),
                ),
                vec![hashi_arg, utxo_arg, clock_arg],
            );
        }

        Ok(builder)
    }

    /// Execute a batch deposit request transaction.
    ///
    /// Creates multiple deposit requests on-chain in a single PTB by repeating
    /// the deposit sequence for each UTXO output:
    /// 1. Creating a UTXO object (txid, vout, amount, derivation_path)
    /// 2. Calling deposit(hashi, utxo, clock) which creates the DepositRequest on-chain
    ///
    /// Returns the deposit request IDs on success.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(bitcoin_txid = %txid, utxo_count = utxos.len()),
    )]
    pub async fn execute_create_deposit_requests_batch(
        &mut self,
        txid: Address,
        utxos: &[(u32, u64)],
        derivation_path: Option<Address>,
    ) -> anyhow::Result<Vec<Address>> {
        let builder = self
            .build_create_deposit_requests_batch(txid, utxos, derivation_path)
            .await?;
        let response = self.execute(builder).await?;

        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Batch deposit request transaction failed: {:?}",
                response.transaction().effects().status()
            );
        }

        // Parse events to extract all deposit request IDs
        let events = response.transaction().events();
        let mut request_ids = Vec::new();
        for event in events.events() {
            let event_type = event.contents().name();
            if event_type.contains("DepositRequested") {
                let event_data = DepositRequested::from_bcs(event.contents().value())?;
                request_ids.push(event_data.request_id);
            }
        }

        anyhow::ensure!(
            request_ids.len() == utxos.len(),
            "Expected {} DepositRequesteds but found {}",
            utxos.len(),
            request_ids.len(),
        );

        Ok(request_ids)
    }

    pub async fn build_create_deposit_requests_multi(
        &mut self,
        deposits: &[(Address, u32, u64)],
        derivation_path: Option<Address>,
    ) -> anyhow::Result<TransactionBuilder> {
        anyhow::ensure!(!deposits.is_empty(), "No deposits to create");

        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let clock_arg = builder.object(clock_input());

        for &(txid, vout, amount_sats) in deposits {
            let txid_arg = builder.pure(&txid);
            let vout_arg = builder.pure(&vout);
            let amount_arg = builder.pure(&amount_sats);
            let derivation_path_arg = builder.pure(&derivation_path);

            let utxo_id_arg = builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("utxo"),
                    Identifier::from_static("utxo_id"),
                ),
                vec![txid_arg, vout_arg],
            );

            let utxo_arg = builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("utxo"),
                    Identifier::from_static("utxo"),
                ),
                vec![utxo_id_arg, amount_arg, derivation_path_arg],
            );

            builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("deposit"),
                    Identifier::from_static("deposit"),
                ),
                vec![hashi_arg, utxo_arg, clock_arg],
            );
        }

        Ok(builder)
    }

    /// Execute a batch deposit request transaction from multiple Bitcoin txids.
    ///
    /// Each entry is `(txid, vout, amount)`. All deposits share the same
    /// optional `derivation_path`. This packs multiple deposits into a single
    /// PTB, reducing round-trips compared to individual calls.
    ///
    /// Callers must ensure the batch size stays within the PTB command limit
    /// (roughly 300 deposits per PTB due to the 1024-command cap).
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(deposit_count = deposits.len()),
    )]
    pub async fn execute_create_deposit_requests_multi(
        &mut self,
        deposits: &[(Address, u32, u64)],
        derivation_path: Option<Address>,
    ) -> anyhow::Result<Vec<Address>> {
        let builder = self
            .build_create_deposit_requests_multi(deposits, derivation_path)
            .await?;
        let response = self.execute(builder).await?;

        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Multi-txid batch deposit failed: {:?}",
                response.transaction().effects().status()
            );
        }

        let events = response.transaction().events();
        let mut request_ids = Vec::new();
        for event in events.events() {
            if event.contents().name().contains("DepositRequested") {
                let event_data = DepositRequested::from_bcs(event.contents().value())?;
                request_ids.push(event_data.request_id);
            }
        }

        anyhow::ensure!(
            request_ids.len() == deposits.len(),
            "Expected {} DepositRequesteds but found {}",
            deposits.len(),
            request_ids.len(),
        );

        Ok(request_ids)
    }

    /// Execute a withdrawal request transaction.
    ///
    /// Creates a withdrawal request on-chain by:
    /// 1. Reserving a `Balance<BTC>` with [`reserve_balance`]
    /// 2. Calling `withdraw::request_withdrawal`
    ///
    /// Returns the withdrawal request ID on success.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(amount = withdrawal_amount_sats, request_id = tracing::field::Empty),
    )]
    pub async fn execute_create_withdrawal_request(
        &mut self,
        withdrawal_amount_sats: u64,
        destination_bytes: Vec<u8>,
    ) -> anyhow::Result<Address> {
        let sender = self.sender();
        let hashi_initial_shared_version = self.hashi_initial_shared_version().await?;
        let call_package = self.active_call_package_id();
        let builder = build_create_withdrawal_request(
            &mut self.client,
            sender,
            self.hashi_ids,
            hashi_initial_shared_version,
            call_package,
            withdrawal_amount_sats,
            destination_bytes,
        )
        .await?;

        let response = self.execute(builder).await?;

        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Withdrawal request transaction failed: {:?}",
                response.transaction().effects().status()
            );
        }

        let request_id = withdrawal_request_id_from_response(&response)?;
        tracing::Span::current().record("request_id", tracing::field::display(&request_id));
        Ok(request_id)
    }

    /// Batched analogue of [`Self::execute_create_withdrawal_request`]: packs
    /// `count` identical requests into a single PTB.
    #[tracing::instrument(level = "info", skip_all, fields(count = count))]
    pub async fn execute_create_withdrawal_requests_batch(
        &mut self,
        withdrawal_amount_sats: u64,
        destination_bytes: Vec<u8>,
        count: usize,
    ) -> anyhow::Result<Vec<Address>> {
        anyhow::ensure!(count > 0, "count must be greater than zero");
        let total_sats = withdrawal_amount_sats as u128 * count as u128;
        anyhow::ensure!(
            total_sats <= u64::MAX as u128,
            "withdrawal batch total overflows u64"
        );
        let total_sats = total_sats as u64;

        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let clock_arg = builder.object(clock_input());

        let btc_type = btc_type(self.hashi_ids.package_id);

        // One reservation for the whole batch (Sui caps balance withdrawals at
        // 10 per tx), split into a Balance<BTC> per request.
        let sender = self.sender();
        let reserved = reserve_balance(
            &mut builder,
            &mut self.client,
            sender,
            btc_type.clone(),
            total_sats,
        )
        .await?;
        let amount_arg = builder.pure(&withdrawal_amount_sats);
        let destination_arg = builder.pure(&destination_bytes);

        for i in 0..count {
            // Last request takes the remainder, leaving no zero balance behind.
            let btc_arg = if i + 1 < count {
                builder.move_call(
                    Function::new(
                        Address::TWO,
                        Identifier::from_static("balance"),
                        Identifier::from_static("split"),
                    )
                    .with_type_args(vec![btc_type.clone().into()]),
                    vec![reserved, amount_arg],
                )
            } else {
                reserved
            };

            builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("withdraw"),
                    Identifier::from_static("request_withdrawal"),
                ),
                vec![hashi_arg, clock_arg, btc_arg, destination_arg],
            );
        }

        let response = self.execute(builder).await?;

        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "Batch withdrawal request transaction failed: {:?}",
                response.transaction().effects().status()
            );
        }

        let mut request_ids = Vec::with_capacity(count);
        for event in response.transaction().events().events() {
            if event.contents().name().contains("WithdrawalRequested") {
                let event_data = WithdrawalRequested::from_bcs(event.contents().value())?;
                request_ids.push(event_data.request_id);
            }
        }

        anyhow::ensure!(
            request_ids.len() == count,
            "Expected {} WithdrawalRequesteds but found {}",
            count,
            request_ids.len(),
        );

        Ok(request_ids)
    }

    /// The package id governance, certificate and validator calls target: the
    /// active on-chain package when an [`OnchainState`] is attached, otherwise
    /// the original publish id. Withdrawal-archival entries resolve through
    /// [`Self::withdrawal_version_package`] instead, which refuses to fall
    /// back. Only the target varies by version; no call shapes its argument
    /// list by package version.
    pub fn active_call_package_id(&self) -> Address {
        self.onchain_state
            .as_ref()
            .and_then(OnchainState::active_package)
            .map_or(self.hashi_ids.package_id, |(id, _version)| id)
    }

    pub async fn build_start_reconfig(&mut self) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let hashi_arg = builder.object(self.hashi_input().await?);
        let sui_system_arg = builder.object(system_state_input());
        builder.move_call(
            Function::new(
                self.active_call_package_id(),
                Identifier::from_static("reconfig"),
                Identifier::from_static("start_reconfig"),
            ),
            vec![hashi_arg, sui_system_arg],
        );
        Ok(builder)
    }

    #[tracing::instrument(level = "info", skip_all)]
    pub async fn execute_start_reconfig(&mut self) -> anyhow::Result<()> {
        let builder = self.build_start_reconfig().await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "start_reconfig transaction failed: {:?}",
                response.transaction().effects().status()
            );
        }
        Ok(())
    }

    pub async fn build_abort_reconfig(&mut self, epoch: u64) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let hashi_arg = builder.object(self.hashi_input().await?);
        let epoch_arg = builder.pure(&epoch);
        builder.move_call(
            Function::new(
                self.active_call_package_id(),
                Identifier::from_static("reconfig"),
                Identifier::from_static("abort_reconfig"),
            ),
            vec![hashi_arg, epoch_arg],
        );
        Ok(builder)
    }

    /// Tear down a reconfiguration that has overrun its Sui epoch
    /// (`reconfig::abort_reconfig`). Permissionless on chain; `epoch` names
    /// the pending target so a stale submission cannot abort a newer one.
    /// A failed status surfaces as `TransactionExecutionError` so the
    /// caller can tell a lost abort race from a real failure.
    #[tracing::instrument(level = "info", skip_all, fields(epoch))]
    pub async fn execute_abort_reconfig(&mut self, epoch: u64) -> anyhow::Result<()> {
        let builder = self.build_abort_reconfig(epoch).await?;
        let response = self.execute(builder).await?;
        let status = response.transaction().effects().status();
        if !status.success() {
            return Err(TransactionExecutionError {
                function: "abort_reconfig",
                status: status.clone(),
            }
            .into());
        }
        Ok(())
    }

    pub async fn build_end_reconfig(
        &mut self,
        mpc_public_key: &[u8],
        mpc_cert: &CommitteeSignature,
        committee_handoff_cert: Option<&CommitteeSignature>,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();
        let hashi_arg = builder.object(self.hashi_input().await?);
        // The handoff declares its target so a stale submission fails with a
        // named reconfig abort the classifier understands rather than a bare
        // signature failure (the signed message binds the target already).
        // The completion certificate is signed by the incoming committee, so
        // its epoch is that target; reading it from there keeps the two calls
        // in this PTB bound to the same epoch by construction.
        let committee_handoff = committee_handoff_cert.map(|cert| HandoffCallArgs {
            epoch: builder.pure(&mpc_cert.epoch()),
            cert: build_committee_signature_arg(&mut builder, package_id, cert),
        });
        let mpc_public_key_arg = builder.pure(&mpc_public_key.to_vec());
        let mpc_cert_arg = build_committee_signature_arg(&mut builder, package_id, mpc_cert);
        add_end_reconfig_calls(
            &mut builder,
            package_id,
            hashi_arg,
            committee_handoff,
            mpc_public_key_arg,
            mpc_cert_arg,
        );
        Ok(builder)
    }

    /// Submit the outgoing committee handoff and activate its successor in one
    /// PTB, so the handoff certificate is never committed before activation.
    #[tracing::instrument(level = "info", skip_all)]
    pub async fn execute_end_reconfig(
        &mut self,
        mpc_public_key: &[u8],
        mpc_cert: &CommitteeSignature,
        committee_handoff_cert: Option<&CommitteeSignature>,
    ) -> anyhow::Result<()> {
        let builder = self
            .build_end_reconfig(mpc_public_key, mpc_cert, committee_handoff_cert)
            .await?;
        let response = self.execute(builder).await?;
        let status = response.transaction().effects().status();
        if !status.success() {
            return Err(TransactionExecutionError {
                function: "end_reconfig",
                status: status.clone(),
            }
            .into());
        }
        Ok(())
    }

    pub async fn build_reallocate_presigs(
        &mut self,
        withdrawal_id: &Address,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let hashi_arg = builder.object(self.hashi_input().await?);
        let withdrawal_id_arg = builder.pure(withdrawal_id);
        let random_arg = builder.object(self.random_input().await?);
        builder.move_call(
            Function::new(
                self.active_call_package_id(),
                Identifier::from_static("withdraw"),
                Identifier::from_static("reallocate_presigs"),
            ),
            vec![hashi_arg, withdrawal_id_arg, random_arg],
        );
        Ok(builder)
    }

    /// Reassign presig indices for a withdrawal transaction from a previous epoch.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(withdrawal_txn_id = %withdrawal_id),
    )]
    /// Execute `withdraw::reallocate_presigs` to reassign fresh presignatures to
    /// the still-pending inputs of a withdrawal whose signing batch is from a
    /// previous epoch. No committee cert (matches the contract: it only reassigns
    /// nonce material and is bounded once-per-withdrawal-per-epoch on chain).
    pub async fn execute_reallocate_presigs(
        &mut self,
        withdrawal_id: &Address,
    ) -> anyhow::Result<()> {
        let builder = self.build_reallocate_presigs(withdrawal_id).await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "reallocate_presigs transaction failed: {:?}",
                response.transaction().effects().status()
            );
        }
        Ok(())
    }

    #[tracing::instrument(level = "info", skip_all)]
    pub async fn execute_register_or_update_validator(
        &mut self,
        config: &Config,
        operator_address: Option<Address>,
        next_epoch_encryption_public_key: Option<&EncryptionPublicKey>,
        next_epoch_signing_key: Option<&Bls12381PrivateKey>,
        allow_first_registration: bool,
    ) -> anyhow::Result<Option<u64>> {
        let sender = self.signer.verifying_key().derive_address();
        let call_package = self.active_call_package_id();
        let checkpoint_epoch = self.checkpoint_epoch();
        let metrics = self.metrics();
        let verified_epochs = self.verified_epochs().cloned();
        let transaction = build_validator_tx(
            &mut self.client,
            &self.hashi_ids,
            call_package,
            config,
            operator_address,
            Some(sender),
            next_epoch_encryption_public_key,
            next_epoch_signing_key,
            allow_first_registration,
            self.caller,
            checkpoint_epoch,
            metrics.as_deref(),
            verified_epochs.as_ref(),
        )
        .await
        .inspect_err(|e| self.request_sweep_on_coin_payment(e))
        .map_err(TxFailure::NotSubmitted)?;

        let Some(transaction) = transaction else {
            return Ok(None);
        };

        let signature = self.signer.sign_transaction(&transaction)?;
        let response = self
            .client
            .execute_transaction_and_wait_for_checkpoint(
                ExecuteTransactionRequest::new(transaction.into())
                    .with_signatures(vec![signature.into()])
                    .with_read_mask(FieldMask::from_str("*")),
                self.timeout,
            )
            .await?
            .into_inner();

        let status = response.transaction().effects().status();
        if !status.success() {
            return Err(TransactionExecutionError {
                function: "register_validator",
                status: status.clone(),
            }
            .into());
        }
        let checkpoint = response
            .transaction()
            .checkpoint_opt()
            .ok_or_else(|| anyhow::anyhow!("register_validator response missing checkpoint"))?;
        Ok(Some(checkpoint))
    }

    pub async fn build_submit_certificate(
        &mut self,
        cert: &CertificateV1,
    ) -> anyhow::Result<TransactionBuilder> {
        let (inner_cert, function_name, batch_index) = match cert {
            CertificateV1::Dkg(c) => (c, "submit_dkg_cert", None),
            CertificateV1::Rotation(c) => (c, "submit_rotation_cert", None),
            CertificateV1::NonceGeneration {
                batch_index, cert, ..
            } => (cert, "submit_nonce_cert", Some(*batch_index)),
        };
        tracing::Span::current().record("cert_kind", function_name);

        let message = inner_cert.message();
        let dealer = message.dealer_address;
        let message_hash = message.messages_hash.inner().to_vec();
        let epoch = inner_cert.epoch();
        let committee_sig = inner_cert.committee_signature();

        let mut builder = TransactionBuilder::new();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let epoch_arg = builder.pure(&epoch);
        let mut args = vec![hashi_arg, epoch_arg];
        if let Some(bi) = batch_index {
            args.push(builder.pure(&bi));
        }
        let dealer_arg = builder.pure(&dealer);
        let message_hash_arg = builder.pure(&message_hash);
        let package_id = self.active_call_package_id();
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, committee_sig);
        let clock_arg = builder.object(clock_input());
        args.extend([dealer_arg, message_hash_arg, cert_arg, clock_arg]);
        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("cert_submission"),
                Identifier::new(function_name).expect("valid identifier"),
            ),
            args,
        );

        Ok(builder)
    }

    /// Execute a certificate submission transaction.
    ///
    /// This submits a DKG, rotation, or nonce generation certificate to the on-chain
    /// certificate store. The certificate contains the dealer's message hash and
    /// committee signature. Every submit entry takes the Sui `Clock` and stamps
    /// the submission with chain time, so the argument is unconditional.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(cert_kind = tracing::field::Empty),
    )]
    pub async fn execute_submit_certificate(
        &mut self,
        cert: &CertificateV1,
    ) -> Result<bool, SubmitCertError> {
        let builder = self
            .build_submit_certificate(cert)
            .await
            .map_err(SubmitCertError::NotSubmitted)?;
        let response = self
            .execute(builder)
            .await
            .map_err(SubmitCertError::classify)?;
        let effects = response.transaction().effects();
        let status = effects.status();
        if !status.success() {
            return Err(SubmitCertError::Rejected(Box::new(status.clone())));
        }
        Ok(created_any(effects.changed_objects()))
    }

    pub async fn build_approve_withdrawal_request(
        &mut self,
        request_id: Address,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let request_id_arg = builder.pure(&request_id);
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, cert);
        let clock_arg = builder.object(clock_input());

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("withdraw"),
                Identifier::from_static("approve_request"),
            ),
            vec![hashi_arg, request_id_arg, cert_arg, clock_arg],
        );

        Ok(builder)
    }

    /// Execute `withdraw::approve_request` to approve one withdrawal request
    /// on-chain. One request per transaction (matching `execute_approve_deposit`)
    /// so a duplicate approval aborting on-chain cannot take unrelated
    /// approvals down with it. Returns the checkpoint the transaction landed
    /// in, for the caller's object-mirror wait.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(request_id = %request_id),
    )]
    pub async fn execute_approve_withdrawal_request(
        &mut self,
        request_id: Address,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<u64> {
        let builder = self
            .build_approve_withdrawal_request(request_id, cert)
            .await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "approve_request failed for request {request_id:?}: {:?}",
                response.transaction().effects().status()
            );
        }
        response
            .transaction()
            .checkpoint_opt()
            .ok_or_else(|| anyhow::anyhow!("approve_request response missing checkpoint"))
    }

    pub async fn build_commit_withdrawal_tx(
        &mut self,
        approval: &WithdrawalTxCommitment,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);

        let requests_arg = builder.pure(&approval.request_ids);

        let utxo_id_type = StructTag::new(
            self.hashi_ids.package_id,
            Identifier::from_static("utxo"),
            Identifier::from_static("UtxoId"),
            vec![],
        );
        let utxo_elements: Vec<_> = approval
            .selected_utxos
            .iter()
            .map(|utxo_id| {
                let txid_arg = builder.pure(&utxo_id.txid);
                let vout_arg = builder.pure(&utxo_id.vout);
                builder.move_call(
                    Function::new(
                        package_id,
                        Identifier::from_static("utxo"),
                        Identifier::from_static("utxo_id"),
                    ),
                    vec![txid_arg, vout_arg],
                )
            })
            .collect();
        let selected_utxos_arg =
            build_chunked_move_vec_arg(&mut builder, utxo_elements, utxo_id_type.into());

        let output_utxo_type = StructTag::new(
            self.hashi_ids.package_id,
            Identifier::from_static("withdrawal_queue"),
            Identifier::from_static("OutputUtxo"),
            vec![],
        );
        let output_elements: Vec<_> = approval
            .outputs
            .iter()
            .map(|output| {
                let amount_arg = builder.pure(&output.amount);
                let address_arg = builder.pure(&output.bitcoin_address);
                builder.move_call(
                    Function::new(
                        package_id,
                        Identifier::from_static("withdrawal_queue"),
                        Identifier::from_static("output_utxo"),
                    ),
                    vec![amount_arg, address_arg],
                )
            })
            .collect();
        let outputs_arg =
            build_chunked_move_vec_arg(&mut builder, output_elements, output_utxo_type.into());

        let txid_arg = builder.pure(&approval.txid);
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, cert);

        let clock_arg = builder.object(clock_input());
        let random_arg = builder.object(self.random_input().await?);

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("withdraw"),
                Identifier::from_static("commit_withdrawal_tx"),
            ),
            vec![
                hashi_arg,
                requests_arg,
                selected_utxos_arg,
                outputs_arg,
                txid_arg,
                cert_arg,
                clock_arg,
                random_arg,
            ],
        );

        Ok(builder)
    }

    /// Execute `withdraw::commit_withdrawal_tx` to commit to a withdrawal on-chain.
    /// - `r: &Random`
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(
            bitcoin_txid = %approval.txid,
            request_count = approval.request_ids.len(),
        ),
    )]
    pub async fn execute_commit_withdrawal_tx(
        &mut self,
        approval: &WithdrawalTxCommitment,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<()> {
        let builder = self.build_commit_withdrawal_tx(approval, cert).await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "commit_withdrawal_tx failed: {:?}",
                response.transaction().effects().status()
            );
        }
        Ok(())
    }

    pub async fn build_submit_presig_dealer_set(
        &mut self,
        message: &PresigDealerSetMessage,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();
        let hashi_arg = builder.object(self.hashi_input().await?);
        let batch_index_arg = builder.pure(&message.batch_index);
        let digest_arg = builder.pure(&message.dealer_set_digest);
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, cert);
        let random_arg = builder.object(self.random_input().await?);
        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("cert_submission"),
                Identifier::from_static("submit_presig_dealer_set"),
            ),
            vec![hashi_arg, batch_index_arg, digest_arg, cert_arg, random_arg],
        );
        Ok(builder)
    }

    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(epoch = message.epoch, batch_index = message.batch_index),
    )]
    pub async fn execute_submit_presig_dealer_set(
        &mut self,
        message: &PresigDealerSetMessage,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<()> {
        let builder = self.build_submit_presig_dealer_set(message, cert).await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "submit_presig_dealer_set failed: {:?}",
                response.transaction().effects().status()
            );
        }
        Ok(())
    }

    pub async fn build_commit_input_signatures(
        &mut self,
        withdrawal_id: &Address,
        indices: &[u64],
        signatures: &[Vec<u8>],
        cert: &CommitteeSignature,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let withdrawal_id_arg = builder.pure(withdrawal_id);
        let indices_vec = indices.to_vec();
        let indices_arg = builder.pure(&indices_vec);
        let signatures_arg = build_chunked_vec_vec_u8_arg(&mut builder, signatures);
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, cert);

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("withdraw"),
                Identifier::from_static("commit_input_signatures"),
            ),
            vec![
                hashi_arg,
                withdrawal_id_arg,
                indices_arg,
                signatures_arg,
                cert_arg,
            ],
        );

        Ok(builder)
    }

    /// Execute `withdraw::commit_input_signatures` to durably record one chunk of
    /// out-of-order per-input MPC signatures on-chain. Cert is over
    /// `MpcInputSignaturesMessage { withdrawal_id, indices, signatures }`.
    ///
    /// Sui limits each pure argument to 16 KiB; the `Vec<Vec<u8>>` of signatures
    /// is split into chunks that each fit the pure-arg budget and stitched back
    /// via `0x1::vector::append` in the PTB.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(withdrawal_txn_id = %withdrawal_id, chunk_size = indices.len()),
    )]
    pub async fn execute_commit_input_signatures(
        &mut self,
        withdrawal_id: &Address,
        indices: &[u64],
        signatures: &[Vec<u8>],
        cert: &CommitteeSignature,
    ) -> anyhow::Result<u64> {
        let builder = self
            .build_commit_input_signatures(withdrawal_id, indices, signatures, cert)
            .await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "commit_input_signatures failed: {:?}",
                response.transaction().effects().status()
            );
        }
        let checkpoint = response.transaction().checkpoint_opt().ok_or_else(|| {
            anyhow::anyhow!("commit_input_signatures response missing checkpoint")
        })?;
        Ok(checkpoint)
    }

    pub async fn build_finalize_withdrawal(
        &mut self,
        withdrawal_id: &Address,
        guardian_signatures: &[Vec<u8>],
        cert: &CommitteeSignature,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let withdrawal_id_arg = builder.pure(withdrawal_id);
        let guardian_signatures_arg =
            build_chunked_vec_vec_u8_arg(&mut builder, guardian_signatures);
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, cert);
        let clock_arg = builder.object(clock_input());

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("withdraw"),
                Identifier::from_static("finalize_withdrawal"),
            ),
            vec![
                hashi_arg,
                withdrawal_id_arg,
                guardian_signatures_arg,
                cert_arg,
                clock_arg,
            ],
        );

        Ok(builder)
    }

    /// Execute `withdraw::finalize_withdrawal` to attach the one-shot guardian
    /// signatures and flip the broadcast gate once every input is MPC-signed.
    /// Cert is over `WithdrawalSignedMessage { withdrawal_id, signatures (read
    /// from the batch on-chain), guardian_signatures }`.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(withdrawal_txn_id = %withdrawal_id),
    )]
    pub async fn execute_finalize_withdrawal(
        &mut self,
        withdrawal_id: &Address,
        guardian_signatures: &[Vec<u8>],
        cert: &CommitteeSignature,
    ) -> anyhow::Result<u64> {
        let builder = self
            .build_finalize_withdrawal(withdrawal_id, guardian_signatures, cert)
            .await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "finalize_withdrawal failed: {:?}",
                response.transaction().effects().status()
            );
        }
        let checkpoint = response
            .transaction()
            .checkpoint_opt()
            .ok_or_else(|| anyhow::anyhow!("finalize_withdrawal response missing checkpoint"))?;
        Ok(checkpoint)
    }

    pub async fn build_cancel_withdrawal(
        &mut self,
        withdrawal_id: &Address,
    ) -> anyhow::Result<TransactionBuilder> {
        let hashi_initial_shared_version = self.hashi_initial_shared_version().await?;
        let builder = build_cancel_withdrawal(
            self.hashi_ids,
            hashi_initial_shared_version,
            self.active_call_package_id(),
            withdrawal_id,
            self.sender(),
        );

        Ok(builder)
    }

    /// Execute `withdraw::cancel_withdrawal` to cancel a pending withdrawal request.
    ///
    /// The Move function returns a `Balance<BTC>` which is sent back to the
    /// sender's address balance.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(request_id = %withdrawal_id),
    )]
    pub async fn execute_cancel_withdrawal(
        &mut self,
        withdrawal_id: &Address,
    ) -> anyhow::Result<()> {
        let builder = self.build_cancel_withdrawal(withdrawal_id).await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "cancel_withdrawal failed: {:?}",
                response.transaction().effects().status()
            );
        }
        Ok(())
    }

    pub async fn build_confirm_withdrawal(
        &mut self,
        withdrawal_id: &Address,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();

        let hashi_arg = builder.object(self.hashi_input().await?);
        let withdrawal_id_arg = builder.pure(withdrawal_id);
        let cert_arg = build_committee_signature_arg(&mut builder, package_id, cert);
        let clock_arg = builder.object(clock_input());

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("withdraw"),
                Identifier::from_static("confirm_withdrawal"),
            ),
            vec![hashi_arg, withdrawal_id_arg, cert_arg, clock_arg],
        );

        Ok(builder)
    }

    /// Execute `withdraw::confirm_withdrawal` to finalize a withdrawal on-chain.
    ///
    /// The Move function expects:
    /// - `hashi: &mut Hashi`
    /// - `withdrawal_id: address`
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(withdrawal_txn_id = %withdrawal_id),
    )]
    /// Returns the checkpoint the confirm transaction landed in, so the
    /// caller can wait for the object mirror to reflect the spent-UTXO
    /// markings before deciding on a cleanup.
    pub async fn execute_confirm_withdrawal(
        &mut self,
        withdrawal_id: &Address,
        cert: &CommitteeSignature,
    ) -> anyhow::Result<u64> {
        let builder = self.build_confirm_withdrawal(withdrawal_id, cert).await?;
        let response = self.execute(builder).await?;
        if !response.transaction().effects().status().success() {
            anyhow::bail!(
                "confirm_withdrawal failed: {:?}",
                response.transaction().effects().status()
            );
        }
        let checkpoint = response
            .transaction()
            .checkpoint_opt()
            .ok_or_else(|| anyhow::anyhow!("confirm_withdrawal response missing checkpoint"))?;
        Ok(checkpoint)
    }

    /// Execute `withdraw::cleanup_spent_utxos` to finalize spent-UTXO
    /// bookkeeping after a withdrawal has been confirmed.
    ///
    /// Large input sets are chunked across multiple transactions to stay
    /// under the Sui object limit.
    #[tracing::instrument(
        level = "info",
        skip_all,
        fields(utxo_count = utxo_ids.len()),
    )]
    /// Returns the highest checkpoint the cleanup transactions landed in,
    /// so the caller can floor subsequent freshness checks past them.
    pub async fn execute_cleanup_spent_utxos(
        &mut self,
        utxo_ids: &[UtxoId],
    ) -> anyhow::Result<u64> {
        const MAX_PER_TX: usize = 400;

        let mut max_checkpoint = 0;
        for chunk in utxo_ids.chunks(MAX_PER_TX) {
            let builder = self.build_cleanup_spent_utxos(chunk).await?;
            let response = self.execute(builder).await?;
            if !response.transaction().effects().status().success() {
                anyhow::bail!(
                    "cleanup_spent_utxos failed: {:?}",
                    response.transaction().effects().status()
                );
            }
            let checkpoint = response.transaction().checkpoint_opt().ok_or_else(|| {
                anyhow::anyhow!("cleanup_spent_utxos response missing checkpoint")
            })?;
            max_checkpoint = max_checkpoint.max(checkpoint);
        }
        Ok(max_checkpoint)
    }

    pub async fn build_cleanup_spent_utxos(
        &mut self,
        chunk: &[UtxoId],
    ) -> anyhow::Result<TransactionBuilder> {
        let mut builder = TransactionBuilder::new();
        let package_id = self.active_call_package_id();
        let hashi_arg = builder.object(self.hashi_input().await?);

        // Build the vector<UtxoId> argument
        let utxo_id_type = StructTag::new(
            self.hashi_ids.package_id,
            Identifier::from_static("utxo"),
            Identifier::from_static("UtxoId"),
            vec![],
        );
        let utxo_elements: Vec<_> = chunk
            .iter()
            .map(|id| {
                let txid_arg = builder.pure(&id.txid);
                let vout_arg = builder.pure(&id.vout);
                builder.move_call(
                    Function::new(
                        package_id,
                        Identifier::from_static("utxo"),
                        Identifier::from_static("utxo_id"),
                    ),
                    vec![txid_arg, vout_arg],
                )
            })
            .collect();
        let utxo_ids_arg =
            build_chunked_move_vec_arg(&mut builder, utxo_elements, utxo_id_type.into());

        builder.move_call(
            Function::new(
                package_id,
                Identifier::from_static("withdraw"),
                Identifier::from_static("cleanup_spent_utxos"),
            ),
            vec![hashi_arg, utxo_ids_arg],
        );

        Ok(builder)
    }

    /// Package id the withdrawal GC entries route through: the active
    /// package. Errors when no version has resolved yet, so callers fail
    /// loudly instead of targeting a fallback package.
    pub fn withdrawal_version_package(&self) -> anyhow::Result<Address> {
        let onchain_state = self
            .onchain_state
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("executor has no onchain state to resolve versions"))?;
        onchain_state
            .active_package()
            .map(|(id, _)| id)
            .ok_or_else(|| anyhow::anyhow!("no active package version resolved"))
    }

    /// Archive the given confirmed withdrawal txns, packed into a plan of
    /// GC transactions that each stay inside the runtime-object budget.
    /// Victims that fit a single transaction go through the atomic
    /// `archive_confirmed_withdrawals` entry; oversized ones (request cost
    /// beyond one transaction) archive through `archive_withdrawal_requests`
    /// chunks followed by `finish_archive_withdrawal_txns`. Returns the max
    /// landed checkpoint.
    ///
    /// The caller gates on the withdrawal-effective version, and the target
    /// resolves through it.
    pub(crate) async fn execute_archive_confirmed_withdrawals(
        &mut self,
        victims: &[ArchiveVictim],
    ) -> anyhow::Result<u64> {
        let mut max_checkpoint = 0;
        for (builder, function) in self.build_archive_confirmed_withdrawals(victims).await? {
            let response = self.execute(builder).await?;
            if !response.transaction().effects().status().success() {
                anyhow::bail!(
                    "{function} failed: {:?}",
                    response.transaction().effects().status()
                );
            }
            let checkpoint = response
                .transaction()
                .checkpoint_opt()
                .ok_or_else(|| anyhow::anyhow!("{function} response missing checkpoint"))?;
            max_checkpoint = max_checkpoint.max(checkpoint);
        }
        Ok(max_checkpoint)
    }

    pub async fn build_archive_confirmed_withdrawals(
        &mut self,
        victims: &[ArchiveVictim],
    ) -> anyhow::Result<Vec<(TransactionBuilder, &'static str)>> {
        let package_id = self.withdrawal_version_package()?;
        let mut calls = Vec::new();
        for call in plan_archive_calls(victims) {
            let mut builder = TransactionBuilder::new();
            let hashi_arg = builder.object(self.hashi_input().await?);
            let (function, args) = match &call {
                ArchiveCall::Atomic(txn_ids) => {
                    let ids_arg = builder.pure(txn_ids);
                    ("archive_confirmed_withdrawals", vec![hashi_arg, ids_arg])
                }
                ArchiveCall::Requests {
                    txn_id,
                    request_ids,
                } => {
                    let txn_arg = builder.pure(txn_id);
                    let ids_arg = builder.pure(request_ids);
                    (
                        "archive_withdrawal_requests",
                        vec![hashi_arg, txn_arg, ids_arg],
                    )
                }
                ArchiveCall::Finish(txn_ids) => {
                    let ids_arg = builder.pure(txn_ids);
                    ("finish_archive_withdrawal_txns", vec![hashi_arg, ids_arg])
                }
            };
            builder.move_call(
                Function::new(
                    package_id,
                    Identifier::from_static("withdraw"),
                    Identifier::new(function)?,
                ),
                args,
            );
            calls.push((builder, function));
        }
        Ok(calls)
    }

    pub async fn execute_destroy_tob_certs(
        &mut self,
        targets: &[onchain::TobPruneTarget],
    ) -> anyhow::Result<Vec<onchain::TobPruneTarget>> {
        let call_package_id = self.active_call_package_id();
        let hashi_initial_shared_version = self.hashi_initial_shared_version().await?;
        let mut queue: std::collections::VecDeque<&[onchain::TobPruneTarget]> =
            targets.chunks(Self::TOB_DESTROYS_PER_TX).collect();
        let mut skipped = Vec::new();
        let mut last_refusal = None;
        let mut result = Ok(());
        while let Some(chunk) = queue.pop_front() {
            match self
                .destroy_tob_chunk(chunk, call_package_id, hashi_initial_shared_version)
                .await
            {
                Ok(()) => {}
                Err(e) if chunk.len() > 1 && is_execution_failure(&e) => {
                    let mid = chunk.len() / 2;
                    tracing::debug!(
                        chunk_len = chunk.len(),
                        "destroy TOB certs chunk failed to execute; splitting and retrying: {e:#}"
                    );
                    queue.push_front(&chunk[mid..]);
                    queue.push_front(&chunk[..mid]);
                }
                Err(e) if is_tob_bucket_abort(&e) => {
                    skipped.extend_from_slice(chunk);
                    last_refusal = Some(e);
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        if let Some(e) = last_refusal {
            tracing::warn!(
                ?skipped,
                "Move refused to destroy {} TOB cert target(s), skipping them; last refusal: {e:#}",
                skipped.len()
            );
        }
        result.map(|()| skipped)
    }

    /// Initial destroy-calls-per-transaction for [`Self::execute_destroy_tob_certs`].
    /// 10 full ~80-id buckets is ~800 deleted ids against the 2048 cap;
    /// larger committees are absorbed by the adaptive halving.
    const TOB_DESTROYS_PER_TX: usize = 10;

    /// One destroy transaction for `chunk`; see [`Self::execute_destroy_tob_certs`].
    async fn destroy_tob_chunk(
        &mut self,
        chunk: &[onchain::TobPruneTarget],
        call_package_id: Address,
        hashi_initial_shared_version: u64,
    ) -> anyhow::Result<()> {
        let builder =
            self.build_destroy_tob_chunk(chunk, call_package_id, hashi_initial_shared_version);
        let response = self.execute(builder).await?;
        let status = response.transaction().effects().status();
        if !status.success() {
            return Err(TransactionExecutionError {
                function: "destroy_tob_certs",
                status: status.clone(),
            }
            .into());
        }
        Ok(())
    }

    pub fn build_destroy_tob_chunk(
        &self,
        chunk: &[onchain::TobPruneTarget],
        call_package_id: Address,
        hashi_initial_shared_version: u64,
    ) -> TransactionBuilder {
        use crate::onchain::TobPruneTarget;

        let mut builder = TransactionBuilder::new();
        let hashi_arg = builder.object(
            ObjectInput::new(self.hashi_ids.hashi_object_id)
                .with_version(hashi_initial_shared_version)
                .as_shared()
                .with_mutable(true),
        );
        for target in chunk {
            match target {
                TobPruneTarget::KeyGen { epoch } => {
                    let epoch_arg = builder.pure(epoch);
                    builder.move_call(
                        Function::new(
                            call_package_id,
                            Identifier::from_static("cert_submission"),
                            Identifier::from_static("destroy_key_gen_certs"),
                        ),
                        vec![hashi_arg, epoch_arg],
                    );
                }
                TobPruneTarget::NonceBatch { epoch, batch_index } => {
                    let epoch_arg = builder.pure(epoch);
                    let batch_index_arg = builder.pure(batch_index);
                    builder.move_call(
                        Function::new(
                            call_package_id,
                            Identifier::from_static("cert_submission"),
                            Identifier::from_static("destroy_nonce_certs"),
                        ),
                        vec![hashi_arg, epoch_arg, batch_index_arg],
                    );
                }
            }
        }
        builder
    }
}

/// A confirmed withdrawal txn awaiting archival, with its request ids so the
/// planner can price and, when oversized, chunk it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveVictim {
    pub txn_id: Address,
    pub request_ids: Vec<Address>,
}

/// One GC transaction of an archival plan.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ArchiveCall {
    /// Whole txns archived atomically, several per transaction.
    Atomic(Vec<Address>),
    /// One request chunk of an oversized txn.
    Requests {
        txn_id: Address,
        request_ids: Vec<Address>,
    },
    /// Move fully-chunk-archived txns to the cold bag. Emitted after every
    /// chunk of the txns it finishes, so in-order execution completes them.
    Finish(Vec<Address>),
}

/// Pack archival victims into per-transaction calls under the runtime-object
/// budget. Victims whose whole cost fits one transaction greedy-pack into
/// atomic calls; oversized ones split into request chunks plus a batched
/// finish (the `withdrawals.rs` compile-time asserts guarantee every chunk
/// makes progress and a max-size finish walk fits one transaction).
fn plan_archive_calls(victims: &[ArchiveVictim]) -> Vec<ArchiveCall> {
    use crate::withdrawals::WITHDRAWAL_ARCHIVE_FINISH_RUNTIME_OBJECTS_PER_REQUEST;
    use crate::withdrawals::WITHDRAWAL_ARCHIVE_FIXED_RUNTIME_OBJECTS;
    use crate::withdrawals::WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET;
    use crate::withdrawals::WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST;
    use crate::withdrawals::WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN;

    let budget =
        WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET - WITHDRAWAL_ARCHIVE_FIXED_RUNTIME_OBJECTS;
    let requests_per_chunk = (budget - WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN)
        / WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST;

    let mut calls = Vec::new();
    let mut atomic: Vec<Address> = Vec::new();
    let mut atomic_used = 0usize;
    let mut finish: Vec<Address> = Vec::new();
    let mut finish_used = 0usize;
    for victim in victims {
        let cost = WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN
            + WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST * victim.request_ids.len();
        if cost <= budget {
            if atomic_used + cost > budget {
                calls.push(ArchiveCall::Atomic(std::mem::take(&mut atomic)));
                atomic_used = 0;
            }
            atomic.push(victim.txn_id);
            atomic_used += cost;
        } else {
            for chunk in victim.request_ids.chunks(requests_per_chunk) {
                calls.push(ArchiveCall::Requests {
                    txn_id: victim.txn_id,
                    request_ids: chunk.to_vec(),
                });
            }
            let finish_cost = WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_TXN
                + WITHDRAWAL_ARCHIVE_FINISH_RUNTIME_OBJECTS_PER_REQUEST * victim.request_ids.len();
            if finish_used + finish_cost > budget {
                calls.push(ArchiveCall::Finish(std::mem::take(&mut finish)));
                finish_used = 0;
            }
            finish.push(victim.txn_id);
            finish_used += finish_cost;
        }
    }
    if !atomic.is_empty() {
        calls.push(ArchiveCall::Atomic(atomic));
    }
    if !finish.is_empty() {
        calls.push(ArchiveCall::Finish(finish));
    }
    calls
}

#[cfg(test)]
mod archive_planning_tests {
    use super::*;
    use crate::utxo_pool::CoinSelectionParams;

    fn addr(byte: u8) -> Address {
        Address::new([byte; 32])
    }

    fn victim(byte: u8, request_count: usize) -> ArchiveVictim {
        // Planning depends only on counts; the ids themselves are opaque.
        ArchiveVictim {
            txn_id: addr(byte),
            request_ids: (0..request_count).map(|i| addr(i as u8)).collect(),
        }
    }

    #[test]
    fn empty_input_yields_no_calls() {
        assert!(plan_archive_calls(&[]).is_empty());
    }

    #[test]
    fn small_victims_pack_into_one_atomic_call() {
        let victims: Vec<_> = (0..10u8).map(|i| victim(i, 1)).collect();
        let calls = plan_archive_calls(&victims);
        assert_eq!(calls.len(), 1);
        assert!(matches!(&calls[0], ArchiveCall::Atomic(ids) if ids.len() == 10));
    }

    #[test]
    fn atomic_budget_boundary_splits() {
        // Each 100-request victim costs 3 + 300 = 303; the 910-object budget
        // fits three (909) and the fourth spills into a second call.
        let victims: Vec<_> = (0..4u8).map(|i| victim(i, 100)).collect();
        let calls = plan_archive_calls(&victims);
        assert_eq!(calls.len(), 2);
        assert!(matches!(&calls[0], ArchiveCall::Atomic(ids) if ids.len() == 3));
        assert!(matches!(&calls[1], ArchiveCall::Atomic(ids) if ids.len() == 1));
    }

    #[test]
    fn max_size_txn_chunks_then_finishes() {
        // A 447-request txn costs 3 + 1341, beyond one transaction: it must
        // split into request chunks (302 per chunk at 3/request under the
        // 910 budget) followed by one finish.
        let victims = [victim(1, CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS)];
        let calls = plan_archive_calls(&victims);
        assert_eq!(calls.len(), 3);
        let (mut chunked, mut finished) = (0usize, Vec::new());
        for call in &calls {
            match call {
                ArchiveCall::Requests {
                    txn_id,
                    request_ids,
                } => {
                    assert_eq!(*txn_id, addr(1));
                    chunked += request_ids.len();
                }
                ArchiveCall::Finish(ids) => finished = ids.clone(),
                ArchiveCall::Atomic(_) => panic!("oversized victim must not go atomic"),
            }
        }
        assert_eq!(chunked, CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS);
        assert_eq!(finished, vec![addr(1)]);
        // The finish must come after every chunk of the txn it completes.
        assert!(matches!(calls.last(), Some(ArchiveCall::Finish(_))));
    }

    #[test]
    fn two_max_size_victims_finish_in_separate_calls() {
        // Each finish walk costs 3 + 2 * 447 = 897 runtime objects, so two
        // max-size victims must not share one Finish call (1794 would blow
        // the 910-object budget on-chain).
        let victims = [
            victim(1, CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS),
            victim(2, CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS),
        ];
        let calls = plan_archive_calls(&victims);
        let finishes: Vec<_> = calls
            .iter()
            .filter_map(|c| match c {
                ArchiveCall::Finish(ids) => Some(ids.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(finishes, [vec![addr(1)], vec![addr(2)]]);
        // Each finish must come after every chunk of the txn it completes.
        let position = |pred: &dyn Fn(&ArchiveCall) -> bool| {
            calls.iter().rposition(pred).expect("call must be present")
        };
        for byte in [1u8, 2u8] {
            let last_chunk = position(
                &|c| matches!(c, ArchiveCall::Requests { txn_id, .. } if *txn_id == addr(byte)),
            );
            let finish =
                position(&|c| matches!(c, ArchiveCall::Finish(ids) if ids == &vec![addr(byte)]));
            assert!(last_chunk < finish);
        }
    }

    #[test]
    fn mixed_sizes_route_by_cost() {
        let victims = [
            victim(1, 5),
            victim(2, CoinSelectionParams::MAX_WITHDRAWAL_REQUESTS),
            victim(3, 5),
        ];
        let calls = plan_archive_calls(&victims);
        let atomics: Vec<_> = calls
            .iter()
            .filter(|c| matches!(c, ArchiveCall::Atomic(_)))
            .collect();
        assert_eq!(atomics.len(), 1);
        assert!(matches!(atomics[0], ArchiveCall::Atomic(ids) if ids.len() == 2));
        assert!(
            calls
                .iter()
                .any(|c| matches!(c, ArchiveCall::Requests { .. }))
        );
        assert!(matches!(calls.last(), Some(ArchiveCall::Finish(ids)) if ids == &vec![addr(2)]));
    }
}

/// Build the PTB for a single deposit request. Pure (no signer / no network),
/// so it can be signed/executed by [`SuiTxExecutor::execute`] or serialized
/// unsigned via [`finalize`].
pub fn build_create_deposit_request(
    hashi_ids: HashiIds,
    hashi_initial_shared_version: u64,
    call_package: Address,
    txid: Address,
    vout: u32,
    amount_sats: u64,
    derivation_path: Option<Address>,
) -> TransactionBuilder {
    let mut builder = TransactionBuilder::new();

    let hashi_arg = builder.object(ObjectInput::shared(
        hashi_ids.hashi_object_id,
        hashi_initial_shared_version,
        true,
    ));
    let clock_arg = builder.object(clock_input());

    let txid_arg = builder.pure(&txid);
    let vout_arg = builder.pure(&vout);
    let amount_arg = builder.pure(&amount_sats);
    let derivation_path_arg = builder.pure(&derivation_path);

    // utxo::utxo_id(txid, vout)
    let utxo_id_arg = builder.move_call(
        Function::new(
            call_package,
            Identifier::from_static("utxo"),
            Identifier::from_static("utxo_id"),
        ),
        vec![txid_arg, vout_arg],
    );

    // utxo::utxo(utxo_id, amount, derivation_path)
    let utxo_arg = builder.move_call(
        Function::new(
            call_package,
            Identifier::from_static("utxo"),
            Identifier::from_static("utxo"),
        ),
        vec![utxo_id_arg, amount_arg, derivation_path_arg],
    );

    // deposit::deposit(hashi, utxo, clock)
    builder.move_call(
        Function::new(
            call_package,
            Identifier::from_static("deposit"),
            Identifier::from_static("deposit"),
        ),
        vec![hashi_arg, utxo_arg, clock_arg],
    );

    builder
}

/// Extract the deposit request id from a successful deposit transaction.
pub fn deposit_request_id_from_response(
    response: &ExecuteTransactionResponse,
) -> anyhow::Result<Address> {
    for event in response.transaction().events().events() {
        if event.contents().name().contains("DepositRequested") {
            let event_data = DepositRequested::from_bcs(event.contents().value())?;
            return Ok(event_data.request_id);
        }
    }
    anyhow::bail!("DepositRequested not found in transaction events")
}

pub async fn reserve_balance(
    builder: &mut TransactionBuilder,
    client: &mut Client,
    sender: Address,
    coin_type: StructTag,
    amount: u64,
) -> anyhow::Result<sui_transaction_builder::Argument> {
    if amount == 0 {
        return Ok(builder.move_call(
            Function::new(
                Address::TWO,
                Identifier::from_static("balance"),
                Identifier::from_static("zero"),
            )
            .with_type_args(vec![coin_type.into()]),
            vec![],
        ));
    }
    let balance = client
        .state_client()
        .get_balance(
            sui_rpc::proto::sui::rpc::v2::GetBalanceRequest::default()
                .with_owner(sender)
                .with_coin_type(coin_type.clone()),
        )
        .await?
        .into_inner()
        .balance
        .unwrap_or_default();
    anyhow::ensure!(
        balance.balance() >= amount,
        "{sender} holds {} of {coin_type}, less than {amount}",
        balance.balance()
    );
    let mut coins = vec![];
    let mut remaining = amount;
    if balance.address_balance() < amount {
        let request = sui_rpc::proto::sui::rpc::v2::ListOwnedObjectsRequest::default()
            .with_owner(sender)
            .with_object_type(StructTag::coin(coin_type.clone().into()))
            .with_page_size(500u32)
            .with_read_mask(FieldMask::from_paths([
                "object_id",
                "version",
                "digest",
                "balance",
                "owner",
            ]));
        let mut listed = std::pin::pin!(client.list_owned_objects(request));
        while let Some(coin) = listed.try_next().await? {
            let Some(input) = sweep_input(&coin) else {
                continue;
            };
            remaining = remaining.saturating_sub(coin.balance());
            coins.push(input);
            if remaining == 0 && coins.len() >= RESERVE_COINS {
                break;
            }
        }
    }
    reserve_from(
        builder,
        sender,
        coin_type,
        amount,
        balance.address_balance(),
        coins,
        remaining,
    )
}

fn reserve_from(
    builder: &mut TransactionBuilder,
    sender: Address,
    coin_type: StructTag,
    amount: u64,
    address_balance: u64,
    coins: Vec<ObjectInput>,
    remaining: u64,
) -> anyhow::Result<sui_transaction_builder::Argument> {
    anyhow::ensure!(
        remaining <= address_balance,
        "{sender}'s coins of {coin_type} cover {} of {amount}, and its address balance of \
         {address_balance} can't cover the rest",
        amount.saturating_sub(remaining)
    );
    let coins: Vec<_> = coins.into_iter().map(|coin| builder.object(coin)).collect();
    let [base, rest @ ..] = coins.as_slice() else {
        return Ok(builder.funds_withdrawal_balance(coin_type.into(), amount));
    };
    for chunk in rest.chunks(RESERVE_COINS) {
        builder.merge_coins(*base, chunk.to_vec());
    }
    if remaining > 0 {
        let shortfall = builder.funds_withdrawal_coin(coin_type.clone().into(), remaining);
        builder.merge_coins(*base, vec![shortfall]);
    }
    let amount_arg = builder.pure(&amount);
    let split = builder.split_coins(*base, vec![amount_arg]);
    let sender_arg = builder.pure(&sender);
    builder.move_call(
        Function::new(
            Address::TWO,
            Identifier::from_static("coin"),
            Identifier::from_static("send_funds"),
        )
        .with_type_args(vec![coin_type.clone().into()]),
        vec![*base, sender_arg],
    );
    Ok(builder.move_call(
        Function::new(
            Address::TWO,
            Identifier::from_static("coin"),
            Identifier::from_static("into_balance"),
        )
        .with_type_args(vec![coin_type.into()]),
        split,
    ))
}

const RESERVE_COINS: usize = 500;

fn btc_type(package_id: Address) -> StructTag {
    StructTag::new(
        package_id,
        Identifier::from_static("btc"),
        Identifier::from_static("BTC"),
        vec![],
    )
}

/// Build the PTB for a withdrawal request, drawing the `Balance<BTC>` from
/// `sender` (see [`reserve_balance`]).
pub async fn build_create_withdrawal_request(
    client: &mut Client,
    sender: Address,
    hashi_ids: HashiIds,
    hashi_initial_shared_version: u64,
    call_package: Address,
    withdrawal_amount_sats: u64,
    destination_bytes: Vec<u8>,
) -> anyhow::Result<TransactionBuilder> {
    let mut builder = TransactionBuilder::new();

    let hashi_arg = builder.object(ObjectInput::shared(
        hashi_ids.hashi_object_id,
        hashi_initial_shared_version,
        true,
    ));
    let clock_arg = builder.object(clock_input());
    let btc_arg = reserve_balance(
        &mut builder,
        client,
        sender,
        btc_type(hashi_ids.package_id),
        withdrawal_amount_sats,
    )
    .await?;
    let destination_arg = builder.pure(&destination_bytes);

    builder.move_call(
        Function::new(
            call_package,
            Identifier::from_static("withdraw"),
            Identifier::from_static("request_withdrawal"),
        ),
        vec![hashi_arg, clock_arg, btc_arg, destination_arg],
    );

    Ok(builder)
}

/// Extract the withdrawal request id from a successful withdrawal transaction.
pub fn withdrawal_request_id_from_response(
    response: &ExecuteTransactionResponse,
) -> anyhow::Result<Address> {
    for event in response.transaction().events().events() {
        if event.contents().name().contains("WithdrawalRequested") {
            let event_data = WithdrawalRequested::from_bcs(event.contents().value())?;
            return Ok(event_data.request_id);
        }
    }
    anyhow::bail!("WithdrawalRequested not found in transaction events")
}

/// Build the PTB for cancelling a withdrawal. The refunded `Balance<BTC>` is
/// sent to `sender`'s address balance, so `sender` must be the same address the
/// transaction is finalized for.
///
/// `call_package` must be the active version's package id (or the original
/// id while only v1 is live): v1 cancel bytecode gates on `processed`-bag
/// membership, which misses requests the v2 in-place commit left in
/// `requests` — cancelling one there would destroy a request a live
/// withdrawal txn still references.
pub fn build_cancel_withdrawal(
    hashi_ids: HashiIds,
    hashi_initial_shared_version: u64,
    call_package: Address,
    withdrawal_id: &Address,
    sender: Address,
) -> TransactionBuilder {
    let mut builder = TransactionBuilder::new();

    let hashi_arg = builder.object(ObjectInput::shared(
        hashi_ids.hashi_object_id,
        hashi_initial_shared_version,
        true,
    ));
    let request_id_arg = builder.pure(withdrawal_id);
    let clock_arg = builder.object(clock_input());

    let refunded_balance = builder.move_call(
        Function::new(
            call_package,
            Identifier::from_static("withdraw"),
            Identifier::from_static("cancel_withdrawal"),
        ),
        vec![hashi_arg, request_id_arg, clock_arg],
    );

    // Send the refunded Balance<BTC> back to the sender's address balance.
    let btc_type = btc_type(hashi_ids.package_id);
    let sender_arg = builder.pure(&sender);
    builder.move_call(
        Function::new(
            Address::TWO,
            Identifier::from_static("balance"),
            Identifier::from_static("send_funds"),
        )
        .with_type_args(vec![btc_type.into()]),
        vec![refunded_balance, sender_arg],
    );

    builder
}

#[allow(clippy::too_many_arguments)]
pub async fn build_register_or_update_validator_tx(
    client: &mut Client,
    hashi_ids: &HashiIds,
    call_package: Address,
    config: &Config,
    operator_address: Option<Address>,
    sender: Option<Address>,
    next_epoch_encryption_public_key: Option<&EncryptionPublicKey>,
    next_epoch_signing_key: Option<&Bls12381PrivateKey>,
) -> anyhow::Result<Option<Transaction>> {
    let checkpoint_epoch = crate::sui_rpc_client::fetch_sui_epoch(client).await?;
    build_validator_tx(
        client,
        hashi_ids,
        call_package,
        config,
        operator_address,
        sender,
        next_epoch_encryption_public_key,
        next_epoch_signing_key,
        true,
        draft_check::Caller::Cli,
        Some(checkpoint_epoch),
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_validator_tx(
    client: &mut Client,
    hashi_ids: &HashiIds,
    call_package: Address,
    config: &Config,
    operator_address: Option<Address>,
    sender: Option<Address>,
    next_epoch_encryption_public_key: Option<&EncryptionPublicKey>,
    next_epoch_signing_key: Option<&Bls12381PrivateKey>,
    allow_first_registration: bool,
    caller: draft_check::Caller,
    checkpoint_epoch: Option<u64>,
    metrics: Option<&Metrics>,
    verified_epochs: Option<&Arc<VerifiedEpochs>>,
) -> anyhow::Result<Option<Transaction>> {
    let Some(draft) = validator_tx_draft(
        client,
        hashi_ids,
        call_package,
        config,
        operator_address,
        sender,
        next_epoch_encryption_public_key,
        next_epoch_signing_key,
        allow_first_registration,
        caller,
        verified_epochs,
    )
    .await?
    else {
        return Ok(None);
    };
    let transaction = checked_transaction(
        client,
        &draft,
        config.sui_chain_digest()?,
        checkpoint_epoch,
        metrics,
        verified_epochs,
    )
    .await?;
    Ok(Some(transaction))
}

#[allow(clippy::too_many_arguments)]
pub async fn validator_tx_draft(
    client: &mut Client,
    hashi_ids: &HashiIds,
    call_package: Address,
    config: &Config,
    operator_address: Option<Address>,
    sender: Option<Address>,
    next_epoch_encryption_public_key: Option<&EncryptionPublicKey>,
    next_epoch_signing_key: Option<&Bls12381PrivateKey>,
    allow_first_registration: bool,
    caller: draft_check::Caller,
    verified_epochs: Option<&Arc<VerifiedEpochs>>,
) -> anyhow::Result<Option<draft_check::Draft>> {
    let validator_address = config.validator_address()?;

    // Fetch the Hashi object to get the members Bag ID.
    let hashi_object = client
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&hashi_ids.hashi_object_id).with_read_mask(
                FieldMask::from_paths([
                    Object::path_builder().contents().finish(),
                    Object::path_builder().object_id(),
                    Object::path_builder().owner().finish(),
                ]),
            ),
        )
        .await?
        .into_inner();
    let hashi_owner = hashi_object.object().owner();
    anyhow::ensure!(
        hashi_owner.kind() == OwnerKind::Shared,
        "object {} is not shared",
        hashi_ids.hashi_object_id
    );
    let hashi_initial_shared_version = hashi_owner.version();
    let hashi_move: hashi_types::move_types::Hashi =
        hashi_object.object().contents().deserialize()?;
    let members_id = hashi_move.committees.members.id;

    let onchain_member = onchain::scrape_member_info(client.clone(), members_id, validator_address)
        .await
        .ok();
    let registering = onchain_member.is_none();
    if registering && !allow_first_registration {
        anyhow::bail!(
            "validator {validator_address} has no readable on-chain registration, and a node \
             only registers itself before genesis. Run `hashi register` if it is meant to join."
        );
    }
    if registering
        && caller == draft_check::Caller::Node
        && let Some(signer) = sender.filter(|signer| *signer != validator_address)
    {
        anyhow::bail!(
            "validator {validator_address} has no readable on-chain registration, and only its \
             own account can register it, but this node signs as {signer}. Run `hashi register` \
             with the validator's key."
        );
    }
    if registering {
        tracing::info!(
            %validator_address,
            "Validator not found on-chain, will register"
        );
    } else {
        tracing::debug!(
            %validator_address,
            "Validator already registered; checking for stale metadata"
        );
    }

    let mut builder = TransactionBuilder::new();
    let mut has_calls = false;

    let hashi_arg = builder.object(ObjectInput::shared(
        hashi_ids.hashi_object_id,
        hashi_initial_shared_version,
        true,
    ));
    let validator_address_arg = builder.pure(&validator_address);

    // 1. Register if not already registered.
    if registering {
        let sui_system_arg = builder.object(system_state_input());
        builder.move_call(
            Function::new(
                call_package,
                Identifier::from_static("validator"),
                Identifier::from_static("register"),
            ),
            vec![hashi_arg, sui_system_arg],
        );
        has_calls = true;
    }

    // 2. Update BLS public key if provided and changed.
    if let Some(protocol_key) = next_epoch_signing_key
        && onchain_member
            .as_ref()
            .map(|m| m.next_epoch_public_key().as_ref() != protocol_key.public_key().as_ref())
            .unwrap_or(true)
    {
        let service_info = client
            .clone()
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner();
        let current_epoch = match verified_epochs {
            Some(epochs) => {
                epochs
                    .epoch(EpochRead::ValidatorTx, service_info.epoch())
                    .await?
            }
            None => service_info.epoch(),
        };
        let pop = protocol_key.proof_of_possession(
            hashi_ids.hashi_object_id,
            current_epoch,
            validator_address,
        );

        let public_key_arg = builder.pure(&protocol_key.public_key().as_ref().to_vec());
        let pop_signature_arg = builder.pure(&pop.signature().as_ref().to_vec());
        builder.move_call(
            Function::new(
                call_package,
                Identifier::from_static("validator"),
                Identifier::from_static("update_next_epoch_public_key"),
            ),
            vec![
                hashi_arg,
                validator_address_arg,
                public_key_arg,
                pop_signature_arg,
            ],
        );
        has_calls = true;
    }

    // 3. Update next-epoch encryption public key if provided and changed.
    if let Some(encryption_public_key) = next_epoch_encryption_public_key {
        let new_bytes = encryption_public_key.as_element().to_byte_array();
        let changed = onchain_member
            .as_ref()
            .and_then(|m| m.next_epoch_encryption_public_key())
            .map(|k| k.as_element().to_byte_array() != new_bytes)
            .unwrap_or(true);
        if changed {
            let encryption_key_arg = builder.pure(&new_bytes.as_slice().to_vec());
            builder.move_call(
                Function::new(
                    call_package,
                    Identifier::from_static("validator"),
                    Identifier::from_static("update_next_epoch_encryption_public_key"),
                ),
                vec![hashi_arg, validator_address_arg, encryption_key_arg],
            );
            has_calls = true;
        }
    }

    // 4. Update endpoint URL if available and changed.
    if let Some(config_url) = config.endpoint_url()
        && onchain_member
            .as_ref()
            .and_then(|m| m.endpoint_url())
            .map(|u| config_url != u)
            .unwrap_or(true)
    {
        let endpoint_url_arg = builder.pure(&config_url.to_string());
        builder.move_call(
            Function::new(
                call_package,
                Identifier::from_static("validator"),
                Identifier::from_static("update_endpoint_url"),
            ),
            vec![hashi_arg, validator_address_arg, endpoint_url_arg],
        );
        has_calls = true;
    }

    // 5. Update TLS key if configured and changed. A configured-but-unloadable
    // key is a hard error: silently skipping would produce a registration
    // without `update_tls_public_key` (bad key-file permissions did exactly
    // this to an operator, who registered incomplete with no warning).
    if config.tls_private_key.is_some() {
        let tls_key = config.tls_public_key().map_err(|e| {
            e.context(
                "failed to load tls-private-key from the node config; \
                 fix the file path, format, or permissions (or remove the field \
                 to skip setting a TLS public key)",
            )
        })?;
        if onchain_member
            .as_ref()
            .map(|m| m.tls_public_key() != Some(&tls_key))
            .unwrap_or(true)
        {
            let tls_signing_key = config.tls_private_key()?;
            let tls_key = tls_signing_key.verifying_key();
            let preimage = hashi_types::committee::tls_proof_of_possession_preimage(
                hashi_ids.hashi_object_id,
                validator_address,
                *tls_key.as_bytes(),
            );
            let pop = ed25519_dalek::Signer::sign(&tls_signing_key, &preimage);
            let tls_key_arg = builder.pure(&tls_key.as_bytes().to_vec());
            let tls_pop_arg = builder.pure(&pop.to_bytes().to_vec());
            builder.move_call(
                Function::new(
                    call_package,
                    Identifier::from_static("validator"),
                    Identifier::from_static("update_tls_public_key"),
                ),
                vec![hashi_arg, validator_address_arg, tls_key_arg, tls_pop_arg],
            );
            has_calls = true;
        }
    } else {
        tracing::warn!(
            "tls-private-key is not configured; registration will not set a TLS public key"
        );
    }

    // 6. Update operator address if provided and changed.
    if let Some(operator) = operator_address
        && onchain_member
            .as_ref()
            .map(|m| *m.operator_address() != operator)
            .unwrap_or(true)
    {
        let operator_arg = builder.pure(&operator);
        builder.move_call(
            Function::new(
                call_package,
                Identifier::from_static("validator"),
                Identifier::from_static("update_operator_address"),
            ),
            vec![hashi_arg, validator_address_arg, operator_arg],
        );
        has_calls = true;
    }

    if !has_calls {
        return Ok(None);
    }

    let effective_sender = if registering {
        validator_address
    } else {
        sender.unwrap_or(validator_address)
    };

    Ok(Some(draft_check::Draft::new(
        builder,
        effective_sender,
        caller,
    )?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SweepOccasion {
    Startup,
    Routine,
}

/// Sweeps SUI coins into the account's Address Balance.
pub async fn sweep_to_address_balance(
    client: &mut Client,
    config: &Config,
    onchain_state: &OnchainState,
    metrics: Option<&Metrics>,
    occasion: SweepOccasion,
) -> anyhow::Result<usize> {
    let signer = config.operator_private_key()?;
    let sender = signer.verifying_key().derive_address();
    let chain_id = config.sui_chain_digest()?;

    // First we need to sweep any SUI into the account's AB so that subsequent txn can all be done
    // in parallel, using its AB to pay for gas fees.
    let balance = client
        .state_client()
        .get_balance(
            sui_rpc::proto::sui::rpc::v2::GetBalanceRequest::default()
                .with_owner(sender)
                .with_coin_type(StructTag::sui()),
        )
        .await?
        .into_inner()
        .balance
        .take()
        .unwrap_or_default();

    if balance.coin_balance() == 0
        || (occasion == SweepOccasion::Startup && balance.address_balance() >= SWEEP_BOOTSTRAP_MIST)
    {
        return Ok(0);
    }

    let mut swept = 0;
    let mut bootstrap_failed = false;
    // Bootstrap its AB from coins that pay their own gas, then merge the rest.
    if balance.address_balance() < SWEEP_BOOTSTRAP_MIST {
        match bootstrap(
            client,
            &signer,
            chain_id,
            onchain_state.latest_checkpoint_epoch(),
            metrics,
            onchain_state.verified_epochs(),
        )
        .await
        {
            Ok(Some(consumed)) => swept += consumed,
            Ok(None) => {}
            Err(e) if matches!(e.downcast_ref(), Some(TxFailure::Submit(_))) => return Err(e),
            Err(e) => {
                tracing::warn!("SUI sweep bootstrap failed; merging coins anyway: {e:#}");
                bootstrap_failed = true;
            }
        }
    }

    let mut coins = sweepable_coins(client, sender).await?;
    let mut held = Vec::new();
    if bootstrap_failed {
        held = coins
            .drain(..coins.len().saturating_sub(1).min(SWEEP_GAS_COINS))
            .collect();
    }

    while !coins.is_empty() {
        let to_merge = coins.split_off(coins.len().saturating_sub(SWEEP_MERGE_MAX_COINS));
        swept += to_merge.len();
        let (consumed, coin_paid) = execute_sweep(
            client,
            &signer,
            sweep_merge(sender, to_merge),
            chain_id,
            onchain_state.latest_checkpoint_epoch(),
            metrics,
            onchain_state.verified_epochs(),
        )
        .await?;
        swept += consumed;
        if coin_paid {
            break;
        }
        if coins.is_empty() {
            coins = std::mem::take(&mut held);
        }
    }

    Ok(swept)
}

pub const SWEEP_BOOTSTRAP_MIST: u64 = 1_000_000_000;
pub const SWEEP_PROBE_MIST: u64 = 1;
pub const SWEEP_GAP: Duration = Duration::from_secs(60);
// About 78 bytes per merged coin, plus up to 256 gas coins, under Sui's 128 KiB transaction cap.
pub const SWEEP_MERGE_MAX_COINS: usize = 1000;
const SWEEP_GAS_COINS: usize = 256;

fn is_coin_reservation(reference: &sui_sdk_types::ObjectReference) -> bool {
    reference.digest().inner()[12..] == [0xac; 20]
}

pub fn bootstrap_amount(coin_balance: u64, budget: u64) -> Option<u64> {
    coin_balance
        .checked_sub(budget.saturating_mul(2))
        .filter(|amount| *amount > 0)
        .map(|amount| amount.min(SWEEP_BOOTSTRAP_MIST))
}

async fn bootstrap(
    client: &mut Client,
    signer: &SimpleKeypair,
    chain_id: Digest,
    checkpoint_epoch: u64,
    metrics: Option<&Metrics>,
    verified_epochs: Option<&Arc<VerifiedEpochs>>,
) -> anyhow::Result<Option<usize>> {
    let sender = signer.verifying_key().derive_address();
    let probe = draft_check::Draft::new(
        sweep_bootstrap(sender, SWEEP_PROBE_MIST),
        sender,
        draft_check::Caller::Sweep,
    )?;
    let probe = draft_check::simulate(client, &probe).await?;
    let payment = &probe.gas_payment.objects;
    let gas_coins = payment
        .iter()
        .filter(|object| !is_coin_reservation(object))
        .collect::<Vec<_>>();
    if gas_coins.is_empty() {
        return Ok(None);
    }
    let amount = if payment.first().is_some_and(is_coin_reservation) {
        SWEEP_PROBE_MIST
    } else {
        let values = coin_values(client, sender).await?;
        let value = gas_coins
            .iter()
            .filter_map(|coin| values.get(coin.object_id()))
            .sum::<u64>();
        let budget = probe.gas_payment.budget;
        bootstrap_amount(value, budget).ok_or_else(|| {
            anyhow::anyhow!(
                "the {value} MIST in the coins paying its gas is no more than twice its {budget} \
                 MIST budget"
            )
        })?
    };
    let (consumed, _) = execute_sweep(
        client,
        signer,
        sweep_bootstrap(sender, amount),
        chain_id,
        checkpoint_epoch,
        metrics,
        verified_epochs,
    )
    .await?;
    tracing::info!(
        split = amount,
        coin_objects = consumed,
        "Bootstrapped the address balance from coins"
    );
    Ok(Some(consumed))
}

pub fn sweep_bootstrap(sender: Address, amount: u64) -> TransactionBuilder {
    let mut builder = TransactionBuilder::new();
    let sender_arg = builder.pure(&sender);
    let amount = builder.pure(&amount);
    let gas = builder.gas();
    let coin = builder.split_coins(gas, vec![amount]);
    builder.move_call(
        Function::new(
            Address::TWO,
            Identifier::from_static("coin"),
            Identifier::from_static("send_funds"),
        )
        .with_type_args(vec![StructTag::sui().into()]),
        vec![coin[0], sender_arg],
    );
    builder
}

async fn coin_values(
    client: &mut Client,
    owner: Address,
) -> anyhow::Result<std::collections::HashMap<Address, u64>> {
    let request = sui_rpc::proto::sui::rpc::v2::ListOwnedObjectsRequest::default()
        .with_owner(owner)
        .with_object_type(StructTag::coin(StructTag::sui().into()))
        .with_page_size(500u32)
        .with_read_mask(FieldMask::from_paths(["object_id", "balance"]));

    let coins: Vec<Object> = client.list_owned_objects(request).try_collect().await?;
    coins
        .iter()
        .map(|coin| {
            let id = coin.object_id().parse::<Address>()?;
            let balance = coin
                .balance_opt()
                .ok_or_else(|| anyhow::anyhow!("coin {id} was listed without its balance"))?;
            Ok((id, balance))
        })
        .collect()
}

pub async fn sweepable_coins(
    client: &mut Client,
    sender: Address,
) -> anyhow::Result<Vec<ObjectInput>> {
    let coin_struct = StructTag::coin(StructTag::sui().into());
    let list_request = sui_rpc::proto::sui::rpc::v2::ListOwnedObjectsRequest::default()
        .with_owner(sender)
        .with_object_type(&coin_struct)
        .with_page_size(500u32)
        .with_read_mask(FieldMask::from_paths([
            "object_id",
            "version",
            "digest",
            "balance",
            "owner",
        ]));

    let mut coins: Vec<Object> = client
        .list_owned_objects(list_request)
        .try_collect()
        .await?;
    coins.sort_by_key(|coin| {
        (
            coin.owner().kind() != OwnerKind::Address,
            std::cmp::Reverse(coin.balance()),
        )
    });
    Ok(coins.iter().filter_map(sweep_input).collect())
}

pub fn sweep_merge(sender: Address, coins: Vec<ObjectInput>) -> TransactionBuilder {
    let mut builder = TransactionBuilder::new();
    let sender_arg = builder.pure(&sender);

    if let [first, rest @ ..] = coins
        .into_iter()
        .map(|coin| builder.object(coin))
        .collect::<Vec<_>>()
        .as_slice()
    {
        for chunk in rest.chunks(500) {
            builder.merge_coins(*first, chunk.to_vec());
        }

        builder.move_call(
            Function::new(
                Address::TWO,
                Identifier::from_static("coin"),
                Identifier::from_static("send_funds"),
            )
            .with_type_args(vec![StructTag::sui().into()]),
            vec![*first, sender_arg],
        );
    }
    builder
}

fn sweep_input(coin: &Object) -> Option<ObjectInput> {
    let object_id = coin.object_id().parse().ok()?;
    match coin.owner().kind() {
        OwnerKind::Address => Some(ObjectInput::owned(
            object_id,
            coin.version(),
            coin.digest().parse().ok()?,
        )),
        OwnerKind::ConsensusAddress => {
            Some(ObjectInput::shared(object_id, coin.owner().version(), true))
        }
        _ => None,
    }
}

async fn execute_sweep(
    client: &mut Client,
    signer: &SimpleKeypair,
    builder: TransactionBuilder,
    chain_id: Digest,
    checkpoint_epoch: u64,
    metrics: Option<&Metrics>,
    verified_epochs: Option<&Arc<VerifiedEpochs>>,
) -> anyhow::Result<(usize, bool)> {
    let draft = draft_check::Draft::new(
        builder,
        signer.verifying_key().derive_address(),
        draft_check::Caller::Sweep,
    )?;
    let transaction = checked_transaction(
        client,
        &draft,
        chain_id,
        Some(checkpoint_epoch),
        metrics,
        verified_epochs,
    )
    .await?;
    let consumed = transaction.gas_payment.objects.len().saturating_sub(1);
    let coin_paid = transaction
        .gas_payment
        .objects
        .iter()
        .any(|object| !is_coin_reservation(object));
    let signature = signer.sign_transaction(&transaction)?;
    let response = client
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(transaction.into())
                .with_signatures(vec![signature.into()])
                .with_read_mask(FieldMask::from_str("effects.status,effects.gas_used")),
            Duration::from_secs(DEFAULT_TIMEOUT_SECS),
        )
        .await
        .map_err(|e| TxFailure::Submit(Box::new(e)))?
        .into_inner();
    let status = response.transaction().effects().status();
    anyhow::ensure!(status.success(), "txn failed {status:?}");
    Ok((consumed, coin_paid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_reconfig_commands(with_handoff: bool) -> Vec<sui_sdk_types::Command> {
        let mut builder = TransactionBuilder::new();
        let hashi_arg = builder.pure(&0u8);
        let handoff = with_handoff.then(|| HandoffCallArgs {
            epoch: builder.pure(&4u64),
            cert: builder.pure(&1u8),
        });
        let mpc_public_key_arg = builder.pure(&2u8);
        let mpc_cert_arg = builder.pure(&3u8);
        add_end_reconfig_calls(
            &mut builder,
            Address::TWO,
            hashi_arg,
            handoff,
            mpc_public_key_arg,
            mpc_cert_arg,
        );
        builder.set_sender(Address::ZERO);
        builder.set_gas_budget(1);
        builder.set_gas_price(1);
        builder.add_gas_objects([ObjectInput::owned(
            Address::from_static("0x1"),
            1,
            sui_sdk_types::Digest::ZERO,
        )]);

        match builder.try_build().expect("offline PTB must build").kind {
            sui_sdk_types::TransactionKind::ProgrammableTransaction(pt) => pt.commands,
            _ => panic!("expected programmable transaction"),
        }
    }

    #[test]
    fn a_bootstrap_moves_up_to_one_sui_and_keeps_its_gas() {
        let budget = 3_000_000;
        assert_eq!(
            bootstrap_amount(5 * SWEEP_BOOTSTRAP_MIST, budget),
            Some(SWEEP_BOOTSTRAP_MIST)
        );
        assert_eq!(
            bootstrap_amount(SWEEP_BOOTSTRAP_MIST, budget),
            Some(SWEEP_BOOTSTRAP_MIST - 2 * budget)
        );
        assert_eq!(bootstrap_amount(2 * budget, budget), None);
        assert_eq!(bootstrap_amount(0, budget), None);
    }

    #[test]
    fn a_coin_payment_refusal_is_seen_inside_not_submitted() {
        let not_submitted =
            |error: anyhow::Error| anyhow::Error::from(TxFailure::NotSubmitted(error));

        assert!(is_coin_payment_refusal(&Refusal::CoinPayment(1).into()));
        assert!(is_coin_payment_refusal(&not_submitted(
            Refusal::CoinPayment(1).into()
        )));
        assert!(!is_coin_payment_refusal(&not_submitted(
            Refusal::KindChanged.into()
        )));
        assert!(!is_coin_payment_refusal(&not_submitted(anyhow::anyhow!(
            "simulation failed"
        ))));
    }

    #[test]
    fn a_reservation_merges_coins_and_withdraws_only_the_shortfall() {
        let sender = Address::from_static("0x5e");
        let coin = |id: &'static str| {
            ObjectInput::owned(Address::from_static(id), 1, sui_sdk_types::Digest::ZERO)
        };
        let reserve = |address_balance: u64, coins: Vec<ObjectInput>, remaining: u64| {
            let mut builder = TransactionBuilder::new();
            let reserved = reserve_from(
                &mut builder,
                sender,
                btc_type(Address::from_static("0x99")),
                100,
                address_balance,
                coins,
                remaining,
            )?;
            builder.move_call(
                Function::new(
                    Address::from_static("0x99"),
                    Identifier::from_static("m"),
                    Identifier::from_static("take"),
                ),
                vec![reserved],
            );
            builder.set_sender(sender);
            builder.set_gas_budget(1);
            builder.set_gas_price(1);
            builder.add_gas_objects([ObjectInput::owned(
                Address::from_static("0x6a5"),
                1,
                sui_sdk_types::Digest::ZERO,
            )]);
            let sui_sdk_types::TransactionKind::ProgrammableTransaction(ptb) =
                builder.try_build()?.kind
            else {
                anyhow::bail!("not a programmable transaction");
            };
            let commands = ptb
                .commands
                .iter()
                .map(|command| match command {
                    sui_sdk_types::Command::MoveCall(call) => {
                        format!("{}::{}", call.module, call.function)
                    }
                    sui_sdk_types::Command::MergeCoins(merge) => {
                        format!("merge {}", merge.coins_to_merge.len())
                    }
                    sui_sdk_types::Command::SplitCoins(_) => "split".to_owned(),
                    other => format!("{other:?}"),
                })
                .collect::<Vec<_>>();
            let coins = ptb
                .inputs
                .iter()
                .filter_map(|input| match input {
                    sui_sdk_types::Input::ImmutableOrOwned(object) => Some(*object.object_id()),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let withdrawn = ptb
                .inputs
                .iter()
                .filter_map(|input| match input {
                    sui_sdk_types::Input::FundsWithdrawal(withdrawal) => withdrawal.amount(),
                    _ => None,
                })
                .collect::<Vec<_>>();
            anyhow::Ok((commands, coins, withdrawn))
        };
        let names = |names: &[&str]| {
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>()
        };

        assert_eq!(
            reserve(100, vec![], 100).unwrap(),
            (
                names(&["balance::redeem_funds", "m::take"]),
                vec![],
                vec![100]
            )
        );
        assert_eq!(
            reserve(0, vec![coin("0xc1"), coin("0xc2")], 0).unwrap(),
            (
                names(&[
                    "merge 1",
                    "split",
                    "coin::send_funds",
                    "coin::into_balance",
                    "m::take"
                ]),
                vec![Address::from_static("0xc1"), Address::from_static("0xc2")],
                vec![]
            )
        );
        assert_eq!(
            reserve(50, vec![coin("0xc1")], 40).unwrap(),
            (
                names(&[
                    "coin::redeem_funds",
                    "merge 1",
                    "split",
                    "coin::send_funds",
                    "coin::into_balance",
                    "m::take"
                ]),
                vec![Address::from_static("0xc1")],
                vec![40]
            )
        );
        assert!(reserve(10, vec![coin("0xc1")], 40).is_err());
    }

    #[test]
    fn end_reconfig_calls_are_atomic() {
        let commands = build_reconfig_commands(true);
        let [
            sui_sdk_types::Command::MoveCall(submit),
            sui_sdk_types::Command::MoveCall(end),
        ] = commands.as_slice()
        else {
            panic!("expected handoff followed by end_reconfig");
        };
        assert_eq!(submit.function.as_str(), "submit_committee_handoff");
        assert_eq!(end.function.as_str(), "end_reconfig");
        assert_eq!(submit.arguments[0], end.arguments[0]);
        // Hashi object, target epoch, handoff certificate.
        assert_eq!(submit.arguments.len(), 3);

        let genesis_commands = build_reconfig_commands(false);
        assert!(matches!(
            genesis_commands.as_slice(),
            [sui_sdk_types::Command::MoveCall(end)] if end.function.as_str() == "end_reconfig"
        ));
    }

    #[test]
    fn only_a_move_abort_yields_a_label() {
        use sui_rpc::proto::sui::rpc::v2::CleverError;
        use sui_rpc::proto::sui::rpc::v2::ExecutionError;
        use sui_rpc::proto::sui::rpc::v2::MoveAbort;
        use sui_rpc::proto::sui::rpc::v2::MoveLocation;
        use sui_rpc::proto::sui::rpc::v2::execution_error::ErrorDetails;
        use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;

        let status_with = |error: ExecutionError| {
            let mut status = ExecutionStatus::default();
            status.error = Some(error);
            let err: anyhow::Error = TransactionExecutionError {
                function: "register_validator",
                status,
            }
            .into();
            err
        };

        const CLEVER_CODE: u64 = 0xC000_0029_0000_0007;
        let aborted = |clever: Option<Option<&str>>| {
            let mut abort = MoveAbort::default();
            abort.abort_code = Some(if clever.is_some() { CLEVER_CODE } else { 1 });
            abort.clever_error = clever.map(|name| {
                let mut clever = CleverError::default();
                clever.constant_name = name.map(str::to_owned);
                clever
            });
            let mut location = MoveLocation::default();
            location.module = Some("committee_set".to_owned());
            abort.location = Some(location);
            let mut error = ExecutionError::default();
            error.kind = Some(ExecutionErrorKind::MoveAbort as i32);
            error.error_details = Some(ErrorDetails::Abort(abort));
            status_with(error)
        };
        let unrendered_clever = || {
            let mut abort = MoveAbort::default();
            abort.abort_code = Some(CLEVER_CODE);
            let mut location = MoveLocation::default();
            location.module = Some("committee_set".to_owned());
            abort.location = Some(location);
            let mut error = ExecutionError::default();
            error.kind = Some(ExecutionErrorKind::MoveAbort as i32);
            error.error_details = Some(ErrorDetails::Abort(abort));
            status_with(error)
        };

        assert_eq!(
            move_abort_name(&aborted(Some(Some("ETlsPublicKeyInUse")))),
            Some("ETlsPublicKeyInUse".to_owned())
        );
        assert_eq!(
            move_abort_name(&aborted(Some(None))),
            Some("unnamed_in_committee_set".to_owned())
        );
        assert_eq!(
            move_abort_name(&aborted(None)),
            Some("committee_set_code_1".to_owned())
        );
        assert_eq!(
            move_abort_name(&unrendered_clever()),
            Some("unrendered_in_committee_set".to_owned())
        );
        let mut detail_less = ExecutionError::default();
        detail_less.kind = Some(ExecutionErrorKind::MoveAbort as i32);
        assert_eq!(
            move_abort_name(&status_with(detail_less)),
            Some("unknown".to_owned())
        );
        let mut codeless = MoveAbort::default();
        codeless.location = Some(MoveLocation::default());
        let mut codeless_error = ExecutionError::default();
        codeless_error.kind = Some(ExecutionErrorKind::MoveAbort as i32);
        codeless_error.error_details = Some(ErrorDetails::Abort(codeless));
        assert_eq!(
            move_abort_name(&status_with(codeless_error)),
            Some("unknown".to_owned())
        );

        let mut insufficient_gas = ExecutionError::default();
        insufficient_gas.kind = Some(ExecutionErrorKind::InsufficientGas as i32);
        assert_eq!(move_abort_name(&status_with(insufficient_gas)), None);

        assert_eq!(
            move_abort_name(&anyhow::anyhow!("connection refused")),
            None
        );
    }

    #[test]
    fn destroy_tob_skips_only_bucket_aborts() {
        use sui_rpc::proto::sui::rpc::v2::ExecutionError;
        use sui_rpc::proto::sui::rpc::v2::MoveAbort;
        use sui_rpc::proto::sui::rpc::v2::MoveLocation;
        use sui_rpc::proto::sui::rpc::v2::execution_error::ErrorDetails;
        use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;

        let failed = |kind: ExecutionErrorKind, module: Option<&str>| {
            let mut error = ExecutionError::default();
            error.kind = Some(kind as i32);
            if let Some(module) = module {
                let mut location = MoveLocation::default();
                location.module = Some(module.to_owned());
                let mut abort = MoveAbort::default();
                abort.location = Some(location);
                error.error_details = Some(ErrorDetails::Abort(abort));
            }
            let mut status = ExecutionStatus::default();
            status.error = Some(error);
            anyhow::Error::from(TransactionExecutionError {
                function: "destroy_tob_certs",
                status,
            })
        };
        assert!(is_tob_bucket_abort(&failed(
            ExecutionErrorKind::MoveAbort,
            Some("cert_submission")
        )));
        assert!(is_tob_bucket_abort(&failed(
            ExecutionErrorKind::MoveAbort,
            Some("tob")
        )));
        assert!(is_tob_bucket_abort(&failed(
            ExecutionErrorKind::MoveAbort,
            Some("dynamic_field")
        )));
        assert!(!is_tob_bucket_abort(&failed(
            ExecutionErrorKind::MoveAbort,
            Some("versioning")
        )));
        assert!(!is_tob_bucket_abort(&failed(
            ExecutionErrorKind::ExecutionCanceledDueToConsensusObjectCongestion,
            None
        )));
        assert!(!is_tob_bucket_abort(&anyhow::anyhow!("connection refused")));
    }

    #[test]
    fn destroy_tob_splits_only_on_execution_failures() {
        // A failed on-chain status is an execution failure.
        let on_chain: anyhow::Error = TransactionExecutionError {
            function: "destroy_tob_certs",
            status: ExecutionStatus::default(),
        }
        .into();
        assert!(is_execution_failure(&on_chain));
        let rejected: anyhow::Error = TxFailure::Rejected {
            digest: "digest".to_owned(),
            status: Box::default(),
        }
        .into();
        assert!(is_execution_failure(&rejected));

        let simulate_rpc: anyhow::Error =
            TxFailure::NotSubmitted(tonic::Status::unavailable("connection refused").into()).into();
        assert!(!is_execution_failure(&simulate_rpc));

        let error = sui_rpc::proto::sui::rpc::v2::ExecutionError::default();
        let simulated: anyhow::Error =
            TxFailure::NotSubmitted(SimulatedExecutionFailure(error.clone()).into()).into();
        assert!(is_execution_failure(&simulated));
        assert_eq!(transaction_execution_error(&simulated), Some(&error));
        let refused: anyhow::Error = TxFailure::NotSubmitted(Refusal::KindChanged.into()).into();
        assert!(!is_execution_failure(&refused));

        // Neither is a post-submit transport failure or an untyped error
        // from before the build (e.g. the shared-version fetch).
        let submit: anyhow::Error =
            TxFailure::Submit(Box::new(ExecuteAndWaitError::MissingTransaction)).into();
        assert!(!is_execution_failure(&submit));
        assert!(!is_execution_failure(&anyhow::anyhow!(
            "shared version fetch failed"
        )));
    }

    #[test]
    fn chunk_empty_input() {
        let chunks = chunk_vec_vec_u8(&[], 4096);
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].is_empty());
    }

    #[test]
    fn chunk_single_entry_fits() {
        let data = vec![vec![0u8; 64]];
        let chunks = chunk_vec_vec_u8(&data, 4096);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].len(), 1);
    }

    #[test]
    fn chunk_splits_at_budget() {
        // 64-byte signatures: each entry is 1 (ULEB128) + 64 = 65 bytes BCS.
        // With 3 bytes for the outer length prefix, a 4096-byte budget fits
        // (4096 - 3) / 65 = 62.9 -> 62 entries per chunk.
        let sig_count = 500;
        let data: Vec<Vec<u8>> = (0..sig_count).map(|_| vec![0xAB; 64]).collect();
        let chunks = chunk_vec_vec_u8(&data, 4096);

        // Each chunk should have at most 62 entries.
        let max_per_chunk = (4096 - 3) / 65;
        for chunk in &chunks {
            assert!(chunk.len() <= max_per_chunk);
        }

        // All entries are accounted for.
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        assert_eq!(total, sig_count);

        // With 500 entries and 62 per chunk, we need ceil(500/62) = 9 chunks.
        assert_eq!(chunks.len(), 500usize.div_ceil(max_per_chunk));
    }

    #[test]
    fn chunk_large_entries() {
        // Entries larger than what fits many-per-chunk: 2000-byte entries.
        // BCS: 2 (ULEB128 for 2000) + 2000 = 2002 bytes per entry.
        // Budget 4096: only 1 entry per chunk (3 + 2002 = 2005 < 4096, but
        // 3 + 2002 + 2002 = 4007 < 4096... actually 2 fit).
        let data: Vec<Vec<u8>> = (0..10).map(|_| vec![0xFF; 2000]).collect();
        let chunks = chunk_vec_vec_u8(&data, 4096);
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        assert_eq!(total, 10);
        // Each chunk's BCS size should be within budget.
        for chunk in &chunks {
            let bcs_size: usize = 3 + chunk
                .iter()
                .map(|e| uleb128_len(e.len()) + e.len())
                .sum::<usize>();
            assert!(bcs_size <= 4096, "chunk BCS size {bcs_size} > 4096");
        }
    }

    #[test]
    fn uleb128_len_values() {
        assert_eq!(uleb128_len(0), 1);
        assert_eq!(uleb128_len(64), 1);
        assert_eq!(uleb128_len(127), 1);
        assert_eq!(uleb128_len(128), 2);
        assert_eq!(uleb128_len(16383), 2);
        assert_eq!(uleb128_len(16384), 3);
    }

    #[test]
    fn created_any_detects_only_created_ids() {
        let mutated = ChangedObject::default().with_id_operation(IdOperation::None);
        let deleted = ChangedObject::default().with_id_operation(IdOperation::Deleted);
        let created = ChangedObject::default().with_id_operation(IdOperation::Created);
        let unset = ChangedObject::default();

        assert!(!created_any(&[]));
        assert!(!created_any(&[mutated.clone(), deleted.clone()]));
        assert!(!created_any(&[unset]));
        assert!(created_any(&[mutated, created]));
    }

    #[test]
    fn classify_reports_how_far_the_submission_got() {
        let prepare = TxFailure::NotSubmitted(anyhow::anyhow!("simulate failed"));
        assert!(matches!(
            SubmitCertError::classify(prepare.into()),
            SubmitCertError::NotSubmitted(_)
        ));

        let untagged = anyhow::anyhow!("some error with no stage tag");
        assert!(matches!(
            SubmitCertError::classify(untagged),
            SubmitCertError::NotSubmitted(_)
        ));

        let rpc = TxFailure::Submit(Box::new(ExecuteAndWaitError::RpcError(
            tonic::Status::unavailable("fullnode down"),
        )));
        assert!(matches!(
            SubmitCertError::classify(rpc.into()),
            SubmitCertError::SubmitFailed(_)
        ));

        let executed = TxFailure::Submit(Box::new(ExecuteAndWaitError::CheckpointStreamError {
            response: tonic::Response::new(ExecuteTransactionResponse::default()),
            error: tonic::Status::aborted("checkpoint stream ended unexpectedly"),
        }));
        assert!(matches!(
            SubmitCertError::classify(executed.into()),
            SubmitCertError::Unconfirmed(_)
        ));

        let rejected = TxFailure::Rejected {
            digest: "digest".to_owned(),
            status: Box::default(),
        };
        assert!(matches!(
            SubmitCertError::classify(rejected.into()),
            SubmitCertError::Rejected(_)
        ));
    }

    #[test]
    fn failed_effects_are_rejected_with_the_digest() {
        use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
        use sui_rpc::proto::sui::rpc::v2::ExecutionError;
        use sui_rpc::proto::sui::rpc::v2::TransactionEffects;
        use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;

        let executed = |status: ExecutionStatus| {
            ExecuteTransactionResponse::default().with_transaction(
                ExecutedTransaction::default()
                    .with_digest("FailedTxDigest")
                    .with_effects(TransactionEffects::default().with_status(status)),
            )
        };

        ensure_success(&executed(ExecutionStatus::default().with_success(true))).unwrap();
        assert!(ensure_success(&executed(ExecutionStatus::default())).is_err());

        let mut error = ExecutionError::default();
        error.kind = Some(ExecutionErrorKind::MoveAbort as i32);
        let failed = ExecutionStatus::default()
            .with_success(false)
            .with_error(error.clone());
        let err: anyhow::Error = ensure_success(&executed(failed)).unwrap_err().into();
        assert!(err.to_string().contains("FailedTxDigest"), "{err}");
        assert_eq!(transaction_execution_error(&err), Some(&error));
    }

    #[test]
    fn sweep_takes_address_and_party_coins() {
        use sui_rpc::proto::sui::rpc::v2::Owner;
        use sui_sdk_types::Input;
        use sui_sdk_types::ObjectReference;
        use sui_sdk_types::SharedInput;

        let coin = |object_id: Address, kind: OwnerKind| {
            Object::default()
                .with_object_id(object_id.to_string())
                .with_version(9)
                .with_digest(Digest::ZERO.to_string())
                .with_owner(Owner::default().with_kind(kind).with_version(5))
        };
        let owned = Address::from_static("0xc0");
        let party = Address::from_static("0xc1");
        for kind in [
            OwnerKind::Shared,
            OwnerKind::Immutable,
            OwnerKind::Object,
            OwnerKind::Unknown,
        ] {
            assert!(sweep_input(&coin(owned, kind)).is_none());
        }

        let mut builder = TransactionBuilder::new();
        let inputs = [
            coin(owned, OwnerKind::Address),
            coin(party, OwnerKind::ConsensusAddress),
        ]
        .iter()
        .map(|c| builder.object(sweep_input(c).unwrap()))
        .collect::<Vec<_>>();
        builder.merge_coins(inputs[0], vec![inputs[1]]);
        builder.set_sender(Address::ZERO);
        builder.set_gas_budget(1);
        builder.set_gas_price(1);
        builder.add_gas_objects([ObjectInput::owned(Address::ZERO, 1, Digest::ZERO)]);
        let sui_sdk_types::TransactionKind::ProgrammableTransaction(ptb) =
            builder.try_build().unwrap().kind
        else {
            unreachable!()
        };
        assert_eq!(
            ptb.inputs,
            vec![
                Input::ImmutableOrOwned(ObjectReference::new(owned, 9, Digest::ZERO)),
                Input::Shared(SharedInput::new(party, 5, true)),
            ]
        );
    }

    #[tokio::test]
    async fn finalize_rejects_failed_effects_that_execute_returns() {
        use bytes::Bytes;
        use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
        use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
        use sui_rpc::proto::sui::rpc::v2::GetServiceInfoResponse;
        use sui_rpc::proto::sui::rpc::v2::GetTransactionRequest;
        use sui_rpc::proto::sui::rpc::v2::GetTransactionResponse;
        use sui_rpc::proto::sui::rpc::v2::LedgerPosition;
        use sui_rpc::proto::sui::rpc::v2::ListTransactionsRequest;
        use sui_rpc::proto::sui::rpc::v2::ListTransactionsResponse;
        use sui_rpc::proto::sui::rpc::v2::QueryEnd;
        use sui_rpc::proto::sui::rpc::v2::QueryEndReason;
        use sui_rpc::proto::sui::rpc::v2::SimulateTransactionRequest;
        use sui_rpc::proto::sui::rpc::v2::SimulateTransactionResponse;
        use sui_rpc::proto::sui::rpc::v2::TransactionEffects;
        use sui_rpc::proto::sui::rpc::v2::Watermark;
        use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerService;
        use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerServiceServer;
        use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionService;
        use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionServiceServer;

        /// The fullnode's latest checkpoint, which holds `transaction` at
        /// index 0 and nothing else.
        const TIP: u64 = 1;

        /// The watermark at the boundary just before the transaction at
        /// `(checkpoint, transaction_index)`, with the `cursor_position` that
        /// sui 1.84 and later report. `TIP` holds only the one transaction, so
        /// both boundaries this mock reports, just past that transaction and
        /// at the start of the next checkpoint, cover `TIP`.
        fn watermark(checkpoint: u64, transaction_index: u64) -> Watermark {
            let mut watermark = Watermark::default();
            watermark.cursor = Some(Bytes::from(format!("{checkpoint}:{transaction_index}")));
            watermark.checkpoint = Some(TIP);
            watermark.cursor_position = Some(
                LedgerPosition::default()
                    .with_checkpoint(checkpoint)
                    .with_transaction_index(transaction_index),
            );
            watermark
        }

        /// A fullnode at checkpoint `TIP` that simulates every transaction as
        /// `transaction`, executes it with `status`, and lists it as the
        /// first transaction of `TIP`.
        ///
        /// `execute_transaction_and_wait_for_checkpoint` reads the height,
        /// looks the transaction up, and then lists the sender's transactions
        /// from that height while it executes. It finds the transaction in
        /// that first scan and stops, so the mock serves no later scan and no
        /// subscription.
        #[derive(Clone)]
        struct Fullnode {
            transaction: Transaction,
            status: ExecutionStatus,
        }

        impl Fullnode {
            fn executed(&self, status: ExecutionStatus) -> ExecutedTransaction {
                ExecutedTransaction::default()
                    .with_digest(self.transaction.digest().to_string())
                    .with_transaction(self.transaction.clone())
                    .with_effects(TransactionEffects::default().with_status(status))
            }

            fn checkpointed(&self) -> ExecutedTransaction {
                ExecutedTransaction::default()
                    .with_digest(self.transaction.digest().to_string())
                    .with_checkpoint(TIP)
                    .with_transaction_index(0)
                    .with_timestamp(prost_types::Timestamp::default())
            }
        }

        #[tonic::async_trait]
        impl LedgerService for Fullnode {
            async fn get_service_info(
                &self,
                _request: tonic::Request<GetServiceInfoRequest>,
            ) -> Result<tonic::Response<GetServiceInfoResponse>, tonic::Status> {
                let mut response = GetServiceInfoResponse::default();
                response.checkpoint_height = Some(TIP);
                response.chain_id = Some(sui_sdk_types::Digest::ZERO.to_string());
                response.epoch = Some(0);
                Ok(tonic::Response::new(response))
            }

            /// Nothing is in a checkpoint before it is submitted, so the
            /// lookup never finds the transaction and execution always runs.
            async fn get_transaction(
                &self,
                _request: tonic::Request<GetTransactionRequest>,
            ) -> Result<tonic::Response<GetTransactionResponse>, tonic::Status> {
                Err(tonic::Status::not_found("transaction not found"))
            }

            /// Answers the stream's first scan, of checkpoint `TIP`, with the
            /// transaction and the end of the scan. Any other scan means the
            /// SDK no longer finds the transaction there, which this mock
            /// does not model.
            async fn list_transactions(
                &self,
                request: tonic::Request<ListTransactionsRequest>,
            ) -> Result<
                tonic::Response<tonic::codegen::BoxStream<ListTransactionsResponse>>,
                tonic::Status,
            > {
                let request = request.into_inner();
                if (request.start_checkpoint, request.end_checkpoint) != (Some(TIP), Some(TIP + 1))
                {
                    return Err(tonic::Status::unimplemented(format!(
                        "the mock lists only checkpoint {TIP}, not {request:?}"
                    )));
                }

                let mut found = ListTransactionsResponse::default();
                found.transaction = Some(self.checkpointed());
                found.watermark = Some(watermark(TIP, 1));
                let mut query_end = QueryEnd::default();
                query_end.reason = Some(QueryEndReason::CheckpointBound as i32);
                let mut end = ListTransactionsResponse::default();
                end.watermark = Some(watermark(TIP + 1, 0));
                end.end = Some(query_end);
                Ok(tonic::Response::new(Box::pin(futures::stream::iter([
                    Ok(found),
                    Ok(end),
                ]))))
            }
        }

        #[tonic::async_trait]
        impl TransactionExecutionService for Fullnode {
            async fn simulate_transaction(
                &self,
                _request: tonic::Request<SimulateTransactionRequest>,
            ) -> Result<tonic::Response<SimulateTransactionResponse>, tonic::Status> {
                let simulated = self.executed(ExecutionStatus::default().with_success(true));
                Ok(tonic::Response::new(
                    SimulateTransactionResponse::default().with_transaction(simulated),
                ))
            }

            async fn execute_transaction(
                &self,
                _request: tonic::Request<ExecuteTransactionRequest>,
            ) -> Result<tonic::Response<ExecuteTransactionResponse>, tonic::Status> {
                Ok(tonic::Response::new(
                    ExecuteTransactionResponse::default()
                        .with_transaction(self.executed(self.status.clone())),
                ))
            }
        }

        let signer = SimpleKeypair::from(sui_crypto::ed25519::Ed25519PrivateKey::new([7; 32]));
        let mut builder = TransactionBuilder::new();
        builder.set_sender(signer.verifying_key().derive_address());
        builder.set_gas_budget(1);
        builder.set_gas_price(1);
        builder.add_gas_objects([ObjectInput::owned(
            Address::from_static("0x1"),
            1,
            sui_sdk_types::Digest::ZERO,
        )]);
        let transaction = builder.try_build().expect("offline PTB must build");
        let digest = transaction.digest().to_string();
        let fullnode = Fullnode {
            transaction,
            status: ExecutionStatus::default().with_success(false),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TransactionExecutionServiceServer::new(fullnode.clone()))
                .add_service(LedgerServiceServer::new(fullnode))
                .serve_with_incoming(incoming),
        );
        let mut client = Client::new(format!("http://{addr}").as_str()).unwrap();

        let Err(err) = finalize(
            &mut client,
            Some(&signer),
            TransactionBuilder::new(),
            None,
            &GasOverrides::default(),
            draft_check::Caller::Cli,
            TxMode::Execute,
            Duration::from_secs(5),
        )
        .await
        else {
            panic!("finalize reported a failed transaction as executed");
        };
        assert!(
            matches!(
                err.downcast_ref::<TxFailure>(),
                Some(TxFailure::Rejected { digest: rejected, .. }) if *rejected == digest
            ),
            "{err:#}"
        );

        let hashi_ids = HashiIds {
            package_id: Address::ZERO,
            hashi_object_id: Address::ZERO,
        };
        let response = SuiTxExecutor::new(client, signer, hashi_ids, draft_check::Caller::Cli)
            .with_chain_id(sui_sdk_types::Digest::ZERO)
            .execute(TransactionBuilder::new())
            .await
            .unwrap();
        assert!(!response.transaction().effects().status().success());
    }

    #[tokio::test]
    async fn execute_refuses_a_simulation_that_rewrites_the_draft() {
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;
        use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
        use sui_rpc::proto::sui::rpc::v2::GetServiceInfoResponse;
        use sui_rpc::proto::sui::rpc::v2::GetTransactionRequest;
        use sui_rpc::proto::sui::rpc::v2::GetTransactionResponse;
        use sui_rpc::proto::sui::rpc::v2::SimulateTransactionRequest;
        use sui_rpc::proto::sui::rpc::v2::SimulateTransactionResponse;
        use sui_rpc::proto::sui::rpc::v2::TransactionEffects;
        use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerService;
        use sui_rpc::proto::sui::rpc::v2::ledger_service_server::LedgerServiceServer;
        use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionService;
        use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionServiceServer;
        use sui_sdk_types::Input;
        use sui_sdk_types::TransactionKind;

        #[derive(Clone)]
        struct Fullnode {
            simulated: Transaction,
            executed: Arc<AtomicBool>,
        }

        #[tonic::async_trait]
        impl LedgerService for Fullnode {
            async fn get_service_info(
                &self,
                _request: tonic::Request<GetServiceInfoRequest>,
            ) -> Result<tonic::Response<GetServiceInfoResponse>, tonic::Status> {
                let mut response = GetServiceInfoResponse::default();
                response.checkpoint_height = Some(1);
                response.chain_id = Some(Digest::ZERO.to_string());
                response.epoch = Some(4);
                Ok(tonic::Response::new(response))
            }

            async fn get_transaction(
                &self,
                _request: tonic::Request<GetTransactionRequest>,
            ) -> Result<tonic::Response<GetTransactionResponse>, tonic::Status> {
                Err(tonic::Status::not_found("transaction not found"))
            }
        }

        #[tonic::async_trait]
        impl TransactionExecutionService for Fullnode {
            async fn simulate_transaction(
                &self,
                _request: tonic::Request<SimulateTransactionRequest>,
            ) -> Result<tonic::Response<SimulateTransactionResponse>, tonic::Status> {
                let simulated = ExecutedTransaction::default()
                    .with_transaction(self.simulated.clone())
                    .with_effects(
                        TransactionEffects::default()
                            .with_status(ExecutionStatus::default().with_success(true)),
                    );
                Ok(tonic::Response::new(
                    SimulateTransactionResponse::default().with_transaction(simulated),
                ))
            }

            async fn execute_transaction(
                &self,
                _request: tonic::Request<ExecuteTransactionRequest>,
            ) -> Result<tonic::Response<ExecuteTransactionResponse>, tonic::Status> {
                self.executed.store(true, Ordering::SeqCst);
                Err(tonic::Status::unavailable("not executing in this test"))
            }
        }

        fn abort_reconfig() -> TransactionBuilder {
            let mut builder = TransactionBuilder::new();
            let hashi = builder.object(ObjectInput::shared(Address::from_static("0x77"), 3, true));
            let epoch = builder.pure(&7u64);
            builder.move_call(
                Function::new(
                    Address::from_static("0x99"),
                    Identifier::from_static("reconfig"),
                    Identifier::from_static("abort_reconfig"),
                ),
                vec![hashi, epoch],
            );
            builder
        }

        fn ptb(transaction: &mut Transaction) -> &mut sui_sdk_types::ProgrammableTransaction {
            match &mut transaction.kind {
                TransactionKind::ProgrammableTransaction(ptb) => ptb,
                kind => panic!("not a programmable transaction: {kind:?}"),
            }
        }

        let signer = SimpleKeypair::from(sui_crypto::ed25519::Ed25519PrivateKey::new([7; 32]));
        let mut honest = abort_reconfig();
        honest.set_sender(signer.verifying_key().derive_address());
        honest.set_gas_budget(5_000_000);
        honest.set_gas_price(1_000);
        honest.add_gas_objects([ObjectInput::owned(
            Address::from_static("0xc0"),
            2,
            Digest::ZERO,
        )]);
        let mut honest = honest.try_build().unwrap();
        honest.gas_payment.objects = vec![];
        honest.expiration = sui_sdk_types::TransactionExpiration::ValidDuring {
            min_epoch: Some(4),
            max_epoch: Some(5),
            min_timestamp: None,
            max_timestamp: None,
            chain: Digest::ZERO,
            nonce: 9,
        };

        #[derive(Clone, Copy, PartialEq)]
        enum Expect {
            Signs,
            Refused,
            CoinRefused,
        }
        type Rewrite = fn(&mut Transaction);
        let rewrites: [(Rewrite, Expect); 6] = [
            (|_| {}, Expect::Signs),
            (
                |tx| ptb(tx).inputs.push(Input::Pure(vec![1])),
                Expect::Refused,
            ),
            (
                |tx| {
                    let ptb = ptb(tx);
                    ptb.commands.push(ptb.commands[0].clone());
                },
                Expect::Refused,
            ),
            (
                |tx| tx.gas_payment.price = draft_check::MAX_GAS_PRICE + 1,
                Expect::Refused,
            ),
            (
                |tx| tx.gas_payment.budget = draft_check::budget_cap(tx.gas_payment.price) + 1,
                Expect::Refused,
            ),
            (
                |tx| {
                    tx.gas_payment.objects = vec![sui_sdk_types::ObjectReference::new(
                        Address::from_static("0xc0"),
                        2,
                        Digest::ZERO,
                    )]
                },
                Expect::CoinRefused,
            ),
        ];
        let metrics = Metrics::new(&prometheus::Registry::new());
        for (rewrite, expect) in rewrites {
            let signs = expect == Expect::Signs;
            let cli_signs = expect != Expect::Refused;
            let mut simulated = honest.clone();
            rewrite(&mut simulated);
            let fullnode = Fullnode {
                simulated,
                executed: Arc::new(AtomicBool::new(false)),
            };

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let incoming = futures::stream::unfold(listener, |listener| async move {
                let result = listener.accept().await.map(|(stream, _)| stream);
                Some((result, listener))
            });
            tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(TransactionExecutionServiceServer::new(fullnode.clone()))
                    .add_service(LedgerServiceServer::new(fullnode.clone()))
                    .serve_with_incoming(incoming),
            );
            let client = Client::new(format!("http://{addr}").as_str()).unwrap();
            let hashi_ids = HashiIds {
                package_id: Address::ZERO,
                hashi_object_id: Address::ZERO,
            };

            let err =
                SuiTxExecutor::new(client, signer.clone(), hashi_ids, draft_check::Caller::Node)
                    .with_chain_id(Digest::ZERO)
                    .execute(abort_reconfig())
                    .await
                    .unwrap_err();
            let refused = matches!(
                err.downcast_ref::<TxFailure>(),
                Some(TxFailure::NotSubmitted(inner)) if inner.downcast_ref::<Refusal>().is_some()
            );
            assert_eq!(refused, !signs, "{err:#}");
            assert_eq!(fullnode.executed.load(Ordering::SeqCst), signs, "{err:#}");

            for mode in [TxMode::SerializeUnsigned, TxMode::DryRun, TxMode::Execute] {
                fullnode.executed.store(false, Ordering::SeqCst);
                let mut client = Client::new(format!("http://{addr}").as_str()).unwrap();
                let finalized = finalize(
                    &mut client,
                    Some(&signer),
                    abort_reconfig(),
                    None,
                    &GasOverrides::default(),
                    draft_check::Caller::Cli,
                    mode,
                    Duration::from_secs(5),
                )
                .await;
                let refused = finalized.as_ref().is_err_and(|err| {
                    matches!(
                        err.downcast_ref::<TxFailure>(),
                        Some(TxFailure::NotSubmitted(inner)) if inner.downcast_ref::<Refusal>().is_some()
                    )
                });
                assert_eq!(refused, !cli_signs, "{mode:?}");
                let submitted = fullnode.executed.load(Ordering::SeqCst);
                match mode {
                    TxMode::SerializeUnsigned => {
                        assert_eq!(matches!(finalized, Ok(TxOutcome::Serialized(_))), cli_signs);
                        assert!(!submitted);
                    }
                    TxMode::DryRun => {
                        assert_eq!(
                            matches!(finalized, Ok(TxOutcome::Simulated { .. })),
                            cli_signs
                        );
                        assert!(!submitted);
                    }
                    TxMode::Execute => assert_eq!(submitted, cli_signs),
                }
            }

            let refusals_before = metrics.sui_tx_refused_total.get();
            let coin_refusals_before = metrics.sui_tx_coin_payment_refusals_total.get();
            let draft = draft_check::Draft::new(
                abort_reconfig(),
                signer.verifying_key().derive_address(),
                draft_check::Caller::Node,
            )
            .unwrap();
            let mut client = Client::new(format!("http://{addr}").as_str()).unwrap();
            let checked = checked_transaction(
                &mut client,
                &draft,
                Digest::ZERO,
                None,
                Some(&metrics),
                None,
            )
            .await;
            assert_eq!(checked.is_ok(), signs);
            assert_eq!(
                metrics.sui_tx_refused_total.get() - refusals_before,
                u64::from(expect == Expect::Refused)
            );
            assert_eq!(
                metrics.sui_tx_coin_payment_refusals_total.get() - coin_refusals_before,
                u64::from(expect == Expect::CoinRefused)
            );
        }

        let window_epochs = Arc::new(VerifiedEpochs::new(
            Arc::new(
                crate::verified_reader::CommitteeRange::new(
                    crate::verified_reader::test_support::committee(
                        2,
                        &crate::verified_reader::test_support::key(1),
                    ),
                )
                .unwrap(),
            ),
            crate::verified_reader::VerificationMode::Enforce,
            Vec::<Client>::new(),
            None,
        ));
        let fullnode = Fullnode {
            simulated: honest.clone(),
            executed: Arc::new(AtomicBool::new(false)),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TransactionExecutionServiceServer::new(fullnode))
                .serve_with_incoming(incoming),
        );
        let draft = draft_check::Draft::new(
            abort_reconfig(),
            signer.verifying_key().derive_address(),
            draft_check::Caller::Node,
        )
        .unwrap();
        let mut client = Client::new(format!("http://{addr}").as_str()).unwrap();
        let refusals_before = metrics.sui_tx_refused_total.get();
        let refused = checked_transaction(
            &mut client,
            &draft,
            Digest::ZERO,
            None,
            Some(&metrics),
            Some(&window_epochs),
        )
        .await
        .unwrap_err();
        assert_eq!(
            refused.downcast_ref::<Refusal>(),
            Some(&Refusal::WindowStartsAfterVerifiedEpoch { start: 4, epoch: 2 })
        );
        assert_eq!(metrics.sui_tx_refused_total.get() - refusals_before, 1);

        let other_chain = Digest::new([1; 32]);
        let mut simulated = honest.clone();
        simulated.expiration = sui_sdk_types::TransactionExpiration::ValidDuring {
            min_epoch: Some(0),
            max_epoch: Some(1),
            min_timestamp: None,
            max_timestamp: None,
            chain: other_chain,
            nonce: 0,
        };
        let fullnode = Fullnode {
            simulated,
            executed: Arc::new(AtomicBool::new(false)),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = futures::stream::unfold(listener, |listener| async move {
            let result = listener.accept().await.map(|(stream, _)| stream);
            Some((result, listener))
        });
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(TransactionExecutionServiceServer::new(fullnode.clone()))
                .add_service(LedgerServiceServer::new(fullnode))
                .serve_with_incoming(incoming),
        );
        let sender = signer.verifying_key().derive_address();
        let mut client = Client::new(format!("http://{addr}").as_str()).unwrap();
        let endpoint_refusal = checked_cli_transaction(
            &mut client,
            abort_reconfig(),
            sender,
            &GasOverrides::default(),
            draft_check::Caller::Cli,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                endpoint_refusal.downcast_ref::<Refusal>(),
                Some(Refusal::Expiry(_))
            ),
            "{endpoint_refusal:#}"
        );
        checked_cli_transaction(
            &mut client,
            abort_reconfig(),
            sender,
            &GasOverrides::default(),
            draft_check::Caller::Cli,
            Some(other_chain),
        )
        .await
        .unwrap();
    }
}
