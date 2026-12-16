// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use fastcrypto::groups::secp256k1::schnorr::SIGNATURE_SIZE_IN_BYTES;
use fastcrypto::traits::ToFromBytes;
use futures::StreamExt;
use hashi::cli::PAUSE_GAS_BUDGET;
use hashi::cli::PAUSE_TX_OPTIONS;
use hashi::cli::client::CreateProposalParams;
use hashi::cli::client::build_create_proposal_transaction;
use hashi::cli::client::build_vote_transaction;
use hashi::cli::client::get_proposal_type_arg;
use hashi::cli::upgrade::build_execute_proposal_transaction;
use hashi::config::Config;
use hashi::config::HashiIds;
use hashi::constants::HASHI_MAINNET_OBJECT_ID;
use hashi::constants::HASHI_MAINNET_PACKAGE_ID;
use hashi::constants::SUI_MAINNET_CHAIN_ID;
use hashi::constants::SUI_TESTNET_CHAIN_ID;
use hashi::mpc::types::CertificateV1;
use hashi::mpc::types::DealerMessagesHash;
use hashi::mpc::types::MessagesHash;
use hashi::onchain::OnchainState;
use hashi::onchain::ScrapeScope;
use hashi::onchain::TobPruneTarget;
use hashi::onchain::types::DepositConfirmationMessage;
use hashi::onchain::types::DepositRequest;
use hashi::onchain::types::OutputUtxo;
use hashi::onchain::types::Proposal;
use hashi::onchain::types::ProposalType;
use hashi::onchain::types::Utxo;
use hashi::onchain::types::UtxoId;
use hashi::sui_tx_executor::ArchiveVictim;
use hashi::sui_tx_executor::SWEEP_BOOTSTRAP_MIST;
use hashi::sui_tx_executor::SWEEP_MERGE_MAX_COINS;
use hashi::sui_tx_executor::SWEEP_PROBE_MIST;
use hashi::sui_tx_executor::SuiTxExecutor;
use hashi::sui_tx_executor::draft_check;
use hashi::sui_tx_executor::sweep_bootstrap;
use hashi::sui_tx_executor::sweep_merge;
use hashi::sui_tx_executor::sweepable_coins;
use hashi::sui_tx_executor::validator_tx_draft;
use hashi::utxo_pool::CoinSelectionParams;
use hashi::withdrawals::WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET;
use hashi::withdrawals::WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST;
use hashi::withdrawals::WithdrawalTxCommitment;
use hashi_types::committee::BLS12381AggregateSignature;
use hashi_types::committee::Bls12381PrivateKey;
use hashi_types::committee::CommitteeSignature;
use hashi_types::committee::EncryptionPrivateKey;
use hashi_types::committee::SignedMessage;
use hashi_types::move_types::ConfigValue;
use hashi_types::move_types::PresigDealerSetMessage;
use sui_crypto::simple::SimpleKeypair;
use sui_rpc::Client;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionResponse;
use sui_rpc::proto::sui::rpc::v2::ExecutionError;
use sui_rpc::proto::sui::rpc::v2::ExecutionStatus;
use sui_rpc::proto::sui::rpc::v2::GetBalanceRequest;
use sui_rpc::proto::sui::rpc::v2::execution_error::ExecutionErrorKind;
use sui_sdk_types::Address;
use sui_sdk_types::Digest;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;
use sui_sdk_types::Transaction;
use sui_sdk_types::TransactionExpiration;
use sui_sdk_types::TypeTag;
use sui_transaction_builder::Function;
use sui_transaction_builder::ObjectInput;
use sui_transaction_builder::TransactionBuilder;

struct Network {
    rpc: &'static str,
    chain_id: &'static str,
    ids: HashiIds,
}

const TESTNET: Network = Network {
    rpc: "https://fullnode.testnet.sui.io:443",
    chain_id: SUI_TESTNET_CHAIN_ID,
    ids: HashiIds {
        package_id: Address::from_static(
            "0x5e0b99c31f691742acea5de4ca1bf53c398d5639fed6503a51ffe8035dc68485",
        ),
        hashi_object_id: Address::from_static(
            "0x342e908043db6090558ed7766df95bfc3609881b2eac7edb5343dd5bb3ddd1bb",
        ),
    },
};

const MAINNET: Network = Network {
    rpc: "https://fullnode.mainnet.sui.io:443",
    chain_id: SUI_MAINNET_CHAIN_ID,
    ids: HashiIds {
        package_id: HASHI_MAINNET_PACKAGE_ID,
        hashi_object_id: HASHI_MAINNET_OBJECT_ID,
    },
};

const CONCURRENCY: usize = 4;
const CHECK_STACK_BYTES: usize = 64 * 1024 * 1024;
const RUN_DEADLINE: Duration = Duration::from_secs(9 * 60);
const RUN_GRACE: Duration = Duration::from_secs(2 * 60);
const ADVISORY_DISCOVERY: Duration = Duration::from_secs(2 * 60);
const RECORD_ATTEMPTS: usize = 3;
const MIN_FUNDING_MIST: u64 = 50_000_000;
const REPRESENTATIVES_PER_FUNDING: usize = 2;
const COIN_HOLDER_CHECKPOINTS: usize = 20;
const COIN_HOLDER_MAX_COINS: u32 = 200;
const FIXTURE_ABORTS: &[ExecutionErrorKind] = &[ExecutionErrorKind::MoveAbort];
const BOOTSTRAP_ABORTS: &[ExecutionErrorKind] = &[ExecutionErrorKind::InsufficientCoinBalance];
const MERGE_ABORTS: &[ExecutionErrorKind] = &[ExecutionErrorKind::InputObjectDeleted];
const NO_ABORTS: &[ExecutionErrorKind] = &[];
const PROBE_PATH: &str = "confirm_deposit";
const SWEEP_BOOTSTRAP: &str = "sweep_bootstrap";
const SWEEP_MERGE: &str = "sweep_merge";
const SWEEP_BOOTSTRAP_AS_COIN_HOLDER: &str = "sweep_bootstrap_as_coin_holder";
const REGISTER_FROM_THE_CLI: &str = "register_from_the_cli";
const FIRST_REGISTRATION_FROM_THE_CLI: &str = "first_registration_from_the_cli";
const REGISTER_FROM_THE_CLI_AS_VALIDATOR: &str = "register_from_the_cli_as_validator";
const CREATE_PROPOSAL_FROM_THE_CLI: &str = "create_proposal_from_the_cli";
const CREATE_PROPOSAL_FROM_THE_CLI_AS_MEMBER: &str = "create_proposal_from_the_cli_as_member";
const VOTE_FROM_THE_CLI: &str = "vote_from_the_cli";
const EXECUTE_PROPOSAL_FROM_THE_CLI: &str = "execute_proposal_from_the_cli";
const CREATE_PAUSE_FROM_THE_MONITOR: &str = "create_pause_from_the_monitor";
const VOTE_PAUSE_FROM_THE_MONITOR: &str = "vote_pause_from_the_monitor";
const EXECUTE_PAUSE_FROM_THE_MONITOR: &str = "execute_pause_from_the_monitor";

#[test]
#[ignore = "simulates against Sui testnet"]
fn every_signing_path_passes_the_check_on_testnet() {
    check_on_a_large_stack(&TESTNET);
}

#[test]
#[ignore = "simulates against Sui mainnet"]
fn every_signing_path_passes_the_check_on_mainnet() {
    check_on_a_large_stack(&MAINNET);
}

fn check_on_a_large_stack(network: &'static Network) {
    let checker = std::thread::Builder::new()
        .stack_size(CHECK_STACK_BYTES)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    tokio::time::timeout(
                        RUN_DEADLINE + RUN_GRACE,
                        check_every_signing_path(network),
                    )
                    .await
                    .expect("the check outran its deadline")
                });
        })
        .unwrap();
    if let Err(panic) = checker.join() {
        std::panic::resume_unwind(panic);
    }
}

fn retryable(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<tonic::Status>())
        .any(|status| {
            matches!(
                status.code(),
                tonic::Code::Unavailable
                    | tonic::Code::ResourceExhausted
                    | tonic::Code::DeadlineExceeded
                    | tonic::Code::Unknown
                    | tonic::Code::Internal
                    | tonic::Code::Cancelled
            )
        })
}

static RETRIES: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct PastDeadline;

impl std::fmt::Display for PastDeadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("past the deadline")
    }
}

impl std::error::Error for PastDeadline {}

async fn retry<T, Fut: Future<Output = anyhow::Result<T>>>(
    deadline: Instant,
    mut call: impl FnMut() -> Fut,
) -> anyhow::Result<T> {
    let mut backoff = Duration::from_secs(1);
    loop {
        if Instant::now() >= deadline {
            return Err(PastDeadline.into());
        }
        match call().await {
            Err(error) if retryable(&error) && Instant::now() + backoff < deadline => {
                RETRIES.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
            result => return result,
        }
    }
}

async fn before<T>(
    deadline: Instant,
    work: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    tokio::time::timeout_at(deadline.into(), work)
        .await
        .unwrap_or_else(|_| Err(PastDeadline.into()))
}

type Recorded = (&'static str, Result<draft_check::Draft, String>);

fn drafted(
    path: &'static str,
    sender: Address,
    built: anyhow::Result<TransactionBuilder>,
) -> Recorded {
    drafted_as(path, sender, draft_check::Caller::Node, built)
}

fn drafted_as(
    path: &'static str,
    sender: Address,
    caller: draft_check::Caller,
    built: anyhow::Result<TransactionBuilder>,
) -> Recorded {
    (
        path,
        built
            .and_then(|builder| draft_check::Draft::new(builder, sender, caller))
            .map_err(|e| format!("{e:#}")),
    )
}

fn planned_call(
    path: &'static str,
    sender: Address,
    calls: anyhow::Result<Vec<(TransactionBuilder, &'static str)>>,
) -> Recorded {
    let call = calls.and_then(|calls| {
        calls
            .into_iter()
            .find_map(|(builder, function)| (function == path).then_some(builder))
            .ok_or_else(|| anyhow::anyhow!("no {path} call planned"))
    });
    drafted(path, sender, call)
}

fn validator_drafted(
    path: &'static str,
    draft: anyhow::Result<Option<draft_check::Draft>>,
) -> Recorded {
    (
        path,
        draft
            .map_err(|e| format!("{e:#}"))
            .and_then(|draft| draft.ok_or_else(|| "nothing to register".to_owned())),
    )
}

fn fixture_config(network: &Network, validator: Address) -> Config {
    let mut config = Config::new_for_testing();
    config.validator_address = Some(validator);
    config.hashi_ids = Some(network.ids);
    config.sui_chain_id = Some(network.chain_id.to_owned());
    config
}

async fn cli_registration_as(
    network: &Network,
    client: &Client,
    validator: Address,
) -> anyhow::Result<draft_check::Draft> {
    let call_package =
        hashi::cli::commands::resolve_latest_enabled_package(network.rpc, network.ids).await?;
    validator_tx_draft(
        &mut client.clone(),
        &network.ids,
        call_package,
        &fixture_config(network, validator),
        Some(Address::from_static("0x0e")),
        None,
        None,
        None,
        true,
        draft_check::Caller::Cli,
        None,
    )
    .await?
    .ok_or_else(|| anyhow::anyhow!("nothing to register"))
}

fn withdrawal_minimum_proposal() -> CreateProposalParams {
    CreateProposalParams::UpdateConfig {
        key: "bitcoin_withdrawal_minimum".to_owned(),
        value: ConfigValue::U64(30_000),
        metadata: vec![],
    }
}

async fn cli_proposal_as(
    network: &Network,
    client: &Client,
    call_package: Address,
    validator: Address,
    signer: Address,
) -> anyhow::Result<draft_check::Draft> {
    let version = hashi::cli::client::fetch_initial_shared_version(
        &mut client.clone(),
        network.ids.hashi_object_id,
    )
    .await?;
    draft_check::Draft::new(
        build_create_proposal_transaction(
            network.ids,
            version,
            call_package,
            validator,
            withdrawal_minimum_proposal(),
        ),
        signer,
        draft_check::Caller::Cli,
    )
}

async fn monitor_pause_as(
    network: &Network,
    client: &Client,
    call_package: Address,
    validator: Address,
    signer: Address,
) -> anyhow::Result<[draft_check::Draft; 3]> {
    let version = hashi::cli::client::fetch_initial_shared_version(
        &mut client.clone(),
        network.ids.hashi_object_id,
    )
    .await?;
    let proposal = Address::from_static("0x1d");
    let pause = |builder| {
        draft_check::Draft::new(builder, signer, PAUSE_TX_OPTIONS.caller)
            .map(|draft| draft.with_gas(PAUSE_TX_OPTIONS.gas_overrides()))
    };
    Ok([
        pause(build_create_proposal_transaction(
            network.ids,
            version,
            call_package,
            validator,
            CreateProposalParams::EmergencyPause {
                pause: true,
                metadata: vec![],
            },
        ))?,
        pause(build_vote_transaction(
            network.ids,
            version,
            call_package,
            validator,
            proposal,
            get_proposal_type_arg(network.ids.package_id, &ProposalType::EmergencyPause)?,
        ))?,
        pause(build_execute_proposal_transaction(
            network.ids,
            version,
            proposal,
            call_package,
            "emergency_pause",
        )?)?,
    ])
}

fn signed<T: hashi_types::intent::IntentMessage>(epoch: u64, message: T) -> SignedMessage<T> {
    SignedMessage::new(
        epoch,
        message,
        BLS12381AggregateSignature::default().as_bytes(),
        &[1],
    )
    .unwrap()
}

fn distinct_signatures(count: usize) -> Vec<Vec<u8>> {
    (0..count as u64)
        .map(|index| {
            let mut signature = vec![0; SIGNATURE_SIZE_IN_BYTES];
            signature[..8].copy_from_slice(&index.to_le_bytes());
            signature
        })
        .collect()
}

fn certificate(epoch: u64) -> CommitteeSignature {
    signed(
        epoch,
        PresigDealerSetMessage {
            epoch,
            batch_index: 0,
            dealer_set_digest: vec![0; 32],
        },
    )
    .into_parts()
    .0
}

fn dealer_certificate(epoch: u64) -> hashi::mpc::types::DealerCertificate {
    signed(
        epoch,
        DealerMessagesHash {
            dealer_address: Address::from_static("0xd1"),
            messages_hash: MessagesHash::from([7; 32]),
        },
    )
}

async fn record_node_drafts(
    network: &Network,
    reader: &OnchainState,
    client: &Client,
    validator: Address,
) -> Vec<Recorded> {
    let signer = SimpleKeypair::from(sui_crypto::ed25519::Ed25519PrivateKey::new([7; 32]));
    let sender = signer.verifying_key().derive_address();
    let mut executor = SuiTxExecutor::new(
        client.clone(),
        signer,
        network.ids,
        draft_check::Caller::Node,
    )
    .with_onchain_state(reader)
    .with_chain_id(network.chain_id.parse().unwrap());
    let epoch = reader.epoch();
    let id = Address::from_static("0x1d");
    let txid = Address::from_static("0x7d");
    let utxo_id = UtxoId {
        txid: txid.into(),
        vout: 0,
    };
    let utxo = Utxo {
        id: utxo_id,
        amount: 10_000,
        derivation_path: None,
    };
    let deposit = DepositRequest {
        id,
        sender: id,
        created_timestamp_ms: 0,
        sui_tx_digest: Digest::ZERO,
        utxo: utxo.clone(),
        approval_cert: None,
        approved_timestamp_ms: None,
        confirmed_timestamp_ms: None,
    };
    let cert = certificate(epoch);
    let config = fixture_config(network, validator);
    let newcomer = fixture_config(network, Address::from_static("0xf1"));
    let signatures = distinct_signatures(config.mpc_signing_chunk_size());
    let guardian_signatures = distinct_signatures(CoinSelectionParams::DEFAULT_MAX_INPUTS);
    let indices = (0..signatures.len() as u64).collect::<Vec<_>>();
    let encryption_key = EncryptionPrivateKey::new(&mut rand::thread_rng()).public_key();
    let signing_key = Bls12381PrivateKey::generate(&mut rand::thread_rng());
    let large_archive = WITHDRAWAL_ARCHIVE_RUNTIME_OBJECT_BUDGET
        / WITHDRAWAL_ARCHIVE_RUNTIME_OBJECTS_PER_REQUEST
        + 1;
    let cli_package =
        hashi::cli::commands::resolve_latest_enabled_package(network.rpc, network.ids).await;
    let mut validator_client = client.clone();
    let mut cli_client = client.clone();
    let call_package = executor.active_call_package_id();
    let hashi_version = executor
        .hashi_initial_shared_version()
        .await
        .map_err(|e| format!("{e:#}"));

    let mut drafts = vec![
        drafted(
            "approve_deposit",
            sender,
            executor
                .build_approve_deposit(
                    &deposit,
                    signed(
                        epoch,
                        DepositConfirmationMessage {
                            request_id: id,
                            utxo: utxo.clone(),
                        },
                    ),
                )
                .await,
        ),
        drafted(PROBE_PATH, sender, executor.build_confirm_deposit(id).await),
        drafted(
            "delete_expired_deposit_requests",
            sender,
            executor
                .build_delete_expired_deposit_requests(std::slice::from_ref(&deposit))
                .await,
        ),
        drafted(
            "create_deposit_request",
            sender,
            executor
                .build_create_deposit_request(txid, 0, 10_000, None)
                .await,
        ),
        drafted(
            "create_deposit_requests_batch",
            sender,
            executor
                .build_create_deposit_requests_batch(txid, &[(0, 10_000)], None)
                .await,
        ),
        drafted(
            "create_deposit_requests_multi",
            sender,
            executor
                .build_create_deposit_requests_multi(&[(txid, 0, 10_000)], None)
                .await,
        ),
        drafted(
            "start_reconfig",
            sender,
            executor.build_start_reconfig().await,
        ),
        drafted(
            "abort_reconfig",
            sender,
            executor.build_abort_reconfig(epoch).await,
        ),
        drafted(
            "end_reconfig",
            sender,
            executor
                .build_end_reconfig(&[0; 96], &cert, Some(&cert))
                .await,
        ),
        drafted(
            "reallocate_presigs",
            sender,
            executor.build_reallocate_presigs(&id).await,
        ),
        validator_drafted(
            "register_or_update_validator",
            validator_tx_draft(
                &mut validator_client,
                &network.ids,
                call_package,
                &config,
                None,
                Some(sender),
                Some(&encryption_key),
                Some(&signing_key),
                false,
                draft_check::Caller::Node,
                None,
            )
            .await,
        ),
        match &cli_package {
            Ok(cli_package) => validator_drafted(
                REGISTER_FROM_THE_CLI,
                validator_tx_draft(
                    &mut cli_client,
                    &network.ids,
                    *cli_package,
                    &config,
                    Some(Address::from_static("0x0e")),
                    Some(sender),
                    None,
                    None,
                    true,
                    draft_check::Caller::Cli,
                    None,
                )
                .await,
            ),
            Err(e) => (REGISTER_FROM_THE_CLI, Err(format!("{e:#}"))),
        },
        match &cli_package {
            Ok(cli_package) => validator_drafted(
                FIRST_REGISTRATION_FROM_THE_CLI,
                validator_tx_draft(
                    &mut cli_client,
                    &network.ids,
                    *cli_package,
                    &newcomer,
                    Some(Address::from_static("0x0e")),
                    Some(sender),
                    None,
                    None,
                    true,
                    draft_check::Caller::Cli,
                    None,
                )
                .await,
            ),
            Err(e) => (FIRST_REGISTRATION_FROM_THE_CLI, Err(format!("{e:#}"))),
        },
        drafted(
            "submit_dkg_cert",
            sender,
            executor
                .build_submit_certificate(&CertificateV1::Dkg(dealer_certificate(epoch)))
                .await,
        ),
        drafted(
            "submit_rotation_cert",
            sender,
            executor
                .build_submit_certificate(&CertificateV1::Rotation(dealer_certificate(epoch)))
                .await,
        ),
        drafted(
            "submit_nonce_cert",
            sender,
            executor
                .build_submit_certificate(&CertificateV1::NonceGeneration {
                    batch_index: 0,
                    cert: dealer_certificate(epoch),
                    timestamp_ms: 0,
                })
                .await,
        ),
        drafted(
            "approve_withdrawal_request",
            sender,
            executor.build_approve_withdrawal_request(id, &cert).await,
        ),
        drafted(
            "commit_withdrawal_tx",
            sender,
            executor
                .build_commit_withdrawal_tx(
                    &WithdrawalTxCommitment {
                        request_ids: vec![id],
                        selected_utxos: (0..CoinSelectionParams::DEFAULT_MAX_INPUTS as u32)
                            .map(|vout| UtxoId {
                                txid: txid.into(),
                                vout,
                            })
                            .collect(),
                        outputs: vec![OutputUtxo {
                            amount: 10_000,
                            bitcoin_address: vec![0; 22],
                        }],
                        txid: txid.into(),
                    },
                    &cert,
                )
                .await,
        ),
        drafted(
            "submit_presig_dealer_set",
            sender,
            executor
                .build_submit_presig_dealer_set(
                    &PresigDealerSetMessage {
                        epoch,
                        batch_index: 0,
                        dealer_set_digest: vec![0; 32],
                    },
                    &cert,
                )
                .await,
        ),
        drafted(
            "commit_input_signatures",
            sender,
            executor
                .build_commit_input_signatures(&id, &indices, &signatures, &cert)
                .await,
        ),
        drafted(
            "finalize_withdrawal",
            sender,
            executor
                .build_finalize_withdrawal(&id, &guardian_signatures, &cert)
                .await,
        ),
        drafted(
            "cancel_withdrawal",
            sender,
            executor.build_cancel_withdrawal(&id).await,
        ),
        drafted(
            "confirm_withdrawal",
            sender,
            executor.build_confirm_withdrawal(&id, &cert).await,
        ),
        drafted(
            "cleanup_spent_utxos",
            sender,
            executor.build_cleanup_spent_utxos(&[utxo_id]).await,
        ),
        planned_call(
            "archive_confirmed_withdrawals",
            sender,
            executor
                .build_archive_confirmed_withdrawals(&[ArchiveVictim {
                    txn_id: id,
                    request_ids: vec![id],
                }])
                .await,
        ),
        planned_call(
            "archive_withdrawal_requests",
            sender,
            executor
                .build_archive_confirmed_withdrawals(&[ArchiveVictim {
                    txn_id: id,
                    request_ids: vec![id; large_archive],
                }])
                .await,
        ),
        planned_call(
            "finish_archive_withdrawal_txns",
            sender,
            executor
                .build_archive_confirmed_withdrawals(&[ArchiveVictim {
                    txn_id: id,
                    request_ids: vec![id; large_archive],
                }])
                .await,
        ),
        (
            "destroy_key_gen_certs",
            hashi_version.clone().and_then(|version| {
                draft_check::Draft::new(
                    executor.build_destroy_tob_chunk(
                        &[TobPruneTarget::KeyGen { epoch }],
                        call_package,
                        version,
                    ),
                    sender,
                    draft_check::Caller::Node,
                )
                .map_err(|e| format!("{e:#}"))
            }),
        ),
        (
            "destroy_nonce_certs",
            hashi_version.clone().and_then(|version| {
                draft_check::Draft::new(
                    executor.build_destroy_tob_chunk(
                        &[TobPruneTarget::NonceBatch {
                            epoch,
                            batch_index: 0,
                        }],
                        call_package,
                        version,
                    ),
                    sender,
                    draft_check::Caller::Node,
                )
                .map_err(|e| format!("{e:#}"))
            }),
        ),
    ];

    let proposals = [
        ProposalType::UpdateConfig,
        ProposalType::UpdateEpochConfig,
        ProposalType::AddConfig,
        ProposalType::EnableVersion,
        ProposalType::DisableVersion,
        ProposalType::Upgrade,
        ProposalType::EmergencyPause,
        ProposalType::IgnoreMember,
    ]
    .into_iter()
    .map(|proposal_type| Proposal {
        id,
        timestamp_ms: 0,
        proposal_type,
    })
    .collect::<Vec<_>>();
    let package_versions = reader.state().package_versions().clone();
    let deletion =
        hashi::leader::expired_proposals_deletion(&mut executor, &package_versions, &proposals)
            .await
            .map_err(|e| format!("{e:#}"))
            .and_then(|built| built.ok_or_else(|| "nothing to delete".to_owned()))
            .and_then(|(builder, _)| {
                draft_check::Draft::new(builder, executor.sender(), draft_check::Caller::Node)
                    .map_err(|e| format!("{e:#}"))
            });
    drafts.push(("delete_expired_proposals", deletion));

    let cli_paths = [
        CREATE_PROPOSAL_FROM_THE_CLI,
        VOTE_FROM_THE_CLI,
        EXECUTE_PROPOSAL_FROM_THE_CLI,
    ];
    match hashi_version {
        Ok(version) => {
            let built: [anyhow::Result<TransactionBuilder>; 3] = [
                Ok(build_create_proposal_transaction(
                    network.ids,
                    version,
                    call_package,
                    validator,
                    withdrawal_minimum_proposal(),
                )),
                Ok(build_vote_transaction(
                    network.ids,
                    version,
                    call_package,
                    validator,
                    id,
                    TypeTag::Struct(Box::new(StructTag::new(
                        network.ids.package_id,
                        Identifier::from_static("update_config"),
                        Identifier::from_static("UpdateConfig"),
                        vec![],
                    ))),
                )),
                build_execute_proposal_transaction(
                    network.ids,
                    version,
                    id,
                    call_package,
                    "update_config",
                ),
            ];
            drafts.extend(
                cli_paths
                    .into_iter()
                    .zip(built)
                    .map(|(path, built)| drafted_as(path, sender, draft_check::Caller::Cli, built)),
            );
        }
        Err(e) => drafts.extend(cli_paths.map(|path| (path, Err(e.clone())))),
    }
    drafts
}

#[derive(Debug)]
enum Outcome {
    Passed {
        aborted: Option<ExecutionErrorKind>,
        payment: String,
    },
    Refused(draft_check::Refusal),
    Undecodable(String),
    UnexpectedStatus(String),
    Failed(String),
    NotRun,
}

fn describe_payment(transaction: &Transaction) -> String {
    let expiry = match &transaction.expiration {
        TransactionExpiration::None => "no expiry",
        TransactionExpiration::Epoch(_) => "epoch",
        TransactionExpiration::ValidDuring { .. } => "ValidDuring",
        TransactionExpiration::Validity { .. } => "Validity",
        _ => "unknown expiry",
    };
    match transaction.gas_payment.objects.len() {
        0 => format!("address balance, {expiry}"),
        coins => format!("{coins} coins, {expiry}"),
    }
}

async fn simulate_and_check(
    client: Client,
    draft: draft_check::Draft,
    aborts: &[ExecutionErrorKind],
    chain: Digest,
    epoch: u64,
    deadline: Instant,
) -> Outcome {
    let response = match retry(deadline, || {
        let mut client = client.clone();
        let request = draft_check::simulation_request(&draft);
        async move {
            Ok(client
                .execution_client()
                .simulate_transaction(request)
                .await?
                .into_inner())
        }
    })
    .await
    {
        Ok(response) => response,
        Err(e) if e.is::<PastDeadline>() => return Outcome::NotRun,
        Err(e) => return Outcome::Failed(format!("{e:#}")),
    };
    let status = response.transaction().effects().status();
    let Some(success) = status.success_opt() else {
        return Outcome::UnexpectedStatus("no execution status".to_owned());
    };
    let transaction = match response
        .transaction()
        .transaction()
        .bcs()
        .deserialize::<Transaction>()
    {
        Ok(transaction) => transaction,
        Err(e) => return Outcome::Undecodable(e.to_string()),
    };
    if let Err(refusal) = draft_check::check(&draft, chain, Some(epoch), &transaction) {
        return Outcome::Refused(refusal);
    }
    let raw_kind = status.error().kind;
    let kind = raw_kind.and_then(|kind| ExecutionErrorKind::try_from(kind).ok());
    if !success && !kind.is_some_and(|kind| aborts.contains(&kind)) {
        let kind = match (kind, raw_kind) {
            (Some(kind), _) => kind.as_str_name().to_owned(),
            (None, Some(raw_kind)) => format!("unknown kind {raw_kind}"),
            (None, None) => "no error kind".to_owned(),
        };
        return Outcome::UnexpectedStatus(format!(
            "aborted with {kind}: {}",
            status.error().description_opt().unwrap_or_default()
        ));
    }
    Outcome::Passed {
        aborted: kind.filter(|_| !success),
        payment: describe_payment(&transaction),
    }
}

async fn balances(
    client: &Client,
    owner: Address,
    deadline: Instant,
) -> anyhow::Result<(u64, u64)> {
    let balance = retry(deadline, || {
        let mut client = client.clone();
        async move {
            Ok(client
                .state_client()
                .get_balance(
                    GetBalanceRequest::default()
                        .with_owner(owner)
                        .with_coin_type(StructTag::sui()),
                )
                .await?
                .into_inner()
                .balance
                .take()
                .unwrap_or_default())
        }
    })
    .await?;
    Ok((balance.address_balance(), balance.coin_balance()))
}

fn bootstraps_with_coins_alone((address_balance, coin_balance): (u64, u64)) -> bool {
    address_balance == 0 && coin_balance >= MIN_FUNDING_MIST
}

async fn coin_holder(client: &Client, deadline: Instant) -> anyhow::Result<Option<Address>> {
    use sui_rpc::proto::sui::rpc::v2::GetCheckpointRequest;
    use sui_rpc::proto::sui::rpc::v2::ListOwnedObjectsRequest;

    let mask = FieldMask::from_paths(["sequence_number", "transactions.transaction.gas_payment"]);
    let mut sequence_number = None;
    let mut seen = BTreeSet::from([Address::ZERO]);
    for _ in 0..COIN_HOLDER_CHECKPOINTS {
        let checkpoint = retry(deadline, || {
            let mut client = client.clone();
            let request = sequence_number
                .map_or_else(GetCheckpointRequest::default, |sequence_number| {
                    GetCheckpointRequest::default().with_sequence_number(sequence_number)
                })
                .with_read_mask(mask.clone());
            async move {
                Ok(client
                    .ledger_client()
                    .get_checkpoint(request)
                    .await?
                    .into_inner()
                    .checkpoint
                    .unwrap_or_default())
            }
        })
        .await?;
        for transaction in checkpoint.transactions() {
            let payment = transaction.transaction().gas_payment();
            let Ok(owner) = payment.owner().parse::<Address>() else {
                continue;
            };
            if payment.objects.is_empty() || !seen.insert(owner) {
                continue;
            }
            if !bootstraps_with_coins_alone(balances(client, owner, deadline).await?) {
                continue;
            }
            let page = retry(deadline, || {
                let mut client = client.clone();
                async move {
                    Ok(client
                        .state_client()
                        .list_owned_objects(
                            ListOwnedObjectsRequest::default()
                                .with_owner(owner)
                                .with_object_type(StructTag::coin(StructTag::sui().into()))
                                .with_page_size(COIN_HOLDER_MAX_COINS),
                        )
                        .await?
                        .into_inner())
                }
            })
            .await?;
            if page.next_page_token.is_none() {
                return Ok(Some(owner));
            }
        }
        sequence_number = Some(checkpoint.sequence_number().saturating_sub(1));
    }
    Ok(None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Funding {
    address_balance: bool,
    coins: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grading {
    FailsWhenOverAThirdOfAClassFails,
    Warns,
}

struct Job {
    path: &'static str,
    signer: Address,
    funding: Funding,
    grading: Grading,
    aborts: &'static [ExecutionErrorKind],
    draft: draft_check::Draft,
}

fn sweep_job(
    path: &'static str,
    owner: Address,
    funding: Funding,
    aborts: &'static [ExecutionErrorKind],
    builder: TransactionBuilder,
) -> anyhow::Result<Job> {
    Ok(Job {
        path,
        signer: owner,
        funding,
        grading: Grading::Warns,
        aborts,
        draft: draft_check::Draft::new(builder, owner, draft_check::Caller::Sweep)?,
    })
}

async fn merge_job(
    client: &Client,
    owner: Address,
    funding: Funding,
    deadline: Instant,
) -> anyhow::Result<Option<Job>> {
    let coins = retry(deadline, || {
        let mut client = client.clone();
        async move { sweepable_coins(&mut client, owner).await }
    })
    .await?;
    if coins.is_empty() {
        return Ok(None);
    }
    let chunk = coins.into_iter().take(SWEEP_MERGE_MAX_COINS).collect();
    sweep_job(
        SWEEP_MERGE,
        owner,
        funding,
        MERGE_ABORTS,
        sweep_merge(owner, chunk),
    )
    .map(Some)
}

type Simulated = (&'static str, Address, Funding, Grading, Outcome);

#[derive(Default)]
struct Graded {
    failures: Vec<String>,
    warnings: Vec<String>,
    payments: BTreeMap<(&'static str, String), usize>,
}

fn grade(outcomes: &[Simulated]) -> Graded {
    let mut graded = Graded::default();
    let mut runs = BTreeMap::<(&str, Funding), (Grading, usize)>::new();
    let mut errors = BTreeMap::<(&str, Funding), Vec<String>>::new();
    let mut not_run = BTreeMap::<&str, usize>::new();
    for (path, signer, funding, grading, outcome) in outcomes {
        if !matches!(outcome, Outcome::NotRun) {
            runs.entry((*path, *funding)).or_insert((*grading, 0)).1 += 1;
        }
        match outcome {
            Outcome::Passed { aborted, payment } => {
                let execution = aborted.map_or("executed".to_owned(), |kind| {
                    format!("aborted with {}", kind.as_str_name())
                });
                *graded
                    .payments
                    .entry((*path, format!("{payment}, {execution}")))
                    .or_default() += 1;
            }
            Outcome::Refused(refusal) => graded
                .failures
                .push(format!("{path} as {signer}: {refusal}")),
            Outcome::Undecodable(error) => graded.failures.push(format!(
                "{path} as {signer}: undecodable simulated transaction: {error}"
            )),
            Outcome::UnexpectedStatus(status) => graded
                .failures
                .push(format!("{path} as {signer}: {status}")),
            Outcome::Failed(error) => errors
                .entry((*path, *funding))
                .or_default()
                .push(format!("{signer}: {error}")),
            Outcome::NotRun => *not_run.entry(*path).or_default() += 1,
        }
    }
    if !not_run.is_empty() {
        let skipped = not_run
            .iter()
            .map(|(path, count)| format!("{path} ({count})"))
            .collect::<Vec<_>>()
            .join(", ");
        graded.failures.push(format!(
            "simulations not run, past the run deadline: {skipped}"
        ));
    }
    for ((path, funding), class_errors) in errors {
        let (grading, count) = runs[&(path, funding)];
        let report = format!(
            "{path} failed for {} of {count} signers funded by {funding:?}:\n  {}",
            class_errors.len(),
            class_errors.join("\n  ")
        );
        if grading == Grading::FailsWhenOverAThirdOfAClassFails && class_errors.len() * 3 > count {
            graded.failures.push(report);
        } else {
            graded.warnings.push(report);
        }
    }
    graded
}

async fn check_every_signing_path(network: &Network) {
    hashi::init_crypto_provider();
    let deadline = Instant::now() + RUN_DEADLINE;
    let reader = retry(deadline, || {
        OnchainState::new_reader(network.rpc, network.ids, None, ScrapeScope::GovernanceOnly)
    })
    .await
    .unwrap();
    let client = hashi::sui_rpc_client::new_sui_rpc_client(network.rpc).unwrap();
    let chain: Digest = network.chain_id.parse().unwrap();
    let chain_id = retry(deadline, || {
        let mut client = client.clone();
        async move { hashi::sui_rpc_client::fetch_sui_chain_id(&mut client).await }
    })
    .await
    .unwrap();
    assert_eq!(chain_id, network.chain_id);
    let epoch = retry(deadline, || {
        let mut client = client.clone();
        async move { hashi::sui_rpc_client::fetch_sui_epoch(&mut client).await }
    })
    .await
    .unwrap();
    let members = reader.committee_members();
    let validator = *members
        .first()
        .expect("the network has committee members")
        .validator_address();
    let operators = members
        .iter()
        .map(|member| match *member.operator_address() {
            Address::ZERO => *member.validator_address(),
            operator => operator,
        })
        .collect::<BTreeSet<_>>();
    let member_addresses = members
        .iter()
        .flat_map(|member| [*member.validator_address(), *member.operator_address()])
        .filter(|address| *address != Address::ZERO)
        .collect::<BTreeSet<_>>();

    let mut recorded = record_node_drafts(network, &reader, &client, validator).await;
    let mut backoff = Duration::from_secs(2);
    for _ in 1..RECORD_ATTEMPTS {
        if recorded.iter().all(|(_, drafted)| drafted.is_ok())
            || Instant::now() + backoff >= deadline
        {
            break;
        }
        tokio::time::sleep(backoff).await;
        backoff *= 2;
        let retried = record_node_drafts(network, &reader, &client, validator).await;
        for (slot, again) in recorded.iter_mut().zip(retried) {
            if slot.1.is_err() {
                *slot = again;
            }
        }
    }
    let mut failures = recorded
        .iter()
        .filter_map(|(path, drafted)| drafted.as_ref().err().map(|e| format!("{path}: {e}")))
        .collect::<Vec<_>>();
    let version_support = reader.version_support();
    if version_support.must_halt() {
        failures.push(format!(
            "this build supports no package version enabled on chain: {version_support:?}"
        ));
    }
    let mut warnings = vec![];

    let mut balance_of = BTreeMap::new();
    for (index, address) in member_addresses.iter().enumerate() {
        if Instant::now() >= deadline {
            failures.push(format!(
                "{} member balances unread: past the run deadline",
                member_addresses.len() - index
            ));
            break;
        }
        match balances(&client, *address, deadline).await {
            Ok(balance) => {
                balance_of.insert(*address, balance);
            }
            Err(e) if operators.contains(address) => {
                failures.push(format!("balance of {address} unread: {e:#}"))
            }
            Err(e) => warnings.push(format!("balance of {address} unread: {e:#}")),
        }
    }
    let funding_of = |(address_balance, coin_balance): (u64, u64)| Funding {
        address_balance: address_balance >= MIN_FUNDING_MIST,
        coins: coin_balance >= MIN_FUNDING_MIST,
    };

    let mut advisory = vec![];
    let mut coin_only_bootstrap = false;
    for (address, &balance) in &balance_of {
        let funding = funding_of(balance);
        if funding.coins && balance.0 < SWEEP_BOOTSTRAP_MIST {
            match sweep_job(
                SWEEP_BOOTSTRAP,
                *address,
                funding,
                BOOTSTRAP_ABORTS,
                sweep_bootstrap(*address, SWEEP_PROBE_MIST),
            ) {
                Ok(job) => {
                    coin_only_bootstrap |= bootstraps_with_coins_alone(balance);
                    advisory.push(job);
                }
                Err(e) => warnings.push(format!("sweep bootstrap of {address} not drafted: {e:#}")),
            }
        }
    }
    let advisory_deadline = deadline.min(Instant::now() + ADVISORY_DISCOVERY);
    let mergeable = balance_of
        .iter()
        .filter(|(_, (address_balance, coin_balance))| {
            *address_balance >= MIN_FUNDING_MIST && *coin_balance > 0
        })
        .collect::<Vec<_>>();
    for (index, (address, &balance)) in mergeable.iter().copied().enumerate() {
        if Instant::now() >= advisory_deadline {
            warnings.push(format!(
                "stopped drafting merges with {} member addresses left: past the advisory deadline",
                mergeable.len() - index
            ));
            break;
        }
        match before(
            advisory_deadline,
            merge_job(&client, *address, funding_of(balance), advisory_deadline),
        )
        .await
        {
            Ok(job) => advisory.extend(job),
            Err(e) => warnings.push(format!("coin merge of {address} not drafted: {e:#}")),
        }
    }
    if !advisory.iter().any(|job| job.path == SWEEP_MERGE) {
        warnings.push(format!(
            "no {SWEEP_MERGE} was drafted, so it went unchecked"
        ));
    }

    let mut jobs = vec![];
    let mut underfunded = vec![];
    let mut classes = BTreeMap::<Funding, Vec<(u64, Address)>>::new();
    for operator in &operators {
        let Some(&balance) = balance_of.get(operator) else {
            continue;
        };
        let funding = funding_of(balance);
        if !funding.address_balance {
            underfunded.push(*operator);
            continue;
        }
        classes
            .entry(funding)
            .or_default()
            .push((balance.0, *operator));
    }
    for (funding, class) in &mut classes {
        class.sort_by(|a, b| b.cmp(a));
        for (rank, (_, operator)) in class.iter().enumerate() {
            for (path, drafted) in &recorded {
                if let Ok(draft) = drafted
                    && (*path == PROBE_PATH || rank < REPRESENTATIVES_PER_FUNDING)
                {
                    jobs.push(Job {
                        path,
                        signer: *operator,
                        funding: *funding,
                        grading: Grading::FailsWhenOverAThirdOfAClassFails,
                        aborts: FIXTURE_ABORTS,
                        draft: draft.with_sender(*operator),
                    });
                }
            }
        }
    }
    if !recorded
        .iter()
        .any(|(path, drafted)| *path == PROBE_PATH && drafted.is_ok())
    {
        failures.push(format!(
            "{PROBE_PATH} was not drafted, so operators beyond each class's representatives went unchecked"
        ));
    }
    if classes.is_empty() {
        failures.push(format!(
            "no operator was read as holding {MIN_FUNDING_MIST} MIST in its address balance, so no node \
             path was checked"
        ));
    }
    let coin_paid_validator = members
        .iter()
        .filter_map(|member| {
            let address = *member.validator_address();
            let (address_balance, coin_balance) = *balance_of.get(&address)?;
            (address_balance == 0 && coin_balance >= MIN_FUNDING_MIST)
                .then_some((coin_balance, address))
        })
        .max();
    match coin_paid_validator {
        Some((_, cli_signer)) => match before(
            advisory_deadline,
            retry(advisory_deadline, || {
                cli_registration_as(network, &client, cli_signer)
            }),
        )
        .await
        {
            Ok(draft) => advisory.push(Job {
                path: REGISTER_FROM_THE_CLI_AS_VALIDATOR,
                signer: cli_signer,
                funding: funding_of(balance_of[&cli_signer]),
                grading: Grading::Warns,
                aborts: FIXTURE_ABORTS,
                draft,
            }),
            Err(e) => warnings.push(format!(
                "{REGISTER_FROM_THE_CLI_AS_VALIDATOR} not drafted: {e:#}"
            )),
        },
        None => warnings.push(format!(
            "no member validator was read as holding {MIN_FUNDING_MIST} MIST in coins and nothing \
             in its address balance, so the CLI's validator-signed registration went unchecked"
        )),
    }
    let committee = reader.current_committee();
    let seated_signers = || {
        members
            .iter()
            .filter(|member| {
                committee.as_ref().is_some_and(|committee| {
                    committee.index_of(member.validator_address()).is_some()
                })
            })
            .filter_map(|member| {
                let signer = match *member.operator_address() {
                    Address::ZERO => *member.validator_address(),
                    operator => operator,
                };
                Some((
                    signer,
                    *member.validator_address(),
                    *balance_of.get(&signer)?,
                ))
            })
    };
    let proposer = seated_signers()
        .filter_map(|(signer, validator_address, balance)| {
            let funding = funding_of(balance);
            (funding.address_balance || funding.coins).then_some((
                balance.0.saturating_add(balance.1),
                signer,
                validator_address,
                funding,
            ))
        })
        .max();
    let pauser = seated_signers()
        .filter(|(_, _, (address_balance, _))| *address_balance >= 2 * PAUSE_GAS_BUDGET)
        .map(|(signer, validator_address, balance)| {
            (balance.0, signer, validator_address, funding_of(balance))
        })
        .max();
    let call_package = reader
        .active_package()
        .map_or(network.ids.package_id, |(id, _)| id);
    match proposer {
        Some((_, signer, validator_address, funding)) => match before(
            advisory_deadline,
            retry(advisory_deadline, || {
                cli_proposal_as(network, &client, call_package, validator_address, signer)
            }),
        )
        .await
        {
            Ok(draft) => advisory.push(Job {
                path: CREATE_PROPOSAL_FROM_THE_CLI_AS_MEMBER,
                signer,
                funding,
                grading: Grading::Warns,
                aborts: NO_ABORTS,
                draft,
            }),
            Err(e) => warnings.push(format!(
                "{CREATE_PROPOSAL_FROM_THE_CLI_AS_MEMBER} not drafted: {e:#}"
            )),
        },
        None => warnings.push(
            "no current committee member's signer was read as funded, so the CLI's proposal \
             creation went unchecked"
                .to_owned(),
        ),
    }
    match pauser {
        Some((_, signer, validator_address, funding)) => match before(
            advisory_deadline,
            retry(advisory_deadline, || {
                monitor_pause_as(network, &client, call_package, validator_address, signer)
            }),
        )
        .await
        {
            Ok(drafts) => advisory.extend(
                [
                    (
                        CREATE_PAUSE_FROM_THE_MONITOR,
                        Grading::FailsWhenOverAThirdOfAClassFails,
                        NO_ABORTS,
                    ),
                    (VOTE_PAUSE_FROM_THE_MONITOR, Grading::Warns, FIXTURE_ABORTS),
                    (
                        EXECUTE_PAUSE_FROM_THE_MONITOR,
                        Grading::Warns,
                        FIXTURE_ABORTS,
                    ),
                ]
                .into_iter()
                .zip(drafts)
                .map(|((path, grading, aborts), draft)| Job {
                    path,
                    signer,
                    funding,
                    grading,
                    aborts,
                    draft,
                }),
            ),
            Err(e) => warnings.push(format!("the monitor's pause path not drafted: {e:#}")),
        },
        None => warnings.push(format!(
            "no current committee member's signer was read as holding {} MIST in its address \
             balance, so the monitor's pause path went unchecked",
            2 * PAUSE_GAS_BUDGET
        )),
    }
    if !coin_only_bootstrap {
        match before(advisory_deadline, coin_holder(&client, advisory_deadline)).await {
            Ok(Some(holder)) => advisory.push(Job {
                path: SWEEP_BOOTSTRAP_AS_COIN_HOLDER,
                signer: holder,
                funding: Funding {
                    address_balance: false,
                    coins: true,
                },
                grading: Grading::Warns,
                aborts: BOOTSTRAP_ABORTS,
                draft: draft_check::Draft::new(
                    sweep_bootstrap(holder, SWEEP_PROBE_MIST),
                    holder,
                    draft_check::Caller::Sweep,
                )
                .unwrap(),
            }),
            Ok(None) => warnings.push(format!(
                "no member and no coin-paying gas owner in the last {COIN_HOLDER_CHECKPOINTS} \
                 checkpoints qualified to bootstrap with coins alone, so the coin-only bootstrap \
                 went unchecked"
            )),
            Err(e) => warnings.push(format!("no coin holder to sweep as: {e:#}")),
        }
    }

    jobs.extend(advisory);
    let outcomes = futures::stream::iter(jobs)
        .map(|job| {
            let client = client.clone();
            async move {
                let outcome =
                    simulate_and_check(client, job.draft, job.aborts, chain, epoch, deadline).await;
                (job.path, job.signer, job.funding, job.grading, outcome)
            }
        })
        .buffer_unordered(CONCURRENCY)
        .collect::<Vec<_>>()
        .await;

    let graded = grade(&outcomes);
    failures.extend(graded.failures);
    warnings.extend(graded.warnings);

    println!(
        "{} at epoch {epoch}: {} members, {} operator addresses, {} underfunded, {} simulations, \
         {} retries",
        network.rpc,
        members.len(),
        operators.len(),
        underfunded.len(),
        outcomes
            .iter()
            .filter(|(.., outcome)| !matches!(outcome, Outcome::NotRun))
            .count(),
        RETRIES.load(Ordering::Relaxed)
    );
    for (funding, class) in &classes {
        println!("  {} operators funded by {funding:?}", class.len());
    }
    for ((path, payment), count) in &graded.payments {
        println!("  {path}: {count} passed ({payment})");
    }
    for operator in &underfunded {
        println!("  underfunded, skipped: {operator}");
    }
    for warning in &warnings {
        println!("  warning: {warning}");
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[derive(Clone)]
struct FakeFullnode {
    simulated: Transaction,
    status: Option<ExecutionStatus>,
}

#[tonic::async_trait]
impl sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionService
    for FakeFullnode
{
    async fn simulate_transaction(
        &self,
        _request: tonic::Request<sui_rpc::proto::sui::rpc::v2::SimulateTransactionRequest>,
    ) -> Result<
        tonic::Response<sui_rpc::proto::sui::rpc::v2::SimulateTransactionResponse>,
        tonic::Status,
    > {
        use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
        use sui_rpc::proto::sui::rpc::v2::SimulateTransactionResponse;
        use sui_rpc::proto::sui::rpc::v2::TransactionEffects;

        let mut effects = TransactionEffects::default();
        effects.status = self.status.clone();
        let simulated = ExecutedTransaction::default()
            .with_transaction(self.simulated.clone())
            .with_effects(effects);
        Ok(tonic::Response::new(
            SimulateTransactionResponse::default().with_transaction(simulated),
        ))
    }

    async fn execute_transaction(
        &self,
        _request: tonic::Request<ExecuteTransactionRequest>,
    ) -> Result<tonic::Response<ExecuteTransactionResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("simulation only"))
    }
}

async fn serve(simulated: Transaction, status: Option<ExecutionStatus>) -> Client {
    use sui_rpc::proto::sui::rpc::v2::transaction_execution_service_server::TransactionExecutionServiceServer;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = futures::stream::unfold(listener, |listener| async move {
        let result = listener.accept().await.map(|(stream, _)| stream);
        Some((result, listener))
    });
    tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(TransactionExecutionServiceServer::new(FakeFullnode {
                simulated,
                status,
            }))
            .serve_with_incoming(incoming),
    );
    Client::new(format!("http://{addr}").as_str()).unwrap()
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

fn simulated(mut builder: TransactionBuilder, sender: Address, chain: Digest) -> Transaction {
    builder.set_sender(sender);
    builder.set_gas_budget(5_000_000);
    builder.set_gas_price(1_000);
    builder.add_gas_objects([ObjectInput::owned(
        Address::from_static("0xc0"),
        2,
        Digest::ZERO,
    )]);
    let mut transaction = builder.try_build().unwrap();
    transaction.gas_payment.objects = vec![];
    transaction.gas_payment.owner = sender;
    transaction.expiration = TransactionExpiration::ValidDuring {
        min_epoch: Some(4),
        max_epoch: Some(5),
        min_timestamp: None,
        max_timestamp: None,
        chain,
        nonce: 9,
    };
    transaction
}

fn aborted_with(kind: ExecutionErrorKind) -> Option<ExecutionStatus> {
    Some(
        ExecutionStatus::default()
            .with_success(false)
            .with_error(ExecutionError::default().with_kind(kind)),
    )
}

#[tokio::test]
async fn an_aborted_simulation_is_still_checked() {
    let sender = Address::from_static("0x5e");
    let chain = Digest::new([1; 32]);
    let deadline = Instant::now() + Duration::from_secs(30);
    let draft =
        draft_check::Draft::new(abort_reconfig(), sender, draft_check::Caller::Node).unwrap();
    let move_abort = aborted_with(ExecutionErrorKind::MoveAbort);

    let client = serve(
        simulated(abort_reconfig(), sender, chain),
        move_abort.clone(),
    )
    .await;
    let outcome =
        simulate_and_check(client, draft.clone(), FIXTURE_ABORTS, chain, 4, deadline).await;
    assert!(
        matches!(
            outcome,
            Outcome::Passed {
                aborted: Some(ExecutionErrorKind::MoveAbort),
                ..
            }
        ),
        "{outcome:?}"
    );

    let mut rewritten = abort_reconfig();
    rewritten.pure(&1u8);
    let client = serve(simulated(rewritten, sender, chain), move_abort).await;
    let outcome = simulate_and_check(client, draft, FIXTURE_ABORTS, chain, 4, deadline).await;
    assert!(
        matches!(outcome, Outcome::Refused(draft_check::Refusal::KindChanged)),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_simulation_without_a_status_or_with_an_unexpected_abort_fails() {
    let sender = Address::from_static("0x5e");
    let chain = Digest::new([1; 32]);
    let deadline = Instant::now() + Duration::from_secs(30);
    let draft =
        draft_check::Draft::new(abort_reconfig(), sender, draft_check::Caller::Node).unwrap();

    for (status, aborts, expected) in [
        (None, FIXTURE_ABORTS, "no execution status"),
        (
            Some(ExecutionStatus::default().with_success(false)),
            FIXTURE_ABORTS,
            "aborted with no error kind",
        ),
        (
            aborted_with(ExecutionErrorKind::FunctionNotFound),
            FIXTURE_ABORTS,
            "aborted with FUNCTION_NOT_FOUND",
        ),
        (
            aborted_with(ExecutionErrorKind::MoveAbort),
            &[],
            "aborted with MOVE_ABORT",
        ),
    ] {
        let client = serve(simulated(abort_reconfig(), sender, chain), status).await;
        let outcome = simulate_and_check(client, draft.clone(), aborts, chain, 4, deadline).await;
        assert!(
            matches!(&outcome, Outcome::UnexpectedStatus(message) if message.starts_with(expected)),
            "{outcome:?}"
        );
    }
}

#[test]
fn a_path_fails_when_over_a_third_of_one_funding_class_errors() {
    let address_balance = Funding {
        address_balance: true,
        coins: false,
    };
    let coins = Funding {
        address_balance: false,
        coins: true,
    };
    let passed = || Outcome::Passed {
        aborted: Some(ExecutionErrorKind::MoveAbort),
        payment: "1 coins, Validity".to_owned(),
    };
    let failed = || Outcome::Failed("Unavailable".to_owned());
    let signer = Address::from_static;
    let grading = Grading::FailsWhenOverAThirdOfAClassFails;

    let graded = grade(&[
        (
            PROBE_PATH,
            signer("0xa1"),
            address_balance,
            grading,
            failed(),
        ),
        (
            PROBE_PATH,
            signer("0xa2"),
            address_balance,
            grading,
            failed(),
        ),
        (
            PROBE_PATH,
            signer("0xa3"),
            address_balance,
            grading,
            passed(),
        ),
        (PROBE_PATH, signer("0xc1"), coins, grading, passed()),
    ]);
    assert_eq!(graded.failures.len(), 1, "{:?}", graded.failures);
    assert!(graded.warnings.is_empty());

    let graded = grade(&[
        (
            PROBE_PATH,
            signer("0xa1"),
            address_balance,
            grading,
            failed(),
        ),
        (
            PROBE_PATH,
            signer("0xa2"),
            address_balance,
            grading,
            passed(),
        ),
        (
            PROBE_PATH,
            signer("0xa3"),
            address_balance,
            grading,
            passed(),
        ),
        (PROBE_PATH, signer("0xc1"), coins, grading, passed()),
    ]);
    assert!(graded.failures.is_empty(), "{:?}", graded.failures);
    assert_eq!(graded.warnings.len(), 1);

    let graded = grade(&[(
        SWEEP_BOOTSTRAP,
        signer("0xc1"),
        coins,
        Grading::Warns,
        failed(),
    )]);
    assert!(graded.failures.is_empty());
    assert_eq!(graded.warnings.len(), 1);
}

#[test]
fn a_simulation_not_run_before_the_deadline_fails_the_run() {
    let address_balance = Funding {
        address_balance: true,
        coins: false,
    };
    let passed = || Outcome::Passed {
        aborted: Some(ExecutionErrorKind::MoveAbort),
        payment: "address balance, Validity".to_owned(),
    };
    let signer = Address::from_static;
    let grading = Grading::FailsWhenOverAThirdOfAClassFails;

    let graded = grade(&[
        (
            PROBE_PATH,
            signer("0xa1"),
            address_balance,
            grading,
            passed(),
        ),
        (
            PROBE_PATH,
            signer("0xa2"),
            address_balance,
            grading,
            passed(),
        ),
        (
            PROBE_PATH,
            signer("0xa3"),
            address_balance,
            grading,
            passed(),
        ),
        (
            PROBE_PATH,
            signer("0xa4"),
            address_balance,
            grading,
            Outcome::NotRun,
        ),
    ]);
    assert_eq!(graded.failures.len(), 1, "{:?}", graded.failures);

    let graded = grade(&[(
        SWEEP_BOOTSTRAP,
        signer("0xc1"),
        address_balance,
        Grading::Warns,
        Outcome::NotRun,
    )]);
    assert_eq!(graded.failures.len(), 1, "{:?}", graded.failures);

    let failed = || Outcome::Failed("Unavailable".to_owned());
    let graded = grade(&[
        (
            PROBE_PATH,
            signer("0xa1"),
            address_balance,
            grading,
            failed(),
        ),
        (
            PROBE_PATH,
            signer("0xa2"),
            address_balance,
            grading,
            Outcome::NotRun,
        ),
        (
            PROBE_PATH,
            signer("0xa3"),
            address_balance,
            grading,
            Outcome::NotRun,
        ),
    ]);
    assert_eq!(graded.failures.len(), 2, "{:?}", graded.failures);
}
