// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use hashi::config::AnchorCommittee;
use hashi::constants::HASHI_MAINNET_PACKAGE_ID;
use hashi::constants::SUI_MAINNET_ARCHIVE_RPC;
use hashi::constants::SUI_MAINNET_CHAIN_ID;
use hashi::constants::SUI_TESTNET_ARCHIVE_RPC;
use hashi::constants::SUI_TESTNET_CHAIN_ID;
use hashi::sui_rpc_client::new_sui_rpc_client;
use hashi::verified_reader::CheckError;
use hashi::verified_reader::Checked;
use hashi::verified_reader::CheckpointVerifier;
use hashi::verified_reader::SummarySource;
use sui_crypto::bls12381::ValidatorCommitteeSignatureVerifier;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::Checkpoint;
use sui_rpc::proto::sui::rpc::v2::Epoch;
use sui_rpc::proto::sui::rpc::v2::ExecutedTransaction;
use sui_rpc::proto::sui::rpc::v2::GetCheckpointRequest;
use sui_rpc::proto::sui::rpc::v2::GetEpochRequest;
use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
use sui_rpc::proto::sui::rpc::v2::GetTransactionRequest;
use sui_rpc::proto::sui::rpc::v2::Object as ProtoObject;
use sui_sdk_types::Address;
use sui_sdk_types::Bls12381PublicKey;
use sui_sdk_types::CheckpointContents;
use sui_sdk_types::Digest;
use sui_sdk_types::Object;
use sui_sdk_types::Owner;
use sui_sdk_types::SignedCheckpointSummary;
use sui_sdk_types::Transaction;
use sui_sdk_types::TransactionEffects;
use sui_sdk_types::TransactionEvents;
use sui_sdk_types::TypeTag;
use sui_sdk_types::UserSignature;
use sui_sdk_types::ValidatorCommittee;
use sui_sdk_types::ValidatorCommitteeMember;

struct Network {
    name: &'static str,
    chain_id: &'static str,
    genesis_blob: &'static str,
    archive: &'static str,
    providers: &'static [&'static str],
    package_id: Address,
    pin_epoch: u64,
}

const MAINNET: Network = Network {
    name: "mainnet",
    chain_id: SUI_MAINNET_CHAIN_ID,
    genesis_blob: "https://raw.githubusercontent.com/MystenLabs/sui-genesis/main/mainnet/genesis.blob",
    archive: SUI_MAINNET_ARCHIVE_RPC,
    providers: &[
        "https://fullnode.mainnet.sui.io",
        "https://sui-grpc.publicnode.com",
    ],
    package_id: HASHI_MAINNET_PACKAGE_ID,
    pin_epoch: 1275,
};

const TESTNET: Network = Network {
    name: "testnet",
    chain_id: SUI_TESTNET_CHAIN_ID,
    genesis_blob: "https://raw.githubusercontent.com/MystenLabs/sui-genesis/main/testnet/genesis.blob",
    archive: SUI_TESTNET_ARCHIVE_RPC,
    providers: &[
        "https://sui-t-archive-grpc.noders.services",
        "https://sui-testnet-grpc.publicnode.com",
    ],
    package_id: Address::from_static(
        "0x5e0b99c31f691742acea5de4ca1bf53c398d5639fed6503a51ffe8035dc68485",
    ),
    pin_epoch: 1244,
};

const SYSTEM_STATE: Address = Address::from_static("0x5");

#[tokio::test]
#[ignore = "derives mainnet's pinned committee from its genesis blob through the archive"]
async fn the_mainnet_pin_is_the_committee_its_genesis_ratchets_to() {
    check_pin(&MAINNET).await.unwrap();
}

#[tokio::test]
#[ignore = "derives testnet's pinned committee from its genesis blob through the archive"]
async fn the_testnet_pin_is_the_committee_its_genesis_ratchets_to() {
    check_pin(&TESTNET).await.unwrap();
}

async fn check_pin(network: &Network) -> anyhow::Result<()> {
    let writing = std::env::var_os("HASHI_WRITE_SUI_PINS").is_some();
    let blob = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?
        .get(network.genesis_blob)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    let genesis = genesis_committee(&blob, network.chain_id)?;
    let derived = ratchet(genesis, network.archive, network.pin_epoch).await?;
    for provider in network.providers {
        match reported_committee(provider, network.pin_epoch).await {
            Ok(reported) => anyhow::ensure!(
                reported == derived,
                "{provider} reports another epoch {} committee than the ratchet reached",
                network.pin_epoch
            ),
            Err(e) if writing => return Err(e),
            Err(e) => eprintln!("not cross-checked: {e:#}"),
        }
    }

    let published = publish_epoch(network.archive, network.package_id).await?;
    anyhow::ensure!(
        network.pin_epoch <= published,
        "the pin's epoch {} is after the package's publish epoch {published}",
        network.pin_epoch
    );

    let derived = AnchorCommittee::from(&derived);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/verified_reader/pins")
        .join(format!("{}.toml", network.name));
    if writing {
        std::fs::write(&path, toml::to_string(&derived)?)?;
        return Ok(());
    }
    let pinned: AnchorCommittee = toml::from_str(&std::fs::read_to_string(&path)?)?;
    anyhow::ensure!(
        pinned == derived,
        "{} no longer holds the committee the genesis ratchets to",
        path.display()
    );
    Ok(())
}

#[derive(serde_derive::Deserialize)]
struct Genesis {
    checkpoint: SignedCheckpointSummary,
    contents: CheckpointContents,
    transaction: Vec<SenderSignedTransaction>,
    effects: TransactionEffects,
    _events: TransactionEvents,
    objects: Vec<Object>,
}

#[derive(serde_derive::Deserialize)]
struct SenderSignedTransaction {
    _intent: [u8; 3],
    transaction: Transaction,
    _signatures: Vec<UserSignature>,
}

fn genesis_committee(blob: &[u8], chain_id: &str) -> anyhow::Result<ValidatorCommittee> {
    let raw: Vec<u8> = bcs::from_bytes(blob).context("the genesis blob is not a byte string")?;
    let genesis: Genesis = bcs::from_bytes(&raw).context("the genesis blob doesn't decode")?;
    let summary = &genesis.checkpoint.checkpoint;
    let chain_digest: Digest = chain_id.parse()?;
    anyhow::ensure!(
        summary.digest() == chain_digest,
        "the blob's genesis checkpoint is not chain {chain_id}"
    );
    anyhow::ensure!(summary.epoch == 0 && summary.sequence_number == 0);
    anyhow::ensure!(genesis.contents.digest() == summary.content_digest);
    let [execution] = genesis.contents.transactions() else {
        anyhow::bail!("the genesis checkpoint doesn't hold exactly one transaction");
    };
    let [transaction] = genesis.transaction.as_slice() else {
        anyhow::bail!("the genesis blob doesn't hold exactly one transaction");
    };
    anyhow::ensure!(transaction.transaction.digest() == *execution.transaction());
    anyhow::ensure!(genesis.effects.digest() == *execution.effects());
    let TransactionEffects::V1(effects) = &genesis.effects else {
        anyhow::bail!("the genesis effects are not version 1");
    };
    let written: BTreeMap<Address, (u64, Digest)> = effects
        .created
        .iter()
        .chain(&effects.mutated)
        .chain(&effects.unwrapped)
        .map(|written| {
            let reference = &written.reference;
            (
                *reference.object_id(),
                (reference.version(), *reference.digest()),
            )
        })
        .collect();
    let written_object = |object: &Object| {
        written.get(&object.object_id()) == Some(&(object.version(), object.digest()))
    };

    let wrapper = genesis
        .objects
        .iter()
        .find(|object| object.object_id() == SYSTEM_STATE)
        .filter(|object| written_object(object))
        .context("the genesis blob has no system state object its effects wrote")?;
    let wrapper: SystemStateWrapper = bcs::from_bytes(
        wrapper
            .as_struct()
            .context("the system state is not a Move struct")?
            .contents(),
    )?;
    let [inner] = genesis
        .objects
        .iter()
        .filter(|object| *object.owner() == Owner::Object(SYSTEM_STATE))
        .collect::<Vec<_>>()[..]
    else {
        anyhow::bail!("the system state doesn't own exactly one field");
    };
    anyhow::ensure!(
        written_object(inner),
        "the genesis effects don't write the system state's inner object"
    );
    let inner = inner
        .as_struct()
        .context("the inner system state is not a Move struct")?;
    let inner_type = inner.object_type();
    let version_one = |value: &TypeTag| {
        matches!(value, TypeTag::Struct(value)
            if *value.address() == Address::THREE
                && value.module().as_str() == "sui_system_state_inner"
                && value.name().as_str() == "SuiSystemStateInner")
    };
    anyhow::ensure!(
        inner_type.module().as_str() == "dynamic_field"
            && inner_type.type_params().get(1).is_some_and(version_one),
        "the inner system state is a {inner_type}, not version 1"
    );
    let field: Field = bcs::from_bytes(inner.contents())?;
    anyhow::ensure!(field.name == wrapper.version && field.value.epoch == 0);

    let mut members = field
        .value
        .validators
        .active_validators
        .iter()
        .map(|validator| {
            Ok(ValidatorCommitteeMember {
                public_key: Bls12381PublicKey::from_bytes(
                    &validator.metadata.protocol_pubkey_bytes,
                )?,
                stake: validator.voting_power,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    members.sort_by_key(|member| member.public_key);
    let committee = ValidatorCommittee { epoch: 0, members };
    ValidatorCommitteeSignatureVerifier::new(committee.clone())?
        .verify_checkpoint_summary(summary, &genesis.checkpoint.signature)
        .context("the genesis committee did not sign the genesis checkpoint")?;
    Ok(committee)
}

async fn ratchet(
    genesis: ValidatorCommittee,
    archive: &str,
    epoch: u64,
) -> anyhow::Result<ValidatorCommittee> {
    let mut verifier = CheckpointVerifier::new(genesis, vec![new_sui_rpc_client(archive)?])?;
    let mut client = new_sui_rpc_client(archive)?;
    let sequence_number = client.last_checkpoint(epoch).await?;
    let summary = client.signed_summary(sequence_number).await?;
    let mut retries = 0;
    loop {
        match verifier.check(&summary).await {
            Ok(Checked::Advanced(header)) if header.epoch == epoch => {
                return verifier.committee(epoch).cloned().context("no committee");
            }
            Err(CheckError::NoCommittee { .. }) if retries < 4 => {
                retries += 1;
                tokio::time::sleep(Duration::from_secs(31)).await;
            }
            other => anyhow::bail!("checkpoint {sequence_number} came back {other:?}"),
        }
    }
}

async fn reported_committee(provider: &str, epoch: u64) -> anyhow::Result<ValidatorCommittee> {
    let response = new_sui_rpc_client(provider)?
        .ledger_client()
        .get_epoch(
            GetEpochRequest::new(epoch).with_read_mask(FieldMask::from_paths([
                Epoch::path_builder().committee().finish(),
            ])),
        )
        .await
        .with_context(|| format!("{provider} doesn't serve epoch {epoch}"))?
        .into_inner();
    let committee = ValidatorCommittee::try_from(response.epoch().committee())
        .with_context(|| format!("{provider} has no epoch {epoch} committee"))?;
    anyhow::ensure!(
        !committee.members.is_empty(),
        "{provider} has no epoch {epoch} committee"
    );
    Ok(committee)
}

async fn publish_epoch(archive: &str, package_id: Address) -> anyhow::Result<u64> {
    let mut client = new_sui_rpc_client(archive)?;
    let publish = client
        .ledger_client()
        .get_object(
            GetObjectRequest::new(&package_id).with_read_mask(FieldMask::from_paths([
                ProtoObject::path_builder().previous_transaction(),
            ])),
        )
        .await?
        .into_inner()
        .object()
        .previous_transaction()
        .to_owned();
    let checkpoint = client
        .ledger_client()
        .get_transaction(
            GetTransactionRequest::new(&publish.parse()?).with_read_mask(FieldMask::from_paths([
                ExecutedTransaction::path_builder().checkpoint(),
            ])),
        )
        .await?
        .into_inner()
        .transaction()
        .checkpoint();
    Ok(client
        .ledger_client()
        .get_checkpoint(
            GetCheckpointRequest::by_sequence_number(checkpoint).with_read_mask(
                FieldMask::from_paths([Checkpoint::path_builder().summary().epoch()]),
            ),
        )
        .await?
        .into_inner()
        .checkpoint()
        .summary()
        .epoch())
}

#[derive(serde_derive::Deserialize)]
struct SystemStateWrapper {
    _id: Address,
    version: u64,
}

#[derive(serde_derive::Deserialize)]
struct Field {
    _id: Address,
    name: u64,
    value: SystemStateInnerV1,
}

#[derive(serde_derive::Deserialize)]
struct SystemStateInnerV1 {
    epoch: u64,
    _protocol_version: u64,
    _system_state_version: u64,
    validators: ValidatorSetV1,
    _storage_fund: (Balance, Balance),
    _parameters: SystemParametersV1,
    _reference_gas_price: u64,
    _validator_report_records: Vec<(Address, Vec<Address>)>,
    _stake_subsidy: StakeSubsidyV1,
    _safe_mode: bool,
    _safe_mode_storage_rewards: Balance,
    _safe_mode_computation_rewards: Balance,
    _safe_mode_storage_rebates: u64,
    _safe_mode_non_refundable_storage_fee: u64,
    _epoch_start_timestamp_ms: u64,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct ValidatorSetV1 {
    _total_stake: u64,
    active_validators: Vec<ValidatorV1>,
    _pending_active_validators: Table,
    _pending_removals: Vec<u64>,
    _staking_pool_mappings: Table,
    _inactive_validators: Table,
    _validator_candidates: Table,
    _at_risk_validators: Vec<(Address, u64)>,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct ValidatorV1 {
    metadata: ValidatorMetadataV1,
    voting_power: u64,
    _operation_cap_id: Address,
    _gas_price: u64,
    _staking_pool: StakingPoolV1,
    _commission_rate: u64,
    _next_epoch_stake: u64,
    _next_epoch_gas_price: u64,
    _next_epoch_commission_rate: u64,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct ValidatorMetadataV1 {
    _sui_address: Address,
    protocol_pubkey_bytes: Vec<u8>,
    _network_pubkey_bytes: Vec<u8>,
    _worker_pubkey_bytes: Vec<u8>,
    _proof_of_possession_bytes: Vec<u8>,
    _name: String,
    _description: String,
    _image_url: String,
    _project_url: String,
    _net_address: String,
    _p2p_address: String,
    _primary_address: String,
    _worker_address: String,
    _next_epoch_protocol_pubkey_bytes: Option<Vec<u8>>,
    _next_epoch_proof_of_possession: Option<Vec<u8>>,
    _next_epoch_network_pubkey_bytes: Option<Vec<u8>>,
    _next_epoch_worker_pubkey_bytes: Option<Vec<u8>>,
    _next_epoch_net_address: Option<String>,
    _next_epoch_p2p_address: Option<String>,
    _next_epoch_primary_address: Option<String>,
    _next_epoch_worker_address: Option<String>,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct StakingPoolV1 {
    _id: Address,
    _activation_epoch: Option<u64>,
    _deactivation_epoch: Option<u64>,
    _sui_balance: u64,
    _rewards_pool: Balance,
    _pool_token_balance: u64,
    _exchange_rates: Table,
    _pending_stake: u64,
    _pending_total_sui_withdraw: u64,
    _pending_pool_token_withdraw: u64,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct SystemParametersV1 {
    _epoch_duration_ms: u64,
    _stake_subsidy_start_epoch: u64,
    _max_validator_count: u64,
    _min_validator_joining_stake: u64,
    _validator_low_stake_threshold: u64,
    _validator_very_low_stake_threshold: u64,
    _validator_low_stake_grace_period: u64,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct StakeSubsidyV1 {
    _balance: Balance,
    _distribution_counter: u64,
    _current_distribution_amount: u64,
    _stake_subsidy_period_length: u64,
    _stake_subsidy_decrease_rate: u16,
    _extra_fields: Bag,
}

#[derive(serde_derive::Deserialize)]
struct Balance {
    _value: u64,
}

#[derive(serde_derive::Deserialize)]
struct Table {
    _id: Address,
    _size: u64,
}

#[derive(serde_derive::Deserialize)]
struct Bag {
    _id: Address,
    _size: u64,
}
