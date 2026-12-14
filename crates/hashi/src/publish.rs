// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Build, publish, and launch the Hashi Move package.
//!
//! Provides a reusable [`build_package`] + [`publish_package`] +
//! [`finish_publish`] workflow that can be called from both the CLI and
//! integration tests. [`finish_publish`] is deferred to launch time: it is
//! the switch that unlocks genesis.

use std::path::Path;
use std::process::Command;
use std::str::FromStr;

use anyhow::Result;
use sui_crypto::SuiSigner;
use sui_crypto::simple::SimpleKeypair;
use sui_rpc::Client;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
use sui_sdk_types::Address;
use sui_sdk_types::Identifier;
use sui_sdk_types::StructTag;
use sui_transaction_builder::Function;
use sui_transaction_builder::ObjectInput;
use sui_transaction_builder::TransactionBuilder;

use crate::btc_monitor::config::BlockHash;
use crate::btc_monitor::config::network_from_chain_id;
use crate::config::HashiIds;
use bitcoin::hashes::Hash as _;

/// Well-known Sui CoinRegistry shared object address (0xc).
const COIN_REGISTRY_OBJECT_ID: Address = Address::from_static("0xc");

/// Parameters for building a Move package.
pub struct BuildParams<'a> {
    /// Path to the `sui` CLI binary.
    pub sui_binary: &'a Path,
    /// Path to the Move package directory.
    pub package_path: &'a Path,
    /// Optional path to a `sui client.yaml` for dependency resolution.
    pub client_config: Option<&'a Path>,
    /// Network environment for the build (`"testnet"`, `"mainnet"`, etc.).
    pub environment: Option<&'a str>,
}

/// JSON output produced by `sui move build --dump-bytecode-as-base64`.
#[derive(serde::Deserialize)]
struct MoveBuildOutput {
    modules: Vec<String>,
    dependencies: Vec<Address>,
    digest: Vec<u8>,
}

/// Build a Move package and return the compiled [`sui_sdk_types::Publish`] payload.
///
/// Shells out to `sui move build --dump-bytecode-as-base64`, parses the JSON
/// output, and decodes the base64-encoded module bytecodes.
pub fn build_package(params: &BuildParams<'_>) -> Result<sui_sdk_types::Publish> {
    let mut cmd = Command::new(params.sui_binary);
    cmd.arg("move");

    if let Some(config) = params.client_config {
        cmd.arg("--client.config").arg(config);
    }

    cmd.arg("-p").arg(params.package_path).arg("build");

    if let Some(env) = params.environment {
        cmd.args(["-e", env]);
    }

    // --no-tree-shaking: avoid the RPC call newer sui CLI makes during
    // --dump-bytecode-as-base64; required for offline builds (CI, e2e).
    cmd.arg("--dump-bytecode-as-base64")
        .arg("--no-tree-shaking");

    let output = cmd.output()?;

    if !output.status.success() {
        return Err(anyhow::anyhow!(
            "sui move build failed
stdout: {}
stderr: {}",
            output.stdout.escape_ascii(),
            output.stderr.escape_ascii()
        ));
    }

    let build_output: MoveBuildOutput = serde_json::from_slice(&output.stdout)?;
    let modules = build_output
        .modules
        .into_iter()
        .map(|b64| <base64ct::Base64 as base64ct::Encoding>::decode_vec(&b64))
        .collect::<Result<Vec<_>, _>>()?;
    let _digest = sui_sdk_types::Digest::from_bytes(build_output.digest)?;

    Ok(sui_sdk_types::Publish {
        modules,
        dependencies: build_output.dependencies,
    })
}

/// Guardian configuration for post-publish initialization. Required —
/// every deposit address is a 2-of-2 (mpc, guardian) taproot leaf, so a
/// guardian-less deploy can't produce spendable deposits.
pub struct GuardianConfig {
    /// Public endpoint: `/info`, the key-provisioner relay.
    pub url: String,
    /// Endpoint nodes call, presenting their registered TLS key.
    pub node_url: String,
    /// X-only BTC pubkey of the enclave (32 bytes).
    pub btc_public_key: Vec<u8>,
}

/// Optional Bitcoin config overrides applied during `finish_publish`. Any
/// `None` field falls back to the Move package's `init_defaults` value.
#[derive(Default)]
pub struct BitcoinConfigOverrides {
    pub confirmation_threshold: Option<u64>,
    pub deposit_time_delay_ms: Option<u64>,
}

impl BitcoinConfigOverrides {
    // Move's `init_defaults`, the floor for a Sui mainnet launch.
    const MAINNET_MIN_CONFIRMATION_THRESHOLD: u64 = 6;
    const MAINNET_MIN_DEPOSIT_TIME_DELAY_MS: u64 = 10 * 60 * 1_000;

    /// Refuse Sui mainnet overrides below the defaults: fewer confirmations let
    /// a reorg mint against a deposit that no longer exists, and a shorter
    /// delay shrinks the window to pause before a bad mint.
    pub fn check_for_sui_chain(&self, sui_chain_id: &str) -> Result<()> {
        if sui_chain_id != crate::constants::SUI_MAINNET_CHAIN_ID {
            return Ok(());
        }
        if let Some(threshold) = self.confirmation_threshold {
            anyhow::ensure!(
                threshold >= Self::MAINNET_MIN_CONFIRMATION_THRESHOLD,
                "refusing bitcoin_confirmation_threshold {threshold} on Sui mainnet: \
                 it must be at least {}",
                Self::MAINNET_MIN_CONFIRMATION_THRESHOLD
            );
        }
        if let Some(delay_ms) = self.deposit_time_delay_ms {
            anyhow::ensure!(
                delay_ms >= Self::MAINNET_MIN_DEPOSIT_TIME_DELAY_MS,
                "refusing bitcoin_deposit_time_delay_ms {delay_ms} on Sui mainnet: \
                 it must be at least {}",
                Self::MAINNET_MIN_DEPOSIT_TIME_DELAY_MS
            );
        }
        Ok(())
    }
}

/// Result of [`publish_package`].
pub struct PublishOutput {
    pub ids: HashiIds,
    /// `UpgradeCap` object id, left in the publisher's wallet until
    /// [`finish_publish`] (the launch switch) is sent.
    pub upgrade_cap_id: Address,
}

/// Publish the compiled package. The `UpgradeCap` is transferred to the
/// sender, where it stays through the validator-registration window;
/// genesis is unlocked later by handing it in via [`finish_publish`].
pub async fn publish_package(
    client: &mut Client,
    signer: &SimpleKeypair,
    publish: sui_sdk_types::Publish,
) -> Result<PublishOutput> {
    let sender = signer.verifying_key().derive_address();

    // ── Transaction: Publish ────────────────────────────────────────────
    let mut builder = TransactionBuilder::new();

    let upgrade_cap = builder.publish(publish.modules, publish.dependencies);
    let sender_arg = builder.pure(&sender);
    builder.transfer_objects(vec![upgrade_cap], sender_arg);

    let transaction = crate::sui_tx_executor::checked_cli_transaction(
        client,
        builder,
        sender,
        &crate::sui_tx_executor::GasOverrides::default(),
        crate::sui_tx_executor::draft_check::Caller::Cli,
        None,
    )
    .await?;
    let signature = signer.sign_transaction(&transaction)?;

    let response = client
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(transaction.into())
                .with_signatures(vec![signature.into()])
                .with_read_mask(FieldMask::from_str("*")),
            std::time::Duration::from_secs(30),
        )
        .await?
        .into_inner();

    anyhow::ensure!(
        response.transaction().effects().status().success(),
        "publish transaction failed"
    );

    // Extract IDs from effects ────────────────────────────────────────────

    let package_id = response
        .transaction()
        .effects()
        .changed_objects()
        .iter()
        .find(|o| o.object_type() == "package")
        .ok_or_else(|| anyhow::anyhow!("package not found in publish effects"))?
        .object_id()
        .parse::<Address>()?;

    let hashi_type = StructTag::new(
        package_id,
        Identifier::from_static("hashi"),
        Identifier::from_static("Hashi"),
        vec![],
    )
    .to_string();

    let hashi_object_id = response
        .transaction()
        .effects()
        .changed_objects()
        .iter()
        .find(|o| o.object_type() == hashi_type)
        .ok_or_else(|| anyhow::anyhow!("Hashi shared object not found in publish effects"))?
        .object_id()
        .parse::<Address>()?;

    let upgrade_cap_type = StructTag::from_str("0x2::package::UpgradeCap")?.to_string();
    let upgrade_cap_id = response
        .transaction()
        .effects()
        .changed_objects()
        .iter()
        .find(|o| o.object_type() == upgrade_cap_type)
        .ok_or_else(|| anyhow::anyhow!("UpgradeCap not found in publish effects"))?
        .object_id()
        .parse::<Address>()?;

    Ok(PublishOutput {
        ids: HashiIds {
            package_id,
            hashi_object_id,
        },
        upgrade_cap_id,
    })
}

/// Build the unsigned `hashi::finish_publish` transaction (the launch
/// switch). Exposed separately from [`finish_publish`] for offline /
/// multisig signing.
///
/// `sui_chain_id` is the chain the transaction will land on, as reported by
/// the fullnode (`sui_rpc_client::fetch_sui_chain_id`); the builder refuses a
/// Bitcoin chain that the protocol never pairs with it
/// (`constants::check_sui_bitcoin_chain_pairing`) and overrides that chain
/// doesn't allow ([`BitcoinConfigOverrides::check_for_sui_chain`]) before
/// touching the network.
#[allow(clippy::too_many_arguments)]
pub async fn build_finish_publish_tx(
    client: &mut Client,
    sender: Address,
    ids: &HashiIds,
    upgrade_cap_id: Address,
    bitcoin_chain_id: &str,
    sui_chain_id: &str,
    guardian: &GuardianConfig,
    bitcoin_overrides: &BitcoinConfigOverrides,
) -> Result<sui_sdk_types::Transaction> {
    // Validate and convert bitcoin_chain_id to a Move-compatible address.
    anyhow::ensure!(
        network_from_chain_id(bitcoin_chain_id).is_some(),
        "unrecognized bitcoin chain id: {bitcoin_chain_id}"
    );
    crate::constants::check_sui_bitcoin_chain_pairing(sui_chain_id, bitcoin_chain_id)?;
    bitcoin_overrides.check_for_sui_chain(sui_chain_id)?;
    let block_hash = BlockHash::from_str(bitcoin_chain_id)?;
    let bitcoin_chain_id_addr = Address::new(*block_hash.as_byte_array());

    let hashi_version =
        crate::cli::client::fetch_initial_shared_version(client, ids.hashi_object_id).await?;
    let coin_registry_version =
        crate::cli::client::fetch_initial_shared_version(client, COIN_REGISTRY_OBJECT_ID).await?;
    let upgrade_cap = client
        .ledger_client()
        .get_object(
            sui_rpc::proto::sui::rpc::v2::GetObjectRequest::new(&upgrade_cap_id)
                .with_read_mask(FieldMask::from_paths(["version", "digest"])),
        )
        .await?
        .into_inner();

    let mut builder = TransactionBuilder::new();

    let hashi_arg = builder.object(ObjectInput::shared(
        ids.hashi_object_id,
        hashi_version,
        true,
    ));
    let upgrade_cap_arg = builder.object(ObjectInput::owned(
        upgrade_cap_id,
        upgrade_cap.object().version(),
        upgrade_cap.object().digest().parse()?,
    ));
    let bitcoin_chain_id_arg = builder.pure(&bitcoin_chain_id_addr);
    let guardian_url_arg = builder.pure(&guardian.url.as_str());
    let guardian_node_url_arg = builder.pure(&guardian.node_url.as_str());
    let guardian_btc_public_key_arg = builder.pure(&guardian.btc_public_key.as_slice());
    let confirmation_threshold_arg = builder.pure(&bitcoin_overrides.confirmation_threshold);
    let deposit_time_delay_ms_arg = builder.pure(&bitcoin_overrides.deposit_time_delay_ms);
    let coin_registry_arg = builder.object(ObjectInput::shared(
        COIN_REGISTRY_OBJECT_ID,
        coin_registry_version,
        true,
    ));

    builder.move_call(
        Function::new(
            ids.package_id,
            Identifier::from_static("hashi"),
            Identifier::from_static("finish_publish"),
        ),
        vec![
            hashi_arg,
            upgrade_cap_arg,
            bitcoin_chain_id_arg,
            guardian_url_arg,
            guardian_node_url_arg,
            guardian_btc_public_key_arg,
            confirmation_threshold_arg,
            deposit_time_delay_ms_arg,
            coin_registry_arg,
        ],
    );

    crate::sui_tx_executor::checked_cli_transaction(
        client,
        builder,
        sender,
        &crate::sui_tx_executor::GasOverrides::default(),
        crate::sui_tx_executor::draft_check::Caller::Cli,
        Some(sui_chain_id.parse()?),
    )
    .await
}

/// Send `hashi::finish_publish` — the launch switch. Finalizes the deploy
/// parameters (chain id, guardian, overrides) and hands the `UpgradeCap`
/// into on-chain custody, which unlocks the genesis `start_reconfig`;
/// validator nodes then form the initial committee from whoever is
/// registered, so only call this once all expected validators have fully
/// registered.
pub async fn finish_publish(
    client: &mut Client,
    signer: &SimpleKeypair,
    ids: &HashiIds,
    upgrade_cap_id: Address,
    bitcoin_chain_id: &str,
    guardian: &GuardianConfig,
    bitcoin_overrides: &BitcoinConfigOverrides,
) -> Result<()> {
    let sender = signer.verifying_key().derive_address();
    let sui_chain_id = crate::sui_rpc_client::fetch_sui_chain_id(client).await?;
    let transaction = build_finish_publish_tx(
        client,
        sender,
        ids,
        upgrade_cap_id,
        bitcoin_chain_id,
        &sui_chain_id,
        guardian,
        bitcoin_overrides,
    )
    .await?;
    let signature = signer.sign_transaction(&transaction)?;

    let response = client
        .execute_transaction_and_wait_for_checkpoint(
            ExecuteTransactionRequest::new(transaction.into())
                .with_signatures(vec![signature.into()])
                .with_read_mask(FieldMask::from_str("*")),
            std::time::Duration::from_secs(30),
        )
        .await?
        .into_inner();

    anyhow::ensure!(
        response.transaction().effects().status().success(),
        "launch transaction failed (finish_publish)"
    );

    Ok(())
}

/// Find the `UpgradeCap` for `package_id` among the objects owned by
/// `owner` (the publisher holds it between publish and launch).
pub async fn find_upgrade_cap(
    client: &mut Client,
    owner: Address,
    package_id: Address,
) -> Result<Address> {
    use futures::TryStreamExt as _;
    use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
    use sui_rpc::proto::sui::rpc::v2::ListOwnedObjectsRequest;

    let cap_type = StructTag::from_str("0x2::package::UpgradeCap")?;
    let list_request = ListOwnedObjectsRequest::default()
        .with_owner(owner)
        .with_object_type(&cap_type)
        .with_page_size(100u32)
        .with_read_mask(FieldMask::from_paths(["object_id"]));

    let candidate_ids: Vec<Address> = client
        .list_owned_objects(list_request)
        .try_filter_map(|o| async move { Ok(o.object_id().parse::<Address>().ok()) })
        .try_collect()
        .await?;

    for object_id in candidate_ids {
        let object = client
            .ledger_client()
            .get_object(
                GetObjectRequest::new(&object_id)
                    .with_read_mask(FieldMask::from_paths(["object_id", "contents"])),
            )
            .await?
            .into_inner();
        let cap: hashi_types::move_types::UpgradeCap = object.object().contents().deserialize()?;
        if cap.package == package_id {
            return Ok(object_id);
        }
    }

    anyhow::bail!(
        "no UpgradeCap for package {package_id} owned by {owner}; it may already be \
         registered on-chain (launch already done) or held by a different address"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::BITCOIN_MAINNET_CHAIN_ID;
    use crate::constants::SUI_MAINNET_CHAIN_ID;
    use crate::constants::SUI_TESTNET_CHAIN_ID;

    fn overrides(
        confirmation_threshold: Option<u64>,
        deposit_time_delay_ms: Option<u64>,
    ) -> BitcoinConfigOverrides {
        BitcoinConfigOverrides {
            confirmation_threshold,
            deposit_time_delay_ms,
        }
    }

    #[test]
    fn sui_mainnet_refuses_overrides_below_the_defaults() {
        for (threshold, delay_ms) in [(Some(5), None), (None, Some(599_999)), (Some(2), Some(0))] {
            let err = overrides(threshold, delay_ms)
                .check_for_sui_chain(SUI_MAINNET_CHAIN_ID)
                .unwrap_err();
            assert!(err.to_string().contains("on Sui mainnet"), "{err}");
        }
    }

    #[test]
    fn sui_mainnet_accepts_the_defaults_or_higher() {
        for (threshold, delay_ms) in [
            (None, None),
            (Some(6), Some(600_000)),
            (Some(12), Some(3_600_000)),
        ] {
            overrides(threshold, delay_ms)
                .check_for_sui_chain(SUI_MAINNET_CHAIN_ID)
                .unwrap();
        }
    }

    #[test]
    fn other_sui_chains_accept_any_override() {
        overrides(Some(0), Some(0))
            .check_for_sui_chain(SUI_TESTNET_CHAIN_ID)
            .unwrap();
    }

    #[tokio::test]
    async fn launch_tx_refuses_a_zero_deposit_delay_on_sui_mainnet() {
        let mut client = Client::new("http://127.0.0.1:1").unwrap();
        let ids = HashiIds {
            package_id: Address::ZERO,
            hashi_object_id: Address::ZERO,
        };
        let guardian = GuardianConfig {
            url: "http://guardian.invalid".to_owned(),
            node_url: "http://node.guardian.invalid".to_owned(),
            btc_public_key: vec![0; 32],
        };
        let err = build_finish_publish_tx(
            &mut client,
            Address::ZERO,
            &ids,
            Address::ZERO,
            BITCOIN_MAINNET_CHAIN_ID,
            SUI_MAINNET_CHAIN_ID,
            &guardian,
            &overrides(None, Some(0)),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("bitcoin_deposit_time_delay_ms"),
            "{err}"
        );
    }
}
