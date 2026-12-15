// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use anyhow::Context;
use anyhow::ensure;
use hashi::cli::PAUSE_TX_OPTIONS;
use hashi::cli::client::CreateProposalParams;
use hashi::cli::client::HashiClient;
use hashi::cli::config::CliConfig;
use hashi::cli::upgrade::extract_proposal_id_from_response;
use hashi::onchain::types::ProposalType;
use hashi::sui_tx_executor::TxOutcome;
use sui_sdk_types::Address;

use crate::config::Config;
use crate::config::PauseOperator;

/// Explicitly pause Hashi using the configured governance identities.
///
/// Each configured operator votes once, in order: the first that succeeds
/// creates the proposal, which also votes for it, and the rest vote. An
/// operator that fails is logged and skipped, so one bad key cannot block the
/// pause. The creator executes it, or if it can't, the first other operator
/// that can. The chain checks the quorum on execution.
///
/// Returns whether this call paused Hashi: `false` if it was already paused.
/// Success means the on-chain paused flag was observed, not that nodes
/// acknowledged it or Bitcoin broadcasts stopped.
/// Errors after submission can mean a transaction landed: inspect the chain
/// before retrying. This function neither resumes proposals nor unpauses Hashi.
pub async fn initiate_pause(config: &Config) -> anyhow::Result<bool> {
    let pause = config
        .pause
        .as_ref()
        .context("pause configuration is required to initiate a pause")?;
    // Check on-chain state before loading any signing credentials.
    let read_config = CliConfig {
        sui_rpc_url: pause.transaction_rpc_url.clone(),
        package_id: Some(config.sui.package_id()),
        hashi_object_id: Some(pause.object_id()),
        ..CliConfig::default()
    };
    let reader = HashiClient::new(&read_config).await?;
    if reader.onchain_state().state().hashi().config.paused() {
        return Ok(false);
    }
    ensure!(
        !pause.operators.is_empty(),
        "at least one pause operator key must be configured"
    );

    // The proposal and the index of the operator that created it.
    let mut proposal: Option<(Address, usize)> = None;
    for (index, operator) in pause.operators.iter().enumerate() {
        let step = match &proposal {
            None => create_proposal(&read_config, operator)
                .await
                .map(|proposal_id| proposal = Some((proposal_id, index))),
            Some((proposal_id, _)) => vote(&read_config, operator, *proposal_id).await,
        };
        if let Err(error) = step {
            tracing::warn!(
                validator = %operator.validator_address,
                "pause operator failed: {error:#}"
            );
        }
    }
    let (proposal_id, creator) =
        proposal.context("no configured operator could create a pause proposal")?;
    let proposal_context = || {
        format!(
            "pause proposal {proposal_id} did not complete confirmation; submitted transactions may have landed"
        )
    };

    let executors = std::iter::once(creator)
        .chain((0..pause.operators.len()).filter(|index| *index != creator));
    let mut failure = None;
    for index in executors {
        let operator = &pause.operators[index];
        match execute(&read_config, operator, proposal_id).await {
            Ok(()) => {
                failure = None;
                break;
            }
            Err(error) => {
                tracing::warn!(
                    validator = %operator.validator_address,
                    "pause execute failed: {error:#}"
                );
                failure.get_or_insert(error);
            }
        }
    }

    // Read fresh state so success means the paused flag was actually observed.
    let confirmed = HashiClient::new(&read_config)
        .await
        .with_context(proposal_context)?;
    if confirmed.onchain_state().state().hashi().config.paused() {
        return Ok(true);
    }
    match failure {
        Some(error) => Err(error).with_context(|| {
            format!("no configured operator could execute pause proposal {proposal_id}; submitted transactions may have landed")
        }),
        None => anyhow::bail!(
            "on-chain paused flag was not observed after executing pause proposal {proposal_id}"
        ),
    }
}

/// A client that signs with `operator`'s key and acts for its validator.
async fn client(read_config: &CliConfig, operator: &PauseOperator) -> anyhow::Result<HashiClient> {
    operator.key_address()?;
    HashiClient::new(&CliConfig {
        keypair_path: Some(operator.key_path.clone()),
        acting_validator: Some(operator.validator_address),
        ..read_config.clone()
    })
    .await
}

/// Create a pause proposal, which also votes for it.
async fn create_proposal(
    read_config: &CliConfig,
    operator: &PauseOperator,
) -> anyhow::Result<Address> {
    let client = client(read_config, operator).await?;
    let create =
        client.build_create_proposal_transaction(CreateProposalParams::EmergencyPause {
            pause: true,
            metadata: vec![],
        })?;
    let TxOutcome::Executed(response) = client
        .finalize_tx(create, &PAUSE_TX_OPTIONS)
        .await
        .context("creating pause proposal; submission may have landed")?
    else {
        anyhow::bail!("pause proposal was not executed");
    };
    extract_proposal_id_from_response(&response)
        .context("pause proposal creation succeeded but its ID could not be read")
}

async fn vote(
    read_config: &CliConfig,
    operator: &PauseOperator,
    proposal_id: Address,
) -> anyhow::Result<()> {
    let client = client(read_config, operator).await?;
    let vote = client.build_vote_transaction(
        proposal_id,
        client.proposal_type_arg(&ProposalType::EmergencyPause)?,
    )?;
    client.finalize_tx(vote, &PAUSE_TX_OPTIONS).await?;
    Ok(())
}

async fn execute(
    read_config: &CliConfig,
    operator: &PauseOperator,
    proposal_id: Address,
) -> anyhow::Result<()> {
    let client = client(read_config, operator).await?;
    if client.onchain_state().state().hashi().config.paused() {
        return Ok(());
    }
    let execute =
        client.build_execute_proposal_transaction(proposal_id, &ProposalType::EmergencyPause)?;
    client.finalize_tx(execute, &PAUSE_TX_OPTIONS).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use e2e_tests::TestNetworksBuilder;
    use hashi::cli::PAUSE_GAS_BUDGET;
    use hashi::cli::PAUSE_GAS_PRICE;
    use hashi_types::move_types::ConfigValue;
    use sui_crypto::SuiSigner;
    use sui_crypto::ed25519::Ed25519PrivateKey;
    use sui_crypto::simple::SimpleKeypair;
    use sui_rpc::Client;
    use sui_rpc::field::FieldMask;
    use sui_rpc::field::FieldMaskUtil;
    use sui_rpc::proto::sui::rpc::v2::ExecuteTransactionRequest;
    use sui_rpc::proto::sui::rpc::v2::GetCheckpointRequest;
    use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
    use sui_sdk_types::Command;
    use sui_sdk_types::GasPayment;
    use sui_sdk_types::Transaction;
    use sui_sdk_types::TransactionKind;

    use crate::config::PauseConfig;

    #[tokio::test]
    async fn pause_requires_configuration() {
        let error = initiate_pause(&Config::for_tests()).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "pause configuration is required to initiate a pause"
        );
    }

    #[tokio::test]
    async fn pause_with_one_operator() -> anyhow::Result<()> {
        assert_pause(&[Some(0)], 2000, 1).await
    }

    #[tokio::test]
    async fn pause_skips_failing_operators() -> anyhow::Result<()> {
        assert_pause(&[None, Some(0), None, Some(1)], 4000, 2).await
    }

    /// Each operator is a node's key, or `None` for an unreadable key file.
    async fn assert_pause(
        operators: &[Option<usize>],
        threshold: u64,
        expected_votes: usize,
    ) -> anyhow::Result<()> {
        let networks = TestNetworksBuilder::new()
            .with_nodes(4)
            .with_onchain_config(
                "governance_emergency_pause_threshold_bps",
                ConfigValue::U64(threshold),
            )
            .build()
            .await?;
        let ids = networks.hashi_network().ids();
        let nodes = networks.hashi_network().nodes();
        let keys = tempfile::tempdir()?;
        let mut pause_operators = Vec::new();
        for (index, operator) in operators.iter().enumerate() {
            let key_path = keys.path().join(format!("operator-{index}.pem"));
            let node = nodes[operator.unwrap_or(0)].config();
            let key = match operator {
                Some(_) => node.operator_private_key.clone().unwrap(),
                None => "not a key".to_owned(),
            };
            std::fs::write(&key_path, key)?;
            pause_operators.push(PauseOperator {
                validator_address: node.validator_address()?,
                key_path,
            });
        }
        let mut config = Config::for_tests();
        // Keep the default unreachable audit RPC to prove pause uses only the fullnode.
        config.sui.package_id = Some(ids.package_id);
        config.pause = Some(PauseConfig {
            transaction_rpc_url: networks.sui_network().rpc_url.clone(),
            operators: pause_operators,
            object_id: Some(ids.hashi_object_id),
            autopause: false,
        });
        let read_config = CliConfig {
            sui_rpc_url: networks.sui_network().rpc_url.clone(),
            package_id: Some(ids.package_id),
            hashi_object_id: Some(ids.hashi_object_id),
            ..CliConfig::default()
        };
        let before = HashiClient::new(&read_config).await?;
        assert!(!before.onchain_state().state().hashi().config.paused());
        let mut client =
            hashi::sui_rpc_client::new_sui_rpc_client(&networks.sui_network().rpc_url)?;
        let first_checkpoint = client
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner()
            .checkpoint_height();
        assert!(initiate_pause(&config).await?);
        let steps = pause_steps(&mut client, first_checkpoint, expected_votes + 1).await?;
        assert!(
            steps
                .iter()
                .all(|(_, payment)| payment.price == PAUSE_GAS_PRICE
                    && payment.budget == PAUSE_GAS_BUDGET
                    && payment.objects.is_empty()),
            "{steps:?}"
        );
        let paused = HashiClient::new(&read_config).await?;
        assert!(paused.onchain_state().state().hashi().config.paused());
        let executed = paused.fetch_executed_proposals();
        let proposal = executed
            .iter()
            .find(|proposal| proposal.proposal_type == ProposalType::EmergencyPause)
            .context("executed pause proposal not found")?;
        let details = paused.fetch_proposal_details(proposal.id).await?;
        assert_eq!(details.votes.len(), expected_votes);

        // An already-paused bridge needs no signing credentials.
        keys.close()?;
        config.pause.as_mut().unwrap().operators.clear();
        assert!(!initiate_pause(&config).await?);
        Ok(())
    }

    #[tokio::test]
    async fn another_operator_executes_when_the_creator_cannot_pay() -> anyhow::Result<()> {
        let mut networks = TestNetworksBuilder::new()
            .with_nodes(4)
            .with_onchain_config(
                "governance_emergency_pause_threshold_bps",
                ConfigValue::U64(4000),
            )
            .build()
            .await?;
        let ids = networks.hashi_network().ids();
        let rpc_url = networks.sui_network().rpc_url.clone();
        let mut client = hashi::sui_rpc_client::new_sui_rpc_client(&rpc_url)?;
        let creator = SimpleKeypair::from(Ed25519PrivateKey::new([9; 32]));
        let creator_address = creator.verifying_key().derive_address();
        let (delegator_address, voter_validator, voter_key) = {
            let nodes = networks.hashi_network().nodes();
            let delegator = nodes[0].config();
            let rotation = hashi::sui_tx_executor::build_register_or_update_validator_tx(
                &mut client,
                &ids,
                ids.package_id,
                delegator,
                Some(creator_address),
                None,
                None,
                None,
            )
            .await?
            .context("the rotation changes the member record")?;
            let signature = delegator
                .operator_private_key()?
                .sign_transaction(&rotation)?;
            let response = client
                .execute_transaction_and_wait_for_checkpoint(
                    ExecuteTransactionRequest::new(rotation.into())
                        .with_signatures(vec![signature.into()])
                        .with_read_mask(FieldMask::from_str("*")),
                    Duration::from_secs(30),
                )
                .await?
                .into_inner();
            ensure!(
                response.transaction().effects().status().success(),
                "the rotation failed"
            );
            let voter = nodes[1].config();
            (
                delegator.validator_address()?,
                voter.validator_address()?,
                voter.operator_private_key.clone().unwrap(),
            )
        };
        networks
            .sui_network_mut()
            .fund_address_balances(&[(creator_address, PAUSE_GAS_BUDGET + PAUSE_GAS_BUDGET / 10)])
            .await?;
        let keys = tempfile::tempdir()?;
        let creator_path = keys.path().join("creator.pem");
        std::fs::write(&creator_path, creator.to_pem()?)?;
        let voter_address = SimpleKeypair::from_pem(&voter_key)?
            .verifying_key()
            .derive_address();
        let voter_path = keys.path().join("voter.pem");
        std::fs::write(&voter_path, voter_key)?;
        let mut config = Config::for_tests();
        config.sui.package_id = Some(ids.package_id);
        config.pause = Some(PauseConfig {
            transaction_rpc_url: rpc_url,
            operators: vec![
                PauseOperator {
                    validator_address: delegator_address,
                    key_path: creator_path,
                },
                PauseOperator {
                    validator_address: voter_validator,
                    key_path: voter_path,
                },
            ],
            object_id: Some(ids.hashi_object_id),
            autopause: false,
        });
        let first_checkpoint = client
            .ledger_client()
            .get_service_info(GetServiceInfoRequest::default())
            .await?
            .into_inner()
            .checkpoint_height();

        assert!(initiate_pause(&config).await?);
        let payers = pause_steps(&mut client, first_checkpoint, 3)
            .await?
            .into_iter()
            .map(|(function, payment)| (function, payment.owner))
            .collect::<Vec<_>>();
        assert_eq!(
            payers,
            vec![
                ("propose".to_owned(), creator_address),
                ("vote".to_owned(), voter_address),
                ("execute".to_owned(), voter_address),
            ]
        );
        Ok(())
    }

    async fn pause_steps(
        client: &mut Client,
        mut checkpoint: u64,
        count: usize,
    ) -> anyhow::Result<Vec<(String, GasPayment)>> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut steps = Vec::new();
        while steps.len() < count {
            ensure!(
                tokio::time::Instant::now() < deadline,
                "found {} of {count} pause steps",
                steps.len()
            );
            let request = GetCheckpointRequest::by_sequence_number(checkpoint)
                .with_read_mask(FieldMask::from_paths(["transactions.transaction.bcs"]));
            let Ok(response) = client.ledger_client().get_checkpoint(request).await else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            for executed in response.into_inner().checkpoint().transactions() {
                let transaction = executed.transaction().bcs().deserialize::<Transaction>()?;
                let TransactionKind::ProgrammableTransaction(ptb) = &transaction.kind else {
                    continue;
                };
                let step = ptb.commands.iter().find_map(|command| match command {
                    Command::MoveCall(call)
                        if call.module.as_str() == "emergency_pause"
                            || (call.module.as_str() == "proposal"
                                && call.function.as_str() == "vote") =>
                    {
                        Some(call.function.as_str().to_owned())
                    }
                    _ => None,
                });
                if let Some(function) = step {
                    steps.push((function, transaction.gas_payment));
                }
            }
            checkpoint += 1;
        }
        Ok(steps)
    }
}
