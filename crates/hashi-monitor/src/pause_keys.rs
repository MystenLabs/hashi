// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::Context;
use hashi::sui_tx_executor::SweepOccasion;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use sui_rpc::Client;
use sui_rpc::proto::sui::rpc::v2::GetBalanceRequest;
use sui_rpc::proto::sui::rpc::v2::GetServiceInfoRequest;
use sui_sdk_types::StructTag;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::config::Config;
use crate::config::PauseConfig;
use crate::findings::MonitorFinding;
use crate::findings::PauseKeyUnusableReason;
use crate::pause::PAUSE_KEY_MIN_ADDRESS_BALANCE_MIST;

const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, Default)]
pub struct PauseKeyCheck {
    pub findings: Vec<MonitorFinding>,
    pub read_through: UnixSeconds,
}

pub fn spawn(cfg: &Config) -> Option<watch::Receiver<PauseKeyCheck>> {
    let pause = cfg
        .pause
        .clone()
        .filter(|pause| !pause.operators.is_empty())?;
    let (sender, receiver) = watch::channel(PauseKeyCheck::default());
    tokio::spawn(run(pause, sender));
    Some(receiver)
}

async fn run(pause: PauseConfig, check: watch::Sender<PauseKeyCheck>) {
    let mut client = match hashi::sui_rpc_client::new_sui_rpc_client(&pause.transaction_rpc_url) {
        Ok(client) => client,
        Err(error) => {
            tracing::error!("pause keys unchecked: no client for the pause endpoint: {error:#}");
            return;
        }
    };
    let sweeping = pause.operators.iter().any(|operator| operator.sweep);
    let mut checks = tokio::time::interval(CHECK_INTERVAL);
    checks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut sweeps = tokio::time::interval(SWEEP_INTERVAL);
    sweeps.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = sweeps.tick(), if sweeping => {
                if let Err(error) = sweep_marked_keys(&pause, &mut client).await {
                    tracing::warn!("pause key sweep failed: {error:#}");
                }
            }
            _ = checks.tick() => {
                let read_through = check.borrow().read_through;
                check.send_replace(check_keys(&pause, &mut client, read_through).await);
            }
        }
    }
}

pub async fn check_keys(
    pause: &PauseConfig,
    client: &mut Client,
    read_through: UnixSeconds,
) -> PauseKeyCheck {
    let mut findings = Vec::new();
    let mut read_all = true;
    for operator in &pause.operators {
        let validator = operator.validator_address;
        let address = match hashi::keys::load_keypair_from_path(&operator.key_path) {
            Ok(key) => key.verifying_key().derive_address(),
            Err(error) => {
                tracing::warn!(
                    %validator,
                    key = %operator.key_path.display(),
                    "pause key unreadable: {error:#}"
                );
                findings.push(MonitorFinding::PauseKeyUnusable {
                    validator,
                    reason: PauseKeyUnusableReason::Unreadable,
                });
                continue;
            }
        };
        match balances(client, address).await {
            Ok((address_balance, coin_balance))
                if address_balance < PAUSE_KEY_MIN_ADDRESS_BALANCE_MIST =>
            {
                findings.push(MonitorFinding::PauseKeyUnusable {
                    validator,
                    reason: PauseKeyUnusableReason::Underfunded {
                        address,
                        address_balance,
                        coin_balance,
                    },
                })
            }
            Ok(_) => {}
            Err(error) => {
                read_all = false;
                tracing::warn!(%validator, %address, "pause key balance read failed: {error:#}");
            }
        }
    }
    PauseKeyCheck {
        findings,
        read_through: if read_all {
            now_timestamp_secs()
        } else {
            read_through
        },
    }
}

async fn balances(
    client: &mut Client,
    owner: sui_sdk_types::Address,
) -> anyhow::Result<(u64, u64)> {
    let balance = client
        .state_client()
        .get_balance(
            GetBalanceRequest::default()
                .with_owner(owner)
                .with_coin_type(StructTag::sui()),
        )
        .await?
        .into_inner()
        .balance
        .context("the pause endpoint reported no balance")?;
    Ok((
        balance.address_balance_opt().unwrap_or(0),
        balance.coin_balance_opt().unwrap_or(0),
    ))
}

pub async fn sweep_marked_keys(pause: &PauseConfig, client: &mut Client) -> anyhow::Result<()> {
    let info = client
        .ledger_client()
        .get_service_info(GetServiceInfoRequest::default())
        .await?
        .into_inner();
    let chain = info
        .chain_id()
        .parse()
        .context("the pause endpoint reported an invalid chain ID")?;
    let epoch = info
        .epoch_opt()
        .context("the pause endpoint reported no epoch")?;

    let mut swept = BTreeSet::new();
    for operator in pause.operators.iter().filter(|operator| operator.sweep) {
        let key = match hashi::keys::load_keypair_from_path(&operator.key_path) {
            Ok(key) => key,
            Err(error) => {
                tracing::warn!(
                    validator = %operator.validator_address,
                    key = %operator.key_path.display(),
                    "pause key unreadable: {error:#}"
                );
                continue;
            }
        };
        let address = key.verifying_key().derive_address();
        if !swept.insert(address) {
            continue;
        }
        match hashi::sui_tx_executor::sweep_key_to_address_balance(
            client,
            &key,
            chain,
            || epoch,
            None,
            SweepOccasion::Routine,
        )
        .await
        {
            Ok(0) => {}
            Ok(coin_objects) => tracing::info!(
                %address,
                coin_objects,
                "swept a pause key's coins into its address balance"
            ),
            Err(error) => tracing::warn!(%address, "pause key sweep failed: {error:#}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use e2e_tests::TestNetworksBuilder;
    use sui_crypto::ed25519::Ed25519PrivateKey;
    use sui_crypto::simple::SimpleKeypair;
    use sui_sdk_types::Address;

    use super::*;
    use crate::config::PauseOperator;

    const COINS: u64 = 3_000_000_000;

    fn underfunded(validator: Address, address: Address) -> MonitorFinding {
        MonitorFinding::PauseKeyUnusable {
            validator,
            reason: PauseKeyUnusableReason::Underfunded {
                address,
                address_balance: 0,
                coin_balance: 2 * COINS,
            },
        }
    }

    #[tokio::test]
    async fn a_pause_key_that_cannot_pay_is_reported_until_its_coins_are_swept()
    -> anyhow::Result<()> {
        let mut networks = TestNetworksBuilder::new().with_nodes(4).build().await?;
        let ids = networks.hashi_network().ids();
        let rpc_url = networks.sui_network().rpc_url.clone();
        let keys = tempfile::tempdir()?;
        let swept = Address::from_static("0x9");
        let kept = Address::from_static("0xa");
        let unreadable = Address::from_static("0xb");
        let mut operators = Vec::new();
        let mut addresses = Vec::new();
        for (validator_address, seed, sweep) in [(swept, 9, true), (kept, 10, false)] {
            let key = SimpleKeypair::from(Ed25519PrivateKey::new([seed; 32]));
            let address = key.verifying_key().derive_address();
            networks
                .sui_network_mut()
                .fund(&[(address, COINS), (address, COINS)])
                .await?;
            let key_path = keys.path().join(format!("{seed}.pem"));
            std::fs::write(&key_path, key.to_pem()?)?;
            operators.push(PauseOperator {
                validator_address,
                key_path,
                sweep,
            });
            addresses.push(address);
        }
        operators.push(PauseOperator {
            validator_address: unreadable,
            key_path: keys.path().join("missing.pem"),
            sweep: false,
        });
        let pause = PauseConfig {
            transaction_rpc_url: rpc_url.clone(),
            operators,
            object_id: Some(ids.hashi_object_id),
            autopause: false,
        };
        let unreadable_key = MonitorFinding::PauseKeyUnusable {
            validator: unreadable,
            reason: PauseKeyUnusableReason::Unreadable,
        };
        let mut client = hashi::sui_rpc_client::new_sui_rpc_client(&rpc_url)?;

        let before = check_keys(&pause, &mut client, 0).await;
        assert_eq!(
            before.findings,
            vec![
                underfunded(swept, addresses[0]),
                underfunded(kept, addresses[1]),
                unreadable_key.clone(),
            ]
        );
        assert!(before.read_through > 0);
        sweep_marked_keys(&pause, &mut client).await?;
        assert_eq!(
            check_keys(&pause, &mut client, 0).await.findings,
            vec![underfunded(kept, addresses[1]), unreadable_key]
        );
        Ok(())
    }
}
