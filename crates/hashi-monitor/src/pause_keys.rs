// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use hashi::cli::PAUSE_GAS_BUDGET;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use sui_rpc::Client;
use sui_rpc::proto::sui::rpc::v2::GetBalanceRequest;
use sui_sdk_types::Address;
use sui_sdk_types::StructTag;
use tokio::time::MissedTickBehavior;

use crate::audit::SOURCE_STALE_LIMIT;
use crate::audit::log_findings;
use crate::config::Config;
use crate::config::PauseConfig;
use crate::findings::MonitorFinding;
use crate::findings::PauseKeyUnusableReason;
use crate::metrics::MonitorMetrics;

const CHECK_INTERVAL: Duration = Duration::from_secs(5 * 60);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const SOURCE_PAUSE_KEYS: &str = "pause_keys";

pub async fn run(cfg: Config, metrics: Arc<MonitorMetrics>) {
    let Some(pause) = cfg
        .pause
        .clone()
        .filter(|pause| !pause.operators.is_empty())
    else {
        return;
    };
    let started_at = now_timestamp_secs();
    let mut client = None;
    let mut check = PauseKeyCheck::default();
    let mut checks = tokio::time::interval(CHECK_INTERVAL);
    checks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        checks.tick().await;
        if client.is_none() {
            client = hashi::sui_rpc_client::new_sui_rpc_client(&pause.transaction_rpc_url)
                .inspect_err(|error| {
                    tracing::error!(
                        "pause keys unchecked: no client for the pause endpoint: {error:#}"
                    )
                })
                .ok();
        }
        if let Some(client) = &client {
            let (pause, client, previous) = (pause.clone(), client.clone(), check.clone());
            let mut task =
                tokio::spawn(async move { check_keys(&pause, &client, &previous).await });
            match tokio::time::timeout(CHECK_INTERVAL, &mut task).await {
                Ok(Ok(next)) => check = next,
                Ok(Err(error)) => tracing::error!("pause key check failed: {error}"),
                Err(_) => {
                    task.abort();
                    tracing::error!("pause key check timed out");
                }
            }
        }
        let now = now_timestamp_secs();
        let mut findings = check.findings();
        findings.extend(check.stale(started_at, now));
        log_findings("pause_keys", "balances", &findings, cfg.alert_mode);
        metrics.record_findings(
            findings
                .iter()
                .filter(|finding| finding.alerts_in(cfg.alert_mode)),
            now,
        );
    }
}

#[derive(Clone, Debug, Default)]
pub struct PauseKeyCheck {
    by_operator: Vec<KeyState>,
    read_through: UnixSeconds,
}

#[derive(Clone, Debug)]
struct KeyState {
    unreadable: Option<MonitorFinding>,
    underfunded: Option<MonitorFinding>,
}

impl PauseKeyCheck {
    pub fn findings(&self) -> Vec<MonitorFinding> {
        self.by_operator
            .iter()
            .filter_map(|key| key.unreadable.as_ref().or(key.underfunded.as_ref()))
            .cloned()
            .collect()
    }

    fn stale(&self, started_at: UnixSeconds, now: UnixSeconds) -> Option<MonitorFinding> {
        let checked_through = self.read_through.max(started_at);
        (now.saturating_sub(checked_through) > SOURCE_STALE_LIMIT).then_some(
            MonitorFinding::SourceStale {
                source: SOURCE_PAUSE_KEYS,
                checked_through,
                limit_secs: SOURCE_STALE_LIMIT,
            },
        )
    }
}

pub async fn check_keys(
    pause: &PauseConfig,
    client: &Client,
    previous: &PauseKeyCheck,
) -> PauseKeyCheck {
    let addresses = pause
        .operators
        .iter()
        .map(|operator| {
            operator
                .key_address()
                .inspect_err(|error| tracing::warn!("{error:#}"))
        })
        .collect::<Vec<_>>();
    // One step per validator a key serves, plus an execute.
    let mut steps = BTreeMap::<Address, u64>::new();
    for address in addresses.iter().flatten() {
        *steps.entry(*address).or_insert(1) += 1;
    }
    let read = futures::future::join_all(steps.keys().map(|&address| {
        let mut client = client.clone();
        async move {
            let balance = tokio::time::timeout(READ_TIMEOUT, balances(&mut client, address))
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out after {READ_TIMEOUT:?}")))
                .inspect_err(
                    |error| tracing::warn!(%address, "pause key balance read failed: {error:#}"),
                )
                .ok();
            (address, balance)
        }
    }))
    .await
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    let mut by_operator = Vec::with_capacity(addresses.len());
    for (index, (operator, address)) in pause.operators.iter().zip(addresses).enumerate() {
        let validator = operator.validator_address;
        let held = previous
            .by_operator
            .get(index)
            .and_then(|key| key.underfunded.clone());
        let Ok(address) = address else {
            by_operator.push(KeyState {
                unreadable: Some(MonitorFinding::PauseKeyUnusable {
                    validator,
                    reason: PauseKeyUnusableReason::Unreadable,
                }),
                underfunded: held,
            });
            continue;
        };
        let required = PAUSE_GAS_BUDGET * steps[&address];
        let underfunded = match read[&address] {
            Some((address_balance, coin_balance)) => {
                (address_balance < required).then_some(MonitorFinding::PauseKeyUnusable {
                    validator,
                    reason: PauseKeyUnusableReason::Underfunded {
                        address,
                        address_balance,
                        coin_balance,
                        required,
                    },
                })
            }
            None => held.filter(|finding| {
                matches!(finding, MonitorFinding::PauseKeyUnusable {
                    reason: PauseKeyUnusableReason::Underfunded { address: held_address, .. },
                    ..
                } if *held_address == address)
            }),
        };
        by_operator.push(KeyState {
            unreadable: None,
            underfunded,
        });
    }
    PauseKeyCheck {
        by_operator,
        read_through: if read.values().all(Option::is_some) {
            now_timestamp_secs()
        } else {
            previous.read_through
        },
    }
}

async fn balances(client: &mut Client, owner: Address) -> anyhow::Result<(u64, u64)> {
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

#[cfg(test)]
mod tests {
    use e2e_tests::TestNetworksBuilder;
    use sui_crypto::ed25519::Ed25519PrivateKey;
    use sui_crypto::simple::SimpleKeypair;

    use super::*;
    use crate::config::PauseOperator;

    #[test]
    fn an_unreadable_pause_key_error_names_neither_its_path_nor_its_contents() {
        let operator = PauseOperator {
            validator_address: Address::from_static("0xb"),
            key_path: "-----BEGIN PRIVATE KEY----- secret".into(),
        };
        let error = format!("{:#}", operator.key_address().unwrap_err());
        assert!(!error.contains("secret"), "{error}");
        assert!(error.contains("not found"), "{error}");
    }

    #[tokio::test]
    async fn the_check_reports_its_findings_without_the_auditor() -> anyhow::Result<()> {
        let keys = tempfile::tempdir()?;
        let mut cfg = Config::for_tests();
        cfg.pause = Some(pause_config(
            "http://127.0.0.1:9",
            vec![PauseOperator {
                validator_address: Address::from_static("0xb"),
                key_path: keys.path().join("missing.pem"),
            }],
        ));
        let metrics = Arc::new(MonitorMetrics::new());
        let task = tokio::spawn(run(cfg, metrics.clone()));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !metrics.render().contains("kind=\"PauseKeyUnusable\"") {
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "no finding recorded"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        task.abort();
        Ok(())
    }

    fn pause_config(rpc_url: &str, operators: Vec<PauseOperator>) -> PauseConfig {
        PauseConfig {
            transaction_rpc_url: rpc_url.to_owned(),
            operators,
            object_id: None,
            autopause: false,
        }
    }

    fn underfunded(
        validator: Address,
        address: Address,
        coin_balance: u64,
        required: u64,
    ) -> MonitorFinding {
        MonitorFinding::PauseKeyUnusable {
            validator,
            reason: PauseKeyUnusableReason::Underfunded {
                address,
                address_balance: 0,
                coin_balance,
                required,
            },
        }
    }

    #[tokio::test]
    async fn a_pause_key_must_hold_a_budget_for_every_step_it_may_sign() -> anyhow::Result<()> {
        let mut networks = TestNetworksBuilder::new().with_nodes(4).build().await?;
        let rpc_url = networks.sui_network().rpc_url.clone();
        let keys = tempfile::tempdir()?;
        let node_path = keys.path().join("node.pem");
        let node_validator = {
            let node = networks.hashi_network().nodes()[0].config();
            std::fs::write(&node_path, node.operator_private_key.clone().unwrap())?;
            node.validator_address()?
        };
        let shared_key = SimpleKeypair::from(Ed25519PrivateKey::new([9; 32]));
        let address = shared_key.verifying_key().derive_address();
        networks
            .sui_network_mut()
            .fund(&[(address, 4 * PAUSE_GAS_BUDGET)])
            .await?;
        let shared_path = keys.path().join("shared.pem");
        std::fs::write(&shared_path, shared_key.to_pem()?)?;
        let shared = [Address::from_static("0x9"), Address::from_static("0xa")];
        let unreadable = Address::from_static("0xb");
        let mut operators = shared
            .map(|validator_address| PauseOperator {
                validator_address,
                key_path: shared_path.clone(),
            })
            .to_vec();
        operators.push(PauseOperator {
            validator_address: unreadable,
            key_path: keys.path().join("missing.pem"),
        });
        operators.push(PauseOperator {
            validator_address: node_validator,
            key_path: node_path,
        });
        let pause = pause_config(&rpc_url, operators);
        let client = hashi::sui_rpc_client::new_sui_rpc_client(&rpc_url)?;

        let check = check_keys(&pause, &client, &PauseKeyCheck::default()).await;
        assert_eq!(
            check.findings(),
            vec![
                underfunded(
                    shared[0],
                    address,
                    4 * PAUSE_GAS_BUDGET,
                    3 * PAUSE_GAS_BUDGET
                ),
                underfunded(
                    shared[1],
                    address,
                    4 * PAUSE_GAS_BUDGET,
                    3 * PAUSE_GAS_BUDGET
                ),
                MonitorFinding::PauseKeyUnusable {
                    validator: unreadable,
                    reason: PauseKeyUnusableReason::Unreadable,
                },
            ]
        );
        assert!(check.read_through > 0);
        Ok(())
    }

    #[tokio::test]
    async fn an_underfunded_key_stays_flagged_while_unreadable_or_unread() -> anyhow::Result<()> {
        let keys = tempfile::tempdir()?;
        let key = SimpleKeypair::from(Ed25519PrivateKey::new([9; 32]));
        let key_path = keys.path().join("key.pem");
        let validator_address = Address::from_static("0x9");
        let pause = pause_config(
            "http://127.0.0.1:9",
            vec![PauseOperator {
                validator_address,
                key_path: key_path.clone(),
            }],
        );
        let funding = underfunded(
            validator_address,
            key.verifying_key().derive_address(),
            0,
            2 * PAUSE_GAS_BUDGET,
        );
        let previous = PauseKeyCheck {
            by_operator: vec![KeyState {
                unreadable: None,
                underfunded: Some(funding.clone()),
            }],
            read_through: 7,
        };
        let client = hashi::sui_rpc_client::new_sui_rpc_client(&pause.transaction_rpc_url)?;

        let unreadable = check_keys(&pause, &client, &previous).await;
        assert_eq!(
            unreadable.findings(),
            vec![MonitorFinding::PauseKeyUnusable {
                validator: validator_address,
                reason: PauseKeyUnusableReason::Unreadable,
            }]
        );
        std::fs::write(&key_path, key.to_pem()?)?;
        let unread = check_keys(
            &pause,
            &client,
            &PauseKeyCheck {
                read_through: 7,
                ..unreadable
            },
        )
        .await;
        assert_eq!(unread.findings(), vec![funding]);
        assert_eq!(unread.read_through, 7);
        Ok(())
    }
}
