// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::Auditor;
use super::rpc_pollers::SOURCE_STALE_LIMIT;
use crate::findings::MonitorFinding;
use crate::rpc::btc::MAINNET_MIN_CONFIRMATIONS;
use crate::rpc::sui::HashiSettings;
use crate::rpc::sui::SettingsRead;
use bitcoin::Network;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use std::time::Duration;

const SOURCE_SETTINGS: &str = "settings";
pub(super) const SETTINGS_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SETTINGS_RETRY_DELAY: Duration = Duration::from_secs(1);

impl Auditor {
    pub(super) async fn tick_btc_with_settings(&mut self) {
        self.reread_settings().await;
        if let Err(error) = self.tick_btc() {
            tracing::warn!(source = "btc", ?error, "btc tick failed; continuing");
        }
    }

    pub(super) async fn reread_settings(&mut self) {
        let min_version = self
            .rpc_pollers
            .sui_poller
            .newest_hashi_version()
            .max(self.rpc_pollers.settings_version);
        let hashi_object_id = self.rpc_pollers.hashi_object_id;
        let sui_poller = &mut self.rpc_pollers.sui_poller;
        let read = read_fresh(
            async || sui_poller.read_settings(hashi_object_id).await,
            min_version,
        )
        .await;
        match read {
            Ok(read) => self.apply_settings(read),
            Err(error) => tracing::warn!(
                ?error,
                "settings read failed; judging at the applied settings"
            ),
        }
    }

    fn apply_settings(&mut self, read: SettingsRead) {
        let version_read = read.version_read();
        let changed_by = read.changed_by;
        let onchain = read.settings;
        let pollers = &mut self.rpc_pollers;
        let applied = lower_settings(
            pollers.settings,
            onchain,
            self.cfg.deployment.bitcoin_network,
        );
        if onchain != pollers.onchain_settings {
            tracing::warn!(
                onchain_confirmation_threshold = onchain.confirmation_threshold,
                onchain_deposit_delay_secs = onchain.deposit_delay_secs,
                applied_confirmation_threshold = applied.confirmation_threshold,
                applied_deposit_delay_secs = applied.deposit_delay_secs,
                "Hashi's deposit settings changed"
            );
            pollers.onchain_settings = onchain;
        }
        if applied != pollers.settings {
            pollers
                .btc_client
                .set_required_confirmations(applied.confirmation_threshold);
            pollers
                .reference_btc
                .set_confirmations(applied.confirmation_threshold);
            pollers.settings = applied;
        }
        pollers.settings_version = read.version;
        pollers.settings_read_at = now_timestamp_secs();
        self.metrics.set_deposit_settings(applied, onchain);
        self.offer_version_read(version_read, changed_by);
    }

    pub(super) fn stale_settings(&self, now: UnixSeconds) -> Option<MonitorFinding> {
        let checked_through = self.rpc_pollers.settings_read_at.max(self.started_at);
        (now.saturating_sub(checked_through) > SOURCE_STALE_LIMIT).then_some(
            MonitorFinding::SourceStale {
                source: SOURCE_SETTINGS,
                checked_through,
                limit_secs: SOURCE_STALE_LIMIT,
            },
        )
    }
}

fn lower_settings(
    applied: HashiSettings,
    onchain: HashiSettings,
    network: Network,
) -> HashiSettings {
    let floor = if network == Network::Bitcoin {
        MAINNET_MIN_CONFIRMATIONS
    } else {
        1
    };
    HashiSettings {
        confirmation_threshold: applied
            .confirmation_threshold
            .min(onchain.confirmation_threshold)
            .max(floor),
        deposit_delay_secs: applied.deposit_delay_secs.min(onchain.deposit_delay_secs),
    }
}

async fn read_fresh(
    mut read: impl AsyncFnMut() -> anyhow::Result<SettingsRead>,
    min_version: u64,
) -> anyhow::Result<SettingsRead> {
    let mut last_error = None;
    let fresh = tokio::time::timeout(SETTINGS_READ_TIMEOUT, async {
        loop {
            match read().await {
                Ok(settings) if settings.version >= min_version => return settings,
                Ok(settings) => {
                    tracing::debug!(
                        version = settings.version,
                        min_version,
                        "the Sui node is behind; reading the settings again"
                    );
                    last_error = None;
                }
                Err(error) => {
                    tracing::debug!(?error, "settings read failed; reading again");
                    last_error = Some(error);
                }
            }
            tokio::time::sleep(SETTINGS_RETRY_DELAY).await;
        }
    })
    .await;
    fresh.map_err(|_| {
        let timeout = format!(
            "no settings read of the Hashi object at version {min_version} or later finished within {SETTINGS_READ_TIMEOUT:?}"
        );
        match last_error {
            Some(error) => error.context(timeout),
            None => anyhow::anyhow!(timeout),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::auditor_with;
    use crate::audit::tests::auditor_with_pool;
    use crate::config::Config;
    use crate::domain::DepositId;
    use crate::domain::SuiDepositApprovedEvent;
    use crate::metrics::MonitorMetrics;
    use crate::rpc::sui::tests::poller_serving_hashi;
    use crate::rpc::sui::versions::VersionRead;
    use crate::test_utils::btc_rpc_answering;
    use crate::test_utils::p2wpkh;
    use crate::test_utils::synced_btc_node_answers;
    use crate::test_utils::txid;
    use bitcoin::Amount;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use bitcoin::TxOut;
    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::transaction::Version;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use sui_sdk_types::Address;
    use sui_sdk_types::Digest;

    fn settings(confirmation_threshold: u64, deposit_delay_secs: u64) -> HashiSettings {
        HashiSettings {
            confirmation_threshold,
            deposit_delay_secs,
        }
    }

    fn read(version: u64) -> SettingsRead {
        SettingsRead {
            settings: settings(3, 300),
            version,
            enabled_versions: BTreeSet::new(),
            newest_package: None,
            changed_by: Some(Digest::default()),
        }
    }

    fn auditor_with_btc_answers(bodies: Vec<String>) -> Auditor {
        let (rpc_url, _server) = btc_rpc_answering(bodies);
        let mut cfg = Config::for_tests();
        cfg.btc.rpc_url = rpc_url;
        auditor_with(&cfg, Arc::new(MonitorMetrics::new()))
    }

    fn approval(deposit_id: DepositId, timestamp_secs: UnixSeconds) -> SuiDepositApprovedEvent {
        SuiDepositApprovedEvent {
            timestamp_secs,
            request_id: Address::new([1; 32]),
            deposit_id,
            amount: 5_000,
            script_pubkey: p2wpkh(0x54),
        }
    }

    #[test]
    fn a_lowering_applies_at_once_and_a_raise_waits_for_a_restart() {
        let lowered = lower_settings(settings(6, 600), settings(3, 300), Network::Testnet);
        assert_eq!(lowered, settings(3, 300));
        assert_eq!(
            lower_settings(lowered, settings(8, 900), Network::Testnet),
            settings(3, 300)
        );
        let after_a_raise = lower_settings(settings(6, 600), settings(8, 900), Network::Testnet);
        assert_eq!(after_a_raise, settings(6, 600));
        assert_eq!(
            lower_settings(after_a_raise, settings(7, 400), Network::Testnet),
            settings(6, 400)
        );
    }

    #[test]
    fn a_threshold_is_never_below_one_or_below_six_on_mainnet() {
        assert_eq!(
            lower_settings(settings(6, 600), settings(2, 300), Network::Bitcoin),
            settings(6, 300)
        );
        assert_eq!(
            lower_settings(settings(6, 600), settings(2, 300), Network::Testnet4),
            settings(2, 300)
        );
        assert_eq!(
            lower_settings(settings(6, 600), settings(0, 300), Network::Testnet4),
            settings(1, 300)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_read_from_a_node_that_is_behind_is_read_again() {
        let mut reads = vec![read(100), read(99)];
        let fresh = read_fresh(async || Ok(reads.pop().unwrap()), 100).await;

        assert_eq!(fresh.unwrap(), read(100));
        assert!(reads.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_read_is_read_again() {
        let mut attempts = 0;
        let fresh = read_fresh(
            async || {
                attempts += 1;
                if attempts == 1 {
                    anyhow::bail!("unavailable");
                }
                Ok(read(100))
            },
            100,
        )
        .await;

        assert_eq!(fresh.unwrap(), read(100));
        assert_eq!(attempts, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_node_that_stays_behind_times_out() {
        let mut attempts = 0;
        let error = read_fresh(
            async || {
                attempts += 1;
                Ok(read(99))
            },
            100,
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("version 100"), "{error}");
        assert!(attempts > 1);
    }

    #[tokio::test]
    async fn a_read_older_than_the_newest_transaction_or_the_last_read_is_read_again() {
        for (newest_transaction, last_read) in [(10, 0), (0, 10)] {
            let mut auditor = auditor_with_pool().await;
            auditor.rpc_pollers.sui_poller =
                poller_serving_hashi(vec![(5, 3), (10, 4)], newest_transaction).await;
            auditor.rpc_pollers.settings_version = last_read;

            auditor.reread_settings().await;

            assert_eq!(auditor.rpc_pollers.settings.confirmation_threshold, 4);
            assert_eq!(auditor.rpc_pollers.settings_version, 10);
        }
    }

    #[tokio::test]
    async fn a_lowering_reaches_both_bitcoin_sources_and_the_deposit_delay() {
        let mut auditor = auditor_with_pool().await;
        auditor.rpc_pollers.settings_read_at = 0;

        auditor.apply_settings(read(7));

        let pollers = &auditor.rpc_pollers;
        assert_eq!(pollers.settings, settings(3, 300));
        assert_eq!(pollers.onchain_settings, settings(3, 300));
        assert_eq!(pollers.settings_version, 7);
        assert_eq!(pollers.btc_client.required_confirmations(), 3);
        assert_eq!(pollers.reference_btc.confirmations(), 3);
        assert!(pollers.settings_read_at > 0);
    }

    #[tokio::test]
    async fn an_applied_read_waits_to_be_judged_as_the_version_read() {
        let mut auditor = auditor_with_pool().await;
        let cap = Some((2, Address::new([0x22; 32])));

        auditor.apply_settings(SettingsRead {
            enabled_versions: BTreeSet::from([1, 2]),
            newest_package: cap,
            ..read(7)
        });

        assert_eq!(
            auditor.version_reads.pending.map(|pending| pending.read),
            Some(VersionRead {
                hashi_version: 7,
                upgrade_cap: cap,
                enabled_versions: BTreeSet::from([1, 2]),
            })
        );
    }

    #[tokio::test]
    async fn a_deposit_at_the_depth_hashi_lowered_to_settles_at_the_next_bitcoin_tick() {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: p2wpkh(0x54),
            }],
        };
        let mut bodies = synced_btc_node_answers();
        bodies.extend([
            format!(
                r#"[{{"result":{{"hex":"{}","blockhash":"{}","confirmations":3}},"error":null,"id":0}}]"#,
                serialize_hex(&tx),
                "11".repeat(32),
            ),
            r#"[{"result":{"time":900,"height":98},"error":null,"id":0}]"#.to_string(),
            format!(r#"[{{"result":"{}","error":null,"id":0}}]"#, "22".repeat(32)),
            r#"[{"result":{"time":1000,"height":100},"error":null,"id":0}]"#.to_string(),
            r#"[{"result":{"confirmations":3},"error":null,"id":0}]"#.to_string(),
        ]);
        let mut auditor = auditor_with_btc_answers(bodies);
        auditor.rpc_pollers.sui_poller = poller_serving_hashi(vec![(10, 3)], 0).await;
        let approval = approval(
            DepositId::new(tx.compute_txid(), 0),
            now_timestamp_secs() - 3_600,
        );
        auditor
            .unsettled_approvals
            .insert(approval.request_id, (approval, Some(1)));

        auditor.tick_btc_with_settings().await;

        assert!(
            !auditor.metrics.render().contains("DepositUnbacked"),
            "{}",
            auditor.metrics.render()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_settings_read_still_lets_an_unbacked_deposit_out() {
        let in_ibd = r#"{"result":{"chain":"regtest","blocks":90,"headers":100,"time":0,"initialblockdownload":true},"error":null,"id":"hashi-monitor"}"#;
        let mut auditor = auditor_with_btc_answers(vec![in_ibd.to_string()]);
        let approval = approval(DepositId::new(txid(1), 0), 1_000);
        auditor
            .unsettled_approvals
            .insert(approval.request_id, (approval, Some(1)));
        let before = auditor.rpc_pollers.settings;
        let read_at = auditor.rpc_pollers.settings_read_at;

        auditor.tick_btc_with_settings().await;

        assert!(
            auditor.metrics.render().contains(
                r#"hashi_monitor_last_finding_timestamp_seconds{kind="DepositUnbacked"}"#
            )
        );
        assert_eq!(auditor.rpc_pollers.settings, before);
        assert_eq!(auditor.rpc_pollers.settings_read_at, read_at);
    }

    #[tokio::test]
    async fn the_settings_read_is_stale_after_three_hours_without_a_good_read() {
        let mut auditor = auditor_with_pool().await;
        auditor.started_at = 1_000;
        auditor.rpc_pollers.settings_read_at = 2_000;

        assert_eq!(auditor.stale_settings(2_000 + SOURCE_STALE_LIMIT), None);
        assert_eq!(
            auditor.stale_settings(2_001 + SOURCE_STALE_LIMIT),
            Some(MonitorFinding::SourceStale {
                source: SOURCE_SETTINGS,
                checked_through: 2_000,
                limit_secs: SOURCE_STALE_LIMIT,
            })
        );
        auditor.started_at = 5_000;
        assert_eq!(auditor.stale_settings(2_001 + SOURCE_STALE_LIMIT), None);
    }
}
