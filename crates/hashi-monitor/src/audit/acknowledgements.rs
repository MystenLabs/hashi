// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::Context;
use bitcoin::OutPoint;
use serde::Deserialize;
use sui_sdk_types::Address;
use sui_sdk_types::StructTag;

use super::Auditor;
use crate::findings::BtcRpcInconsistency;
use crate::findings::FindingIdentity;
use crate::findings::MonitorFinding;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgementFile {
    #[serde(default)]
    acknowledgements: Vec<AcknowledgementEntry>,
    #[serde(default)]
    ignored_types: Vec<String>,
    #[serde(default)]
    upgrades: Vec<UpgradeEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpgradeEntry {
    version: u64,
    digest: String,
    exclusive: bool,
}

#[derive(Debug, Default, PartialEq)]
pub(super) struct AcknowledgementList {
    pub(super) acknowledged: BTreeSet<FindingIdentity>,
    /// Types of later package versions, in Sui's canonical form.
    pub(super) ignored_types: BTreeSet<String>,
    /// The upgrades a runner rebuilt, as (version, digest, exclusive).
    pub(super) upgrades: BTreeSet<(u64, String, bool)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcknowledgementEntry {
    kind: String,
    #[serde(default)]
    reason: Option<String>,
    subject: String,
}

impl Auditor {
    pub(super) async fn reload_acknowledgements(&mut self) {
        let Some(path) = self.cfg.acknowledgement_file.clone() else {
            return;
        };
        match read_acknowledgements(&path).await {
            Ok(list) => {
                if list.acknowledged != self.acknowledged
                    || list.ignored_types != self.ignored_types
                    || list.upgrades != self.listed_upgrades
                {
                    tracing::info!(
                        entries = list.acknowledged.len(),
                        ignored_types = list.ignored_types.len(),
                        upgrades = list.upgrades.len(),
                        path = %path.display(),
                        "read the acknowledgement file"
                    );
                    self.acknowledged = list.acknowledged;
                    self.ignored_types = list.ignored_types;
                    self.listed_upgrades = list.upgrades;
                }
            }
            Err(error) => {
                let unreadable = MonitorFinding::AcknowledgementFileUnreadable {
                    path: path.display().to_string(),
                    error: format!("{error:#}"),
                };
                self.report_findings("acknowledgements", &[unreadable]);
            }
        }
    }

    pub(super) fn unacknowledged(
        &mut self,
        phase: &'static str,
        findings: &[MonitorFinding],
    ) -> Vec<MonitorFinding> {
        let mut reported = Vec::with_capacity(findings.len());
        for finding in findings {
            let identity = finding.identity();
            if identity
                .as_ref()
                .is_some_and(|identity| self.suppresses(identity))
            {
                tracing::info!(phase, %finding, "acknowledged finding");
            } else {
                if let Some(identity) = identity {
                    let listed = self.acknowledged.contains(&identity);
                    if self.shown_findings.insert(identity) && !listed {
                        self.suppression_save_due = true;
                    }
                }
                reported.push(finding.clone());
            }
        }
        reported
    }

    pub(super) fn suppresses(&self, identity: &FindingIdentity) -> bool {
        self.shown_findings.contains(identity) && self.acknowledged.contains(identity)
    }

    pub(super) fn forget_shown_for(&mut self, outpoint: OutPoint) {
        let spent = MonitorFinding::UtxoUnexpectedSpend {
            outpoint,
            amount: 0,
        };
        let vanished = MonitorFinding::BtcRpcInconsistency(BtcRpcInconsistency::UtxoVanished {
            outpoint,
            first_seen: 0,
        });
        self.forget_shown(&spent);
        self.forget_shown(&vanished);
    }

    pub(super) fn forget_shown(&mut self, finding: &MonitorFinding) {
        if let Some(identity) = finding.identity() {
            self.suppression_save_due |= self.shown_findings.remove(&identity);
        }
    }
}

async fn read_acknowledgements(path: &Path) -> anyhow::Result<AcknowledgementList> {
    let text = tokio::fs::read_to_string(path)
        .await
        .context("failed to read the file")?;
    parse_acknowledgements(&text)
}

fn parse_acknowledgements(text: &str) -> anyhow::Result<AcknowledgementList> {
    let tree: serde_yaml::Value = serde_yaml::from_str(text).context("failed to parse the yaml")?;
    if tree.is_null() {
        return Ok(AcknowledgementList::default());
    }
    let file: AcknowledgementFile =
        serde_yaml::from_value(tree).context("failed to parse the yaml")?;
    Ok(AcknowledgementList {
        acknowledged: file
            .acknowledgements
            .into_iter()
            .map(canonical)
            .collect::<anyhow::Result<_>>()?,
        ignored_types: file
            .ignored_types
            .iter()
            .map(|name| canonical_type(name))
            .collect::<anyhow::Result<_>>()?,
        upgrades: file
            .upgrades
            .iter()
            .map(|entry| {
                Ok((
                    entry.version,
                    canonical_digest(&entry.digest)?,
                    entry.exclusive,
                ))
            })
            .collect::<anyhow::Result<_>>()?,
    })
}

fn canonical_digest(digest: &str) -> anyhow::Result<String> {
    let bytes = hex::decode(digest.strip_prefix("0x").unwrap_or(digest))
        .with_context(|| format!("upgrade digest {digest}: not hex"))?;
    anyhow::ensure!(
        bytes.len() == 32,
        "upgrade digest {digest}: {} bytes, not 32",
        bytes.len()
    );
    Ok(format!("0x{}", hex::encode(bytes)))
}

fn canonical_type(name: &str) -> anyhow::Result<String> {
    let tag: StructTag = name
        .parse()
        .with_context(|| format!("ignored type {name}: not a type name"))?;
    anyhow::ensure!(
        tag.type_params().is_empty(),
        "ignored type {name}: list a type without its type parameters"
    );
    Ok(tag.to_string())
}

fn canonical(entry: AcknowledgementEntry) -> anyhow::Result<FindingIdentity> {
    let identity = FindingIdentity {
        kind: entry.kind,
        reason: entry.reason,
        subject: entry.subject,
    };
    match (identity.kind.as_str(), identity.reason.as_deref()) {
        ("UtxoUnexpectedSpend", None) | ("BtcRpcInconsistency", Some("UtxoVanished")) => {
            let outpoint: OutPoint = identity
                .subject
                .parse()
                .with_context(|| format!("{identity}: the subject is not an outpoint"))?;
            Ok(FindingIdentity {
                subject: outpoint.to_string(),
                ..identity
            })
        }
        ("UpgradeWithoutProposal", None) | ("VersionNotRebuilt", None) => {
            let version: u64 = identity
                .subject
                .parse()
                .with_context(|| format!("{identity}: the subject is not a version"))?;
            Ok(FindingIdentity {
                subject: version.to_string(),
                ..identity
            })
        }
        ("VersionChangeUnexplained", None) => {
            let hashi_version: u64 = identity.subject.parse().with_context(|| {
                format!("{identity}: the subject is not a Hashi object version")
            })?;
            Ok(FindingIdentity {
                subject: hashi_version.to_string(),
                ..identity
            })
        }
        ("VersionEnabled", None) => {
            let (proposal_id, version) = identity
                .subject
                .split_once(':')
                .and_then(|(proposal_id, version)| {
                    Some((
                        proposal_id.parse::<Address>().ok()?,
                        version.parse::<u64>().ok()?,
                    ))
                })
                .with_context(|| {
                    format!("{identity}: the subject is not <proposal id>:<version>")
                })?;
            Ok(FindingIdentity {
                subject: format!("{proposal_id}:{version}"),
                ..identity
            })
        }
        _ => anyhow::bail!("{identity}: no finding of this kind and reason can be acknowledged"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::auditor_with;
    use crate::config::Config;
    use crate::config::PauseConfig;
    use crate::domain::BtcConfirmedDeposit;
    use crate::domain::DepositId;
    use crate::metrics::MonitorMetrics;
    use crate::rpc::btc::OutpointState;
    use crate::test_utils::approved;
    use crate::test_utils::p2wpkh;
    use crate::test_utils::txid;
    use bitcoin::Amount;
    use bitcoin::TxOut;
    use hashi_types::guardian::time::now_timestamp_secs;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn outpoint(fill: u8) -> OutPoint {
        OutPoint {
            txid: txid(fill),
            vout: 0,
        }
    }

    fn spend(fill: u8) -> MonitorFinding {
        MonitorFinding::UtxoUnexpectedSpend {
            outpoint: outpoint(fill),
            amount: 1_000,
        }
    }

    fn vanished(fill: u8) -> MonitorFinding {
        MonitorFinding::BtcRpcInconsistency(BtcRpcInconsistency::UtxoVanished {
            outpoint: OutPoint {
                txid: txid(fill),
                vout: 1,
            },
            first_seen: 100,
        })
    }

    fn file_of(findings: &[MonitorFinding]) -> String {
        let entries = findings
            .iter()
            .map(|finding| format!("  - {}\n", finding.identity().unwrap()))
            .collect::<String>();
        format!("acknowledgements:\n{entries}")
    }

    async fn auditor_reading(
        dir: &tempfile::TempDir,
        text: &str,
        autopause: bool,
    ) -> (Auditor, Arc<MonitorMetrics>) {
        let path = dir.path().join("acknowledgements.yaml");
        std::fs::write(&path, text).unwrap();
        let mut cfg = Config::for_tests();
        cfg.acknowledgement_file = Some(path);
        cfg.pause = Some(PauseConfig {
            transaction_rpc_url: "http://127.0.0.1:1".to_owned(),
            object_id: None,
            operators: Vec::new(),
            autopause,
        });
        let metrics = Arc::new(MonitorMetrics::new());
        let mut auditor = auditor_with(&cfg, metrics.clone());
        auditor.reload_acknowledgements().await;
        (auditor, metrics)
    }

    fn alerted(metrics: &MonitorMetrics, kind: &str) -> bool {
        metrics.render().contains(&format!("kind=\"{kind}\""))
    }

    fn fresh_metrics(auditor: &mut Auditor) -> Arc<MonitorMetrics> {
        let metrics = Arc::new(MonitorMetrics::new());
        auditor.metrics = metrics.clone();
        metrics
    }

    #[tokio::test]
    async fn an_acknowledgement_listed_before_a_finding_shows_stops_only_its_repeats() {
        let dir = tempfile::tempdir().unwrap();
        let (mut auditor, metrics) = auditor_reading(&dir, &file_of(&[spend(1)]), true).await;

        auditor.report_findings("test", &[spend(1)]);
        assert!(alerted(&metrics, "UtxoUnexpectedSpend"));
        auditor.pause_task.take().unwrap().await.unwrap();

        let metrics = fresh_metrics(&mut auditor);
        auditor.report_findings("test", &[spend(1)]);
        assert!(!alerted(&metrics, "UtxoUnexpectedSpend"));
        assert!(auditor.pause_task.is_none());

        auditor.report_findings("test", &[spend(2)]);
        assert!(alerted(&metrics, "UtxoUnexpectedSpend"));
        assert!(auditor.pause_task.is_some());
    }

    #[tokio::test]
    async fn an_unreadable_file_warns_and_keeps_the_last_list() {
        let dir = tempfile::tempdir().unwrap();
        let (mut auditor, metrics) = auditor_reading(&dir, &file_of(&[vanished(1)]), false).await;
        auditor.report_findings("test", &[vanished(1)]);
        assert!(!alerted(&metrics, "AcknowledgementFileUnreadable"));

        let path = auditor.cfg.acknowledgement_file.clone().unwrap();
        std::fs::write(&path, "acknowledgments: []\n").unwrap();
        auditor.reload_acknowledgements().await;
        assert!(alerted(&metrics, "AcknowledgementFileUnreadable"));

        let metrics = fresh_metrics(&mut auditor);
        auditor.report_findings("test", &[vanished(1)]);
        assert!(!alerted(&metrics, "BtcRpcInconsistency"));
    }

    #[tokio::test]
    async fn a_restart_does_not_show_an_acknowledged_finding_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut auditor, _) = auditor_reading(&dir, &file_of(&[spend(1)]), false).await;
        auditor.report_findings("test", &[spend(1)]);
        let state = auditor.state();

        let (mut restarted, metrics) = auditor_reading(&dir, &file_of(&[spend(1)]), false).await;
        restarted.restore(state);
        restarted.report_findings("test", &[spend(1)]);
        assert!(!alerted(&metrics, "UtxoUnexpectedSpend"));
    }

    fn output() -> TxOut {
        TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: p2wpkh(0x55),
        }
    }

    #[tokio::test]
    async fn a_pool_check_that_reads_an_outpoint_unspent_shows_its_next_spend() {
        let dir = tempfile::tempdir().unwrap();
        let (mut auditor, _) = auditor_reading(&dir, &file_of(&[spend(1)]), false).await;
        let outpoint = outpoint(1);
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&approved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(outpoint.txid, outpoint.vout),
                    amount: 1_000,
                    script_pubkey: p2wpkh(0x55),
                    block_time: 900,
                }))
                .is_empty()
        );
        auditor.report_findings("test", &[spend(1)]);
        let cursor = auditor.rpc_pollers.sui_read_until();
        let unspent = OutpointState::Unspent {
            block_time: cursor,
            output: output(),
        };
        auditor.check_pool_states(&HashMap::from([(outpoint, unspent)]), cursor);
        let spent = OutpointState::Spent { output: output() };
        auditor.check_pool_states(&HashMap::from([(outpoint, spent)]), cursor - 1);

        let metrics = fresh_metrics(&mut auditor);
        assert_eq!(auditor.check_suspect_spends(), vec![spend(1)]);
        assert!(alerted(&metrics, "UtxoUnexpectedSpend"));
    }

    #[tokio::test]
    async fn a_listed_show_waits_for_the_hourly_save_and_other_changes_save_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let (mut auditor, _) = auditor_reading(&dir, &file_of(&[spend(1)]), false).await;
        auditor.last_snapshot_save = now_timestamp_secs();
        auditor.report_findings("test", &[spend(1)]);
        auditor.save_snapshot_if_due().await;
        assert_eq!(auditor.store.load().await.unwrap(), None);

        auditor.report_findings("test", &[spend(2)]);
        auditor.save_snapshot_if_due().await;
        let saved = auditor.store.load().await.unwrap().unwrap();
        assert!(
            saved
                .state
                .shown_findings
                .contains(&spend(2).identity().unwrap())
        );

        let unspent = OutpointState::Unspent {
            block_time: 0,
            output: output(),
        };
        auditor.check_pool_states(&HashMap::from([(outpoint(2), unspent)]), 0);
        auditor.save_snapshot_if_due().await;
        let saved = auditor.store.load().await.unwrap().unwrap();
        assert!(
            !saved
                .state
                .shown_findings
                .contains(&spend(2).identity().unwrap())
        );
    }

    #[test]
    fn the_logged_entry_reads_back_as_the_findings_identity() {
        for finding in [spend(1), vanished(2)] {
            assert_eq!(
                parse_acknowledgements(&file_of(std::slice::from_ref(&finding)))
                    .unwrap()
                    .acknowledged,
                BTreeSet::from([finding.identity().unwrap()])
            );
        }
    }

    #[test]
    fn only_entries_that_a_finding_can_have_are_read() {
        let outpoint = outpoint(1);
        assert_eq!(
            parse_acknowledgements("").unwrap(),
            AcknowledgementList::default()
        );
        assert!(
            parse_acknowledgements("acknowledgements: []\n")
                .unwrap()
                .acknowledged
                .is_empty()
        );
        for entry in [
            format!("{{kind: UtxoTooOld, subject: \"{outpoint}\"}}"),
            format!("{{kind: BtcRpcInconsistency, subject: \"{outpoint}\"}}"),
            format!("{{kind: BtcRpcInconsistency, reason: UtxoMismatch, subject: \"{outpoint}\"}}"),
            format!("{{kind: UtxoUnexpectedSpend, reason: Spent, subject: \"{outpoint}\"}}"),
            "{kind: UtxoUnexpectedSpend, subject: \"not an outpoint\"}".to_string(),
            format!("{{kind: UtxoUnexpectedSpend, subject: \"{outpoint}\", spender: x}}"),
        ] {
            assert!(
                parse_acknowledgements(&format!("acknowledgements:\n  - {entry}\n")).is_err(),
                "{entry}"
            );
        }
    }

    #[test]
    fn ignored_types_read_in_canonical_form_and_without_type_parameters() {
        assert_eq!(
            parse_acknowledgements("ignored_types:\n  - \"0x22::added::Event\"\n")
                .unwrap()
                .ignored_types,
            BTreeSet::from([
                "0x0000000000000000000000000000000000000000000000000000000000000022::added::Event"
                    .to_string()
            ])
        );
        for entry in ["not a type", "0x22::added::Event<u64>"] {
            assert!(
                parse_acknowledgements(&format!("ignored_types:\n  - \"{entry}\"\n")).is_err(),
                "{entry}"
            );
        }
    }

    #[test]
    fn upgrades_read_as_versions_with_canonical_32_byte_digests() {
        let text = format!(
            "upgrades:\n  - {{version: 2, digest: \"0x{}\", exclusive: true}}\n  - {{version: 3, digest: \"{}\", exclusive: false}}\n",
            "AB".repeat(32),
            "cd".repeat(32)
        );
        assert_eq!(
            parse_acknowledgements(&text).unwrap().upgrades,
            BTreeSet::from([
                (2, format!("0x{}", "ab".repeat(32)), true),
                (3, format!("0x{}", "cd".repeat(32)), false),
            ])
        );
        for entry in [
            format!(
                "{{version: 2, digest: \"{}\", exclusive: true}}",
                "ab".repeat(31)
            ),
            "{version: 2, digest: \"not hex\", exclusive: true}".to_string(),
            format!("{{digest: \"{}\", exclusive: true}}", "ab".repeat(32)),
        ] {
            let text = format!("upgrades:\n  - {entry}\n");
            assert!(parse_acknowledgements(&text).is_err(), "{entry}");
        }
    }

    #[test]
    fn version_findings_are_acknowledged_by_version_or_proposal_and_an_upgrade_is_not() {
        let proposal_id: Address = "0x44".parse().unwrap();
        let text = "acknowledgements:\n  - {kind: VersionNotRebuilt, subject: \"02\"}\n  - {kind: UpgradeWithoutProposal, subject: \"3\"}\n  - {kind: VersionEnabled, subject: \"0x44:4\"}\n  - {kind: VersionChangeUnexplained, subject: \"0529\"}\n";
        let findings = [
            MonitorFinding::VersionNotRebuilt { version: 2 },
            MonitorFinding::UpgradeWithoutProposal {
                version: 3,
                package: Address::ZERO,
            },
            MonitorFinding::VersionEnabled {
                proposal_id,
                version: 4,
            },
            MonitorFinding::VersionChangeUnexplained {
                previous_hashi_version: 1,
                hashi_version: 529,
                upgrade_cap: None,
                enabled_versions: BTreeSet::new(),
            },
        ];

        assert_eq!(
            parse_acknowledgements(text).unwrap().acknowledged,
            findings
                .iter()
                .filter_map(MonitorFinding::identity)
                .collect()
        );
        let unlisted = "acknowledgements:\n  - {kind: UpgradeUnlisted, subject: \"2\"}\n";
        assert!(parse_acknowledgements(unlisted).is_err());
    }
}
