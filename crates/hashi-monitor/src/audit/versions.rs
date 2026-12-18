// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::Auditor;
use crate::findings::MonitorFinding;
use crate::rpc::sui::versions::ExecutedUpgrade;
use crate::rpc::sui::versions::VersionEvent;

impl Auditor {
    pub(super) fn learn_versions(&mut self, events: Vec<VersionEvent>) {
        for event in events {
            match event {
                VersionEvent::Upgraded {
                    version,
                    package,
                    pair,
                } => {
                    if self.executed_upgrades.contains_key(&version)
                        || self.upgrades_without_proposal.contains_key(&version)
                    {
                        tracing::warn!(
                            version,
                            %package,
                            "a second PackageUpgraded for a version already seen; keeping the first"
                        );
                        continue;
                    }
                    match pair {
                        Some((digest, exclusive)) => {
                            self.executed_upgrades.insert(
                                version,
                                ExecutedUpgrade {
                                    package,
                                    digest,
                                    exclusive,
                                },
                            );
                        }
                        None => {
                            self.upgrades_without_proposal.insert(version, package);
                        }
                    }
                }
                VersionEvent::Enabled {
                    proposal_id,
                    version,
                } => {
                    self.enabling_proposals.insert((proposal_id, version));
                }
            }
        }
    }

    pub(super) fn report_versions(&mut self) {
        let findings = self.version_findings();
        self.enabled_at_last_tick = self.rpc_pollers.enabled_versions.clone();
        self.report_findings("versions", &findings);
    }

    fn listed(&self, version: u64, upgrade: &ExecutedUpgrade) -> bool {
        self.listed_upgrades
            .contains(&(version, upgrade.digest.clone(), upgrade.exclusive))
    }

    /// Whether the acknowledgement file lists `version` with `upgrade`'s digest
    /// under either flag, so its bytecode was rebuilt.
    fn rebuilt(&self, version: u64, upgrade: &ExecutedUpgrade) -> bool {
        self.listed_upgrades
            .iter()
            .any(|(listed, digest, _)| *listed == version && *digest == upgrade.digest)
    }

    fn version_findings(&self) -> Vec<MonitorFinding> {
        let unlisted = self
            .executed_upgrades
            .iter()
            .filter(|(version, upgrade)| !self.listed(**version, upgrade))
            .map(|(version, upgrade)| MonitorFinding::UpgradeUnlisted {
                version: *version,
                package: upgrade.package,
                digest: upgrade.digest.clone(),
                exclusive: upgrade.exclusive,
            });
        let unpaired = self
            .upgrades_without_proposal
            .iter()
            .map(
                |(version, package)| MonitorFinding::UpgradeWithoutProposal {
                    version: *version,
                    package: *package,
                },
            );
        let enabled = self
            .enabling_proposals
            .iter()
            .map(|(proposal_id, version)| MonitorFinding::VersionEnabled {
                proposal_id: *proposal_id,
                version: *version,
            });
        let not_rebuilt = self
            .rpc_pollers
            .enabled_versions
            .intersection(&self.enabled_at_last_tick)
            .filter(|version| {
                !self
                    .executed_upgrades
                    .get(version)
                    .is_some_and(|upgrade| self.rebuilt(**version, upgrade))
            })
            .map(|version| MonitorFinding::VersionNotRebuilt { version: *version });
        unlisted
            .chain(unpaired)
            .chain(enabled)
            .chain(not_rebuilt)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::auditor_with;
    use crate::config::Config;
    use crate::metrics::MonitorMetrics;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use sui_sdk_types::Address;

    fn digest() -> String {
        format!("0x{}", "ab".repeat(32))
    }

    fn unlisted(version: u64, digest: String) -> MonitorFinding {
        MonitorFinding::UpgradeUnlisted {
            version,
            package: Address::new([0x22; 32]),
            digest,
            exclusive: false,
        }
    }

    #[tokio::test]
    async fn a_listed_digest_rebuilds_its_version_and_only_the_executed_flag_clears_the_upgrade() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.rpc_pollers.enabled_versions = BTreeSet::from([2]);
        auditor.enabled_at_last_tick = BTreeSet::from([2]);
        auditor.learn_versions(vec![VersionEvent::Upgraded {
            version: 2,
            package: Address::new([0x22; 32]),
            pair: Some((digest(), false)),
        }]);
        assert_eq!(
            auditor.version_findings(),
            vec![
                unlisted(2, digest()),
                MonitorFinding::VersionNotRebuilt { version: 2 }
            ]
        );

        auditor.listed_upgrades = BTreeSet::from([(2, digest(), true)]);
        assert_eq!(auditor.version_findings(), vec![unlisted(2, digest())]);

        auditor.listed_upgrades = BTreeSet::from([(2, digest(), false)]);
        assert!(auditor.version_findings().is_empty());
    }

    #[tokio::test]
    async fn a_listed_upgrade_covers_only_its_own_version() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.rpc_pollers.enabled_versions = BTreeSet::from([3]);
        auditor.enabled_at_last_tick = BTreeSet::from([3]);
        auditor.listed_upgrades = BTreeSet::from([(2, digest(), false)]);
        auditor.learn_versions(
            [2, 3]
                .into_iter()
                .map(|version| VersionEvent::Upgraded {
                    version,
                    package: Address::new([0x22; 32]),
                    pair: Some((digest(), false)),
                })
                .collect(),
        );

        assert_eq!(
            auditor.version_findings(),
            vec![
                unlisted(3, digest()),
                MonitorFinding::VersionNotRebuilt { version: 3 }
            ]
        );
    }

    #[tokio::test]
    async fn a_second_record_for_a_version_cannot_replace_the_first() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        let forged = format!("0x{}", "cd".repeat(32));
        auditor.listed_upgrades = BTreeSet::from([(5, forged.clone(), false)]);
        auditor.learn_versions(vec![
            VersionEvent::Upgraded {
                version: 5,
                package: Address::new([0x22; 32]),
                pair: Some((digest(), false)),
            },
            VersionEvent::Upgraded {
                version: 5,
                package: Address::new([0x22; 32]),
                pair: Some((forged, false)),
            },
        ]);

        assert_eq!(auditor.version_findings(), vec![unlisted(5, digest())]);
    }

    #[tokio::test]
    async fn a_version_is_reported_once_two_ticks_in_a_row_find_it_enabled() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.rpc_pollers.enabled_versions = BTreeSet::from([2]);
        assert!(auditor.version_findings().is_empty());

        auditor.report_versions();

        assert_eq!(
            auditor.version_findings(),
            vec![MonitorFinding::VersionNotRebuilt { version: 2 }]
        );
    }

    #[tokio::test]
    async fn an_unpaired_upgrade_an_enabling_proposal_and_each_enabled_version_are_reported() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.rpc_pollers.enabled_versions = BTreeSet::from([1, 2]);
        auditor.enabled_at_last_tick = BTreeSet::from([1, 2]);
        auditor.learn_versions(vec![
            VersionEvent::Upgraded {
                version: 3,
                package: Address::new([0x33; 32]),
                pair: None,
            },
            VersionEvent::Enabled {
                proposal_id: Address::new([0x44; 32]),
                version: 4,
            },
            VersionEvent::Enabled {
                proposal_id: Address::new([0x44; 32]),
                version: 5,
            },
        ]);

        assert_eq!(
            auditor.version_findings(),
            vec![
                MonitorFinding::UpgradeWithoutProposal {
                    version: 3,
                    package: Address::new([0x33; 32]),
                },
                MonitorFinding::VersionEnabled {
                    proposal_id: Address::new([0x44; 32]),
                    version: 4,
                },
                MonitorFinding::VersionEnabled {
                    proposal_id: Address::new([0x44; 32]),
                    version: 5,
                },
                MonitorFinding::VersionNotRebuilt { version: 1 },
                MonitorFinding::VersionNotRebuilt { version: 2 },
            ]
        );
    }

    #[tokio::test]
    async fn a_restore_keeps_the_upgrades_and_enabling_proposals() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        let mut state = auditor.state();
        state.executed_upgrades = vec![(
            2,
            ExecutedUpgrade {
                package: Address::new([0x22; 32]),
                digest: digest(),
                exclusive: false,
            },
        )];
        state.upgrades_without_proposal = vec![(3, Address::new([0x33; 32]))];
        state.enabling_proposals = vec![(Address::new([0x44; 32]), 4)];

        auditor.restore(state);

        assert_eq!(auditor.version_findings().len(), 3);
    }
}
