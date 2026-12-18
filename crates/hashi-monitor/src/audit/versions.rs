// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use sui_sdk_types::Address;
use sui_sdk_types::Digest;

use super::Auditor;
use super::rpc_pollers::SOURCE_STALE_LIMIT;
use super::settings::SETTINGS_READ_TIMEOUT;
use crate::findings::MonitorFinding;
use crate::rpc::PollCursor;
use crate::rpc::sui::versions::ExecutedUpgrade;
use crate::rpc::sui::versions::VersionEvent;
use crate::rpc::sui::versions::VersionRead;

const SOURCE_VERSIONS: &str = "versions";

const MAX_ENABLED_CANDIDATES: usize = 4;

#[derive(Default)]
pub(super) struct VersionReads {
    pub(super) pending: Option<PendingRead>,
    pub(super) judged: Option<VersionRead>,
    pub(super) judged_at: UnixSeconds,
    pub(super) unjudged_events: Vec<(u64, VersionEvent)>,
    pub(super) unexplained: BTreeMap<u64, (u64, VersionRead)>,
    pub(super) judged_caps: BTreeMap<u64, Address>,
    pub(super) logged_missing_change: bool,
    pub(super) logged_older_read: bool,
}

#[derive(Debug, PartialEq)]
pub(super) struct PendingRead {
    pub(super) read: VersionRead,
    pub(super) changed_by: Digest,
    pub(super) checkpoint: Option<u64>,
    pub(super) failed_locates: u8,
}

pub(super) fn published() -> VersionRead {
    VersionRead {
        hashi_version: 0,
        upgrade_cap: None,
        enabled_versions: BTreeSet::from([1]),
    }
}

impl Auditor {
    pub(super) fn learn_versions(&mut self, events: Vec<(u64, VersionEvent)>) {
        for (hashi_version, event) in events {
            match &event {
                VersionEvent::Upgraded {
                    version,
                    package,
                    pair,
                } => {
                    if self.executed_upgrades.contains_key(version)
                        || self.upgrades_without_proposal.contains_key(version)
                    {
                        tracing::warn!(
                            version,
                            %package,
                            "a second PackageUpgraded for a version already seen; keeping the first"
                        );
                    } else {
                        match pair {
                            Some((digest, exclusive)) => {
                                self.executed_upgrades.insert(
                                    *version,
                                    ExecutedUpgrade {
                                        package: *package,
                                        digest: digest.clone(),
                                        exclusive: *exclusive,
                                    },
                                );
                            }
                            None => {
                                self.upgrades_without_proposal.insert(*version, *package);
                            }
                        }
                    }
                }
                VersionEvent::Enabled {
                    proposal_id,
                    version,
                } => {
                    // A proposal executes once, so a repeat leaves its window unexplained.
                    let repeat = self
                        .enabling_proposals
                        .range((*proposal_id, 0)..=(*proposal_id, u64::MAX))
                        .next()
                        .is_some();
                    self.enabling_proposals.insert((*proposal_id, *version));
                    if repeat {
                        tracing::warn!(
                            %proposal_id,
                            version,
                            "a second execution of an enabling proposal"
                        );
                        self.version_reads.unjudged_events.push((
                            hashi_version,
                            VersionEvent::EnabledAgain {
                                proposal_id: *proposal_id,
                                version: *version,
                            },
                        ));
                        continue;
                    }
                }
                VersionEvent::Disabled { .. } | VersionEvent::EnabledAgain { .. } => {}
            }
            self.version_reads
                .unjudged_events
                .push((hashi_version, event));
        }
    }

    pub(super) fn offer_version_read(&mut self, read: VersionRead, changed_by: Option<Digest>) {
        if self.version_reads.judged.as_ref() == Some(&read) {
            self.version_reads.judged_at = now_timestamp_secs();
            return;
        }
        let Some(changed_by) = changed_by else {
            if !self.version_reads.logged_missing_change {
                self.version_reads.logged_missing_change = true;
                tracing::warn!(
                    hashi_version = read.hashi_version,
                    "the Hashi object read has no usable previous transaction; its package versions are not judged"
                );
            }
            return;
        };
        let reads = &mut self.version_reads;
        let judged = reads
            .judged
            .as_ref()
            .map_or(0, |judged| judged.hashi_version);
        if read.hashi_version < judged {
            if !reads.logged_older_read {
                reads.logged_older_read = true;
                tracing::warn!(
                    hashi_version = read.hashi_version,
                    judged,
                    "a Hashi object read is older than the judged version read and is not judged"
                );
            }
            return;
        }
        let waits = reads
            .pending
            .as_ref()
            .is_some_and(|pending| pending.checkpoint.is_some() || pending.failed_locates > 0);
        if !waits {
            reads.pending = Some(PendingRead {
                read,
                changed_by,
                checkpoint: None,
                failed_locates: 0,
            });
        }
    }

    pub(super) async fn locate_version_read(&mut self) {
        let Some((hashi_version, changed_by)) = self
            .version_reads
            .pending
            .as_ref()
            .filter(|pending| pending.checkpoint.is_none())
            .map(|pending| (pending.read.hashi_version, pending.changed_by))
        else {
            return;
        };
        let located = tokio::time::timeout(
            SETTINGS_READ_TIMEOUT,
            self.rpc_pollers.sui_poller.transaction_position(changed_by),
        )
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "the lookup took over {SETTINGS_READ_TIMEOUT:?}"
            ))
        });
        match located {
            Ok((checkpoint, Some(lamport_version))) if lamport_version == hashi_version => {
                if let Some(pending) = self.version_reads.pending.as_mut() {
                    pending.checkpoint = Some(checkpoint);
                }
            }
            Ok((_, Some(lamport_version))) => {
                tracing::warn!(
                    hashi_version,
                    lamport_version,
                    %changed_by,
                    "the version read's previous transaction did not produce its Hashi version; dropping the read"
                );
                self.version_reads.pending = None;
            }
            Ok((_, None)) => {
                tracing::warn!(
                    hashi_version,
                    %changed_by,
                    "Sui returned no lamport version for the version read's previous transaction; dropping the read"
                );
                self.version_reads.pending = None;
            }
            Err(error) => {
                let Some(pending) = self.version_reads.pending.as_mut() else {
                    return;
                };
                pending.failed_locates += 1;
                if pending.failed_locates < 2 {
                    tracing::warn!(
                        ?error,
                        "could not locate the version read; trying it again at the next maintenance tick"
                    );
                } else {
                    tracing::warn!(
                        ?error,
                        "could not locate the version read twice; dropping it"
                    );
                    self.version_reads.pending = None;
                }
            }
        }
    }

    pub(super) fn judge_version_read(&mut self) {
        let next = self.rpc_pollers.sui_poller.next_item_to_poll();
        let Some(PendingRead { read, .. }) = self.version_reads.pending.take_if(|pending| {
            pending
                .checkpoint
                .is_some_and(|checkpoint| checkpoint < next)
        }) else {
            return;
        };
        let (events, later): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.version_reads.unjudged_events)
                .into_iter()
                .partition(|(hashi_version, _)| *hashi_version <= read.hashi_version);
        self.version_reads.unjudged_events = later;
        let previous = self.version_reads.judged.take();
        let verdict = match &previous {
            Some(previous) => self.explains(previous, &events, &read),
            None => no_repeat(&events).and_then(|()| self.cap_on_record(&read)),
        };
        if let Err(reason) = verdict {
            tracing::warn!(
                previous = ?previous,
                read = ?read,
                %reason,
                "the version events do not explain the package versions read"
            );
            let previous_hashi_version = previous.map_or(0, |previous| previous.hashi_version);
            self.version_reads
                .unexplained
                .entry(read.hashi_version)
                .or_insert((previous_hashi_version, read.clone()));
        }
        if let Some((version, package)) = read.upgrade_cap {
            self.version_reads
                .judged_caps
                .entry(version)
                .or_insert(package);
        }
        self.version_reads.judged = Some(read);
        self.version_reads.judged_at = now_timestamp_secs();
        self.version_reads.logged_older_read = false;
    }

    fn explains(
        &self,
        previous: &VersionRead,
        events: &[(u64, VersionEvent)],
        read: &VersionRead,
    ) -> Result<(), String> {
        no_repeat(events)?;
        let mut cap = previous.upgrade_cap;
        let mut candidates = vec![previous.enabled_versions.clone()];
        for (hashi_version, event) in events {
            match event {
                VersionEvent::Upgraded {
                    version,
                    package,
                    pair,
                } => {
                    if *version != cap.map_or(2, |(cap_version, _)| cap_version + 1) {
                        return Err(format!(
                            "version {version} upgraded at Hashi version {hashi_version} after the UpgradeCap at {cap:?}"
                        ));
                    }
                    let (package, exclusive) = self
                        .first_record(*version)
                        .unwrap_or((*package, pair.as_ref().map(|(_, exclusive)| *exclusive)));
                    cap = Some((*version, package));
                    let alone = BTreeSet::from([*version]);
                    let added = candidates.into_iter().map(|mut enabled| {
                        enabled.insert(*version);
                        enabled
                    });
                    candidates = match exclusive {
                        Some(true) => vec![alone],
                        Some(false) => added.collect(),
                        None => added.chain([alone]).collect(),
                    };
                    candidates.sort();
                    candidates.dedup();
                    if candidates.len() > MAX_ENABLED_CANDIDATES {
                        return Err(format!(
                            "more than {MAX_ENABLED_CANDIDATES} possible enabled sets at Hashi version {hashi_version}"
                        ));
                    }
                }
                VersionEvent::Enabled { version, .. } => {
                    for enabled in &mut candidates {
                        enabled.insert(*version);
                    }
                }
                VersionEvent::Disabled { version } => {
                    for enabled in &mut candidates {
                        enabled.remove(version);
                    }
                }
                VersionEvent::EnabledAgain { .. } => {}
            }
        }
        let launched = cap.is_none() && read.upgrade_cap == Some((1, self.cfg.sui.package_id()));
        if cap != read.upgrade_cap && !launched {
            return Err(format!("the events lead to the UpgradeCap at {cap:?}"));
        }
        if !candidates.contains(&read.enabled_versions) {
            return Err(format!(
                "the events lead to enabled versions {candidates:?}"
            ));
        }
        Ok(())
    }

    fn cap_on_record(&self, read: &VersionRead) -> Result<(), String> {
        match read.upgrade_cap {
            Some((1, package)) if package == self.cfg.sui.package_id() => Ok(()),
            Some((version, package))
                if self
                    .first_record(version)
                    .is_some_and(|(recorded, _)| recorded == package) =>
            {
                Ok(())
            }
            cap => Err(format!(
                "no upgrade record matches the UpgradeCap at {cap:?}"
            )),
        }
    }

    fn first_record(&self, version: u64) -> Option<(Address, Option<bool>)> {
        self.executed_upgrades
            .get(&version)
            .map(|upgrade| (upgrade.package, Some(upgrade.exclusive)))
            .or_else(|| {
                self.upgrades_without_proposal
                    .get(&version)
                    .map(|package| (*package, None))
            })
    }

    pub(super) async fn report_versions(&mut self) {
        self.locate_version_read().await;
        self.judge_version_read();
        let findings = self.version_findings();
        self.report_findings("versions", &findings);
    }

    pub(super) fn stale_version_read(&self, now: UnixSeconds) -> Option<MonitorFinding> {
        let checked_through = self.version_reads.judged_at.max(self.started_at);
        (now.saturating_sub(checked_through) > SOURCE_STALE_LIMIT).then_some(
            MonitorFinding::SourceStale {
                source: SOURCE_VERSIONS,
                checked_through,
                limit_secs: SOURCE_STALE_LIMIT,
            },
        )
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
        let judged = self.version_reads.judged.as_ref();
        let not_rebuilt = judged
            .into_iter()
            .flat_map(|read| &read.enabled_versions)
            .filter(|version| {
                // A record a judged cap contradicted covers nothing.
                !self.executed_upgrades.get(version).is_some_and(|upgrade| {
                    self.rebuilt(**version, upgrade)
                        && self
                            .version_reads
                            .judged_caps
                            .get(version)
                            .is_none_or(|package| *package == upgrade.package)
                })
            })
            .map(|version| MonitorFinding::VersionNotRebuilt { version: *version });
        let unexplained =
            self.version_reads
                .unexplained
                .values()
                .map(
                    |(previous_hashi_version, read)| MonitorFinding::VersionChangeUnexplained {
                        previous_hashi_version: *previous_hashi_version,
                        hashi_version: read.hashi_version,
                        upgrade_cap: read.upgrade_cap,
                        enabled_versions: read.enabled_versions.clone(),
                    },
                );
        unlisted
            .chain(unpaired)
            .chain(enabled)
            .chain(not_rebuilt)
            .chain(unexplained)
            .collect()
    }
}

fn no_repeat(events: &[(u64, VersionEvent)]) -> Result<(), String> {
    events
        .iter()
        .try_for_each(|(hashi_version, event)| match event {
            VersionEvent::EnabledAgain { proposal_id, .. } => Err(format!(
                "proposal {proposal_id} executed again at Hashi version {hashi_version}"
            )),
            _ => Ok(()),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::auditor_with;
    use crate::config::Config;
    use crate::metrics::MonitorMetrics;
    use crate::rpc::sui::tests::PUBLISH_CHECKPOINT;
    use crate::rpc::sui::tests::PUBLISH_DIGEST;
    use crate::rpc::sui::tests::PUBLISH_LAMPORT_VERSION;
    use crate::rpc::sui::tests::package_upgraded_event;
    use crate::rpc::sui::tests::pass_checkpoint;
    use crate::rpc::sui::tests::published_package_poller;
    use crate::rpc::sui::tests::refusing_poller;
    use crate::rpc::sui::tests::scripted_poller;
    use crate::rpc::sui::tests::transaction_at;
    use std::str::FromStr;
    use std::sync::Arc;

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

    fn read(
        hashi_version: u64,
        upgrade_cap: Option<(u64, Address)>,
        enabled_versions: &[u64],
    ) -> VersionRead {
        VersionRead {
            hashi_version,
            upgrade_cap,
            enabled_versions: enabled_versions.iter().copied().collect(),
        }
    }

    fn upgraded(version: u64, package: Address, exclusive: bool) -> VersionEvent {
        VersionEvent::Upgraded {
            version,
            package,
            pair: Some((digest(), exclusive)),
        }
    }

    fn auditor_judged_at(hashi_version: u64, enabled_versions: &[u64]) -> Auditor {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        let cap = Some((1, auditor.cfg.sui.package_id()));
        auditor.version_reads.judged = Some(read(hashi_version, cap, enabled_versions));
        auditor
    }

    fn offer(auditor: &mut Auditor, read: VersionRead) {
        auditor.offer_version_read(read, Some(Digest::default()));
        if let Some(pending) = auditor.version_reads.pending.as_mut() {
            pending.checkpoint = Some(0);
        }
        pass_checkpoint(&mut auditor.rpc_pollers.sui_poller, 0);
        auditor.judge_version_read();
    }

    fn unexplained(auditor: &Auditor) -> Vec<u64> {
        auditor.version_reads.unexplained.keys().copied().collect()
    }

    #[tokio::test]
    async fn a_listed_digest_rebuilds_its_version_and_only_the_executed_flag_clears_the_upgrade() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.version_reads.judged = Some(read(10, Some((2, Address::new([0x22; 32]))), &[2]));
        auditor.learn_versions(vec![(9, upgraded(2, Address::new([0x22; 32]), false))]);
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
        let mut auditor = auditor_judged_at(10, &[3]);
        auditor.listed_upgrades = BTreeSet::from([(2, digest(), false)]);
        auditor.learn_versions(
            [2, 3]
                .into_iter()
                .map(|version| (9, upgraded(version, Address::new([0x22; 32]), false)))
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
            (9, upgraded(5, Address::new([0x22; 32]), false)),
            (
                10,
                VersionEvent::Upgraded {
                    version: 5,
                    package: Address::new([0x22; 32]),
                    pair: Some((forged, false)),
                },
            ),
        ]);

        assert_eq!(auditor.version_findings(), vec![unlisted(5, digest())]);
    }

    #[tokio::test]
    async fn a_newer_read_replaces_an_unlocated_one_and_a_located_one_waits_for_the_scan() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        let cap = Some((1, auditor.cfg.sui.package_id()));
        pass_checkpoint(&mut auditor.rpc_pollers.sui_poller, 39);
        auditor.offer_version_read(read(8, cap, &[1, 2]), Some(Digest::default()));
        auditor.offer_version_read(read(10, cap, &[1]), Some(Digest::default()));
        auditor.judge_version_read();
        assert_eq!(
            auditor
                .version_reads
                .pending
                .as_ref()
                .map(|pending| &pending.read),
            Some(&read(10, cap, &[1]))
        );

        auditor.version_reads.pending.as_mut().unwrap().checkpoint = Some(40);
        auditor.offer_version_read(read(12, cap, &[1, 2]), Some(Digest::default()));
        auditor.judge_version_read();
        assert!(auditor.version_findings().is_empty());

        pass_checkpoint(&mut auditor.rpc_pollers.sui_poller, 40);
        auditor.judge_version_read();

        assert_eq!(auditor.version_reads.judged, Some(read(10, cap, &[1])));
        assert_eq!(auditor.version_reads.pending, None);
        assert_eq!(
            auditor.version_findings(),
            vec![MonitorFinding::VersionNotRebuilt { version: 1 }]
        );
    }

    #[tokio::test]
    async fn an_upgrade_its_events_explain_raises_nothing_and_a_silent_one_is_unexplained() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let (v2, v3) = (Address::new([0x22; 32]), Address::new([0x33; 32]));
        auditor.learn_versions(vec![(12, upgraded(2, v2, false))]);

        offer(&mut auditor, read(15, Some((2, v2)), &[1, 2]));
        assert!(unexplained(&auditor).is_empty());

        offer(&mut auditor, read(20, Some((3, v3)), &[1, 2, 3]));
        assert_eq!(
            auditor.version_findings().last(),
            Some(&MonitorFinding::VersionChangeUnexplained {
                previous_hashi_version: 15,
                hashi_version: 20,
                upgrade_cap: Some((3, v3)),
                enabled_versions: BTreeSet::from([1, 2, 3]),
            })
        );
    }

    #[tokio::test]
    async fn a_pre_registered_record_is_unexplained_and_so_is_the_upgrade_it_shadows() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let package = auditor.cfg.sui.package_id();
        let (forged, real) = (Address::new([0x66; 32]), Address::new([0x22; 32]));
        auditor.learn_versions(vec![(12, upgraded(2, forged, false))]);
        offer(&mut auditor, read(12, Some((1, package)), &[1]));

        auditor.learn_versions(vec![(14, upgraded(2, real, false))]);
        offer(&mut auditor, read(14, Some((2, real)), &[1, 2]));

        assert_eq!(unexplained(&auditor), vec![12, 14]);
    }

    #[tokio::test]
    async fn an_upgrade_that_skips_a_version_is_unexplained() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let v3 = Address::new([0x33; 32]);
        auditor.learn_versions(vec![(12, upgraded(3, v3, false))]);

        offer(&mut auditor, read(12, Some((3, v3)), &[1, 3]));

        assert_eq!(unexplained(&auditor), vec![12]);
    }

    #[tokio::test]
    async fn an_exclusive_upgrade_an_enable_and_a_disable_replay_in_order() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let v2 = Address::new([0x22; 32]);
        let proposal_id = Address::new([0x44; 32]);
        auditor.learn_versions(vec![
            (11, upgraded(2, v2, true)),
            (
                12,
                VersionEvent::Enabled {
                    proposal_id,
                    version: 1,
                },
            ),
            (13, VersionEvent::Disabled { version: 1 }),
            (
                14,
                VersionEvent::Enabled {
                    proposal_id: Address::new([0x45; 32]),
                    version: 4,
                },
            ),
        ]);

        offer(&mut auditor, read(11, Some((2, v2)), &[2]));
        offer(&mut auditor, read(13, Some((2, v2)), &[2]));
        offer(&mut auditor, read(14, Some((2, v2)), &[2]));

        assert_eq!(unexplained(&auditor), vec![14]);
    }

    #[tokio::test]
    async fn a_read_that_failed_to_locate_is_tried_once_more_before_it_is_dropped() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let cap = Some((1, auditor.cfg.sui.package_id()));
        let served = Some(Digest::from_str(PUBLISH_DIGEST).unwrap());
        auditor.rpc_pollers.sui_poller = refusing_poller().await;
        auditor.offer_version_read(read(11, cap, &[1]), served);
        auditor.report_versions().await;
        auditor.report_versions().await;
        assert_eq!(auditor.version_reads.pending, None);

        auditor.offer_version_read(read(PUBLISH_LAMPORT_VERSION, cap, &[1]), served);
        auditor.report_versions().await;
        auditor.offer_version_read(read(PUBLISH_LAMPORT_VERSION + 1, cap, &[1]), served);
        auditor.rpc_pollers.sui_poller = published_package_poller().await;
        auditor.report_versions().await;

        assert_eq!(
            auditor
                .version_reads
                .pending
                .as_ref()
                .and_then(|pending| pending.checkpoint),
            Some(PUBLISH_CHECKPOINT)
        );
    }

    #[tokio::test]
    async fn a_read_the_judged_one_already_shows_refreshes_it_without_locating() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let cap = Some((1, auditor.cfg.sui.package_id()));

        auditor.offer_version_read(read(10, cap, &[1]), None);

        assert!(auditor.version_reads.judged_at > 0);
        assert_eq!(auditor.version_reads.pending, None);
    }

    #[tokio::test]
    async fn a_read_older_than_the_judged_one_is_dropped() {
        let mut auditor = auditor_judged_at(10, &[1]);

        offer(&mut auditor, read(8, None, &[]));

        assert_eq!(auditor.version_reads.pending, None);
        assert!(unexplained(&auditor).is_empty());

        let cap = Some((1, auditor.cfg.sui.package_id()));
        offer(&mut auditor, read(10, cap, &[1]));

        assert!(auditor.version_reads.judged_at > 0);
        assert!(unexplained(&auditor).is_empty());
    }

    #[tokio::test]
    async fn the_launch_of_the_original_package_is_explained_and_a_removal_is_not() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.resume(None);
        let package = auditor.cfg.sui.package_id();

        offer(&mut auditor, read(3, None, &[1]));
        offer(&mut auditor, read(5, Some((1, package)), &[1]));
        offer(&mut auditor, read(7, None, &[1]));

        assert_eq!(unexplained(&auditor), vec![7]);

        let mut other = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        other.resume(None);

        offer(
            &mut other,
            read(5, Some((1, Address::new([0x99; 32]))), &[1]),
        );

        assert_eq!(unexplained(&other), vec![5]);
    }

    #[tokio::test]
    async fn an_upgrade_without_its_proposal_may_be_exclusive_or_not_and_nothing_else() {
        let v2 = Address::new([0x22; 32]);
        for (enabled_versions, flagged) in [(&[2][..], false), (&[1, 2], false), (&[2, 3], true)] {
            let mut auditor = auditor_judged_at(10, &[1]);
            auditor.learn_versions(vec![(
                11,
                VersionEvent::Upgraded {
                    version: 2,
                    package: v2,
                    pair: None,
                },
            )]);

            offer(&mut auditor, read(11, Some((2, v2)), enabled_versions));

            assert_eq!(
                !unexplained(&auditor).is_empty(),
                flagged,
                "{enabled_versions:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_unpaired_upgrade_an_enabling_proposal_and_each_enabled_version_are_reported() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor.version_reads.judged = Some(read(10, None, &[1, 2]));
        auditor.learn_versions(vec![
            (
                11,
                VersionEvent::Upgraded {
                    version: 3,
                    package: Address::new([0x33; 32]),
                    pair: None,
                },
            ),
            (
                12,
                VersionEvent::Enabled {
                    proposal_id: Address::new([0x44; 32]),
                    version: 4,
                },
            ),
            (
                13,
                VersionEvent::Enabled {
                    proposal_id: Address::new([0x44; 32]),
                    version: 5,
                },
            ),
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
    async fn a_restart_keeps_the_version_records_and_the_judged_read() {
        let mut saved = auditor_judged_at(10, &[1]);
        saved.learn_versions(vec![
            (11, upgraded(2, Address::new([0x22; 32]), false)),
            (
                12,
                VersionEvent::Upgraded {
                    version: 3,
                    package: Address::new([0x33; 32]),
                    pair: None,
                },
            ),
            (
                13,
                VersionEvent::Enabled {
                    proposal_id: Address::new([0x44; 32]),
                    version: 4,
                },
            ),
            (18, VersionEvent::Disabled { version: 2 }),
        ]);
        offer(&mut saved, read(15, None, &[2]));
        saved
            .version_reads
            .judged_caps
            .insert(2, Address::new([0x22; 32]));
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));

        auditor.restore(saved.state());

        assert_eq!(
            auditor.version_reads.judged_caps,
            saved.version_reads.judged_caps
        );

        assert_eq!(auditor.version_findings(), saved.version_findings());
        assert_eq!(unexplained(&auditor), unexplained(&saved));
        assert_eq!(auditor.version_findings().len(), 5);
        assert_eq!(
            auditor.version_reads.unjudged_events,
            vec![(18, VersionEvent::Disabled { version: 2 })]
        );
    }

    #[tokio::test]
    async fn an_unexplained_version_keeps_its_first_evidence() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let cap = Some((1, auditor.cfg.sui.package_id()));

        offer(&mut auditor, read(12, cap, &[1, 5]));
        offer(&mut auditor, read(12, cap, &[1, 6]));

        assert_eq!(
            auditor.version_reads.unexplained.get(&12),
            Some(&(10, read(12, cap, &[1, 5])))
        );
    }

    #[tokio::test]
    async fn a_flood_of_upgrades_without_their_proposal_is_unexplained() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let events = (2..=6)
            .map(|version| {
                (
                    11,
                    VersionEvent::Upgraded {
                        version,
                        package: Address::new([version as u8; 32]),
                        pair: None,
                    },
                )
            })
            .collect();
        auditor.learn_versions(events);

        offer(
            &mut auditor,
            read(11, Some((6, Address::new([6; 32]))), &[6]),
        );

        assert_eq!(unexplained(&auditor), vec![11]);
    }

    #[tokio::test]
    async fn a_first_run_judges_from_the_publish_and_a_resumed_snapshot_from_its_records() {
        let v2 = Address::new([0x22; 32]);
        let mut first_run = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        first_run.resume(None);
        let launched = Some((1, first_run.cfg.sui.package_id()));

        offer(&mut first_run, read(5, launched, &[1, 5]));

        assert_eq!(unexplained(&first_run), vec![5]);

        let cases = [
            (Some((2, v2)), false),
            (Some((3, Address::new([0x33; 32]))), true),
            (None, true),
        ];
        for (cap, flagged) in cases {
            let mut resumed = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
            let state = resumed.state();
            resumed.resume(Some(state));
            resumed.learn_versions(vec![(4, upgraded(2, v2, false))]);

            offer(&mut resumed, read(5, cap, &[2]));

            assert_eq!(!unexplained(&resumed).is_empty(), flagged, "{cap:?}");
            assert_eq!(resumed.version_reads.judged, Some(read(5, cap, &[2])));
        }
    }

    #[tokio::test]
    async fn a_second_execution_of_an_enabling_proposal_is_unexplained() {
        for judged in [true, false] {
            for (version, enabled) in [(1, [2].as_slice()), (3, &[2, 3])] {
                let mut auditor = auditor_judged_at(10, &[2]);
                if !judged {
                    auditor.version_reads.judged = None;
                }
                let cap = Some((1, auditor.cfg.sui.package_id()));
                let proposal_id = Address::new([0x44; 32]);
                auditor.learn_versions(vec![(
                    8,
                    VersionEvent::Enabled {
                        proposal_id,
                        version: 1,
                    },
                )]);
                auditor.version_reads.unjudged_events.clear();
                auditor.learn_versions(vec![(
                    12,
                    VersionEvent::Enabled {
                        proposal_id,
                        version,
                    },
                )]);

                offer(&mut auditor, read(12, cap, enabled));

                assert_eq!(
                    unexplained(&auditor),
                    vec![12],
                    "judged: {judged}, version: {version}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_read_is_located_by_the_transaction_that_produced_it_and_judged_once_the_scan_passes_it()
     {
        let mut auditor = auditor_judged_at(10, &[1]);
        let cap = Some((1, auditor.cfg.sui.package_id()));
        let changed_by = Some(Digest::from_str(PUBLISH_DIGEST).unwrap());
        auditor.rpc_pollers.sui_poller = published_package_poller().await;
        auditor.offer_version_read(read(PUBLISH_LAMPORT_VERSION + 1, cap, &[1]), changed_by);
        auditor.report_versions().await;
        assert_eq!(auditor.version_reads.pending, None);

        auditor.offer_version_read(read(PUBLISH_LAMPORT_VERSION, cap, &[1]), changed_by);
        auditor.report_versions().await;
        assert_eq!(
            auditor
                .version_reads
                .pending
                .as_ref()
                .and_then(|pending| pending.checkpoint),
            Some(PUBLISH_CHECKPOINT)
        );

        pass_checkpoint(&mut auditor.rpc_pollers.sui_poller, PUBLISH_CHECKPOINT);
        auditor.report_versions().await;

        assert_eq!(
            auditor.version_reads.judged,
            Some(read(PUBLISH_LAMPORT_VERSION, cap, &[1]))
        );
    }

    #[tokio::test]
    async fn a_record_a_judged_cap_contradicted_never_counts_as_rebuilt() {
        let mut auditor = auditor_judged_at(8, &[1]);
        let (v2, v3) = (Address::new([0x22; 32]), Address::new([0x33; 32]));
        let not_rebuilt = MonitorFinding::VersionNotRebuilt { version: 2 };
        auditor.listed_upgrades = BTreeSet::from([(2, digest(), false)]);
        auditor.learn_versions(vec![(9, upgraded(2, Address::new([0x66; 32]), false))]);
        offer(&mut auditor, read(10, Some((2, v2)), &[1, 2]));
        assert!(auditor.version_findings().contains(&not_rebuilt));

        auditor.learn_versions(vec![(11, upgraded(3, v3, false))]);
        offer(&mut auditor, read(12, Some((3, v3)), &[1, 2, 3]));

        assert_eq!(unexplained(&auditor), vec![10]);
        assert!(auditor.version_findings().contains(&not_rebuilt));
    }

    #[tokio::test]
    async fn a_read_is_judged_with_the_version_events_a_sui_tick_learned() {
        let mut auditor = auditor_judged_at(10, &[1]);
        let v2 = Address::new([0x22; 32]);
        let mut upgrade = transaction_at(
            40,
            Some(vec![package_upgraded_event(v2, 2)]),
            Some("digest"),
        );
        upgrade.effects.as_mut().unwrap().lamport_version = Some(12);
        auditor.rpc_pollers.sui_poller = scripted_poller(vec![upgrade]).await.0;
        auditor.offer_version_read(read(12, Some((2, v2)), &[1, 2]), Some(Digest::default()));
        auditor.version_reads.pending.as_mut().unwrap().checkpoint = Some(40);
        auditor.judge_version_read();
        assert!(auditor.version_reads.pending.is_some());

        auditor.tick_sui().await.unwrap();
        assert!(auditor.version_reads.pending.is_some());
        auditor.judge_version_read();

        assert_eq!(
            auditor.version_reads.judged,
            Some(read(12, Some((2, v2)), &[1, 2]))
        );
        assert!(unexplained(&auditor).is_empty());
    }

    #[tokio::test]
    async fn a_version_read_not_judged_for_three_hours_is_stale() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        let limit = auditor.started_at + SOURCE_STALE_LIMIT;
        assert_eq!(auditor.stale_version_read(limit), None);
        assert!(auditor.stale_version_read(limit + 1).is_some());

        auditor.version_reads.judged_at = limit;

        assert_eq!(auditor.stale_version_read(limit + 1), None);
    }
}
