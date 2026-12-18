// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::Auditor;
use crate::findings::MonitorFinding;
use crate::findings::UnknownTypeUse;

impl Auditor {
    pub(super) async fn learn_unknown_types(&mut self, types: Vec<(String, UnknownTypeUse)>) {
        let learned = types
            .into_iter()
            .filter(|unknown| self.unknown_types.insert(unknown.clone()))
            .collect::<Vec<_>>();
        if learned.is_empty() {
            return;
        }
        self.reload_acknowledgements().await;
        let findings = self.unknown_type_findings(&learned);
        self.report_findings("types", &findings);
    }

    pub(super) fn report_unknown_types(&mut self) {
        let findings = self.unknown_type_findings(&self.unknown_types);
        self.report_findings("types", &findings);
    }

    fn unknown_type_findings<'a>(
        &self,
        types: impl IntoIterator<Item = &'a (String, UnknownTypeUse)>,
    ) -> Vec<MonitorFinding> {
        types
            .into_iter()
            .filter(|(type_name, used_as)| {
                let ignored = used_as.ignorable() && self.ignored_types.contains(type_name);
                if ignored {
                    tracing::info!(type_name, ?used_as, "ignored unknown type");
                }
                !ignored
            })
            .map(|(type_name, used_as)| MonitorFinding::UnknownType {
                type_name: type_name.clone(),
                used_as: *used_as,
            })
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

    const VERSION_2: Address = Address::new([0x22; 32]);

    fn added_event() -> String {
        format!("{VERSION_2}::added::Event")
    }

    fn added_proposal() -> String {
        format!("{VERSION_2}::added::Proposal")
    }

    fn added_coin() -> String {
        format!("{VERSION_2}::added::COIN")
    }

    fn added_proposal_event() -> String {
        format!("{VERSION_2}::proposal::ProposalVetoed")
    }

    #[tokio::test]
    async fn a_listed_type_stops_its_finding_but_one_from_a_proposal_event_does_not() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        auditor
            .learn_unknown_types(vec![
                (added_event(), UnknownTypeUse::Event),
                (added_proposal_event(), UnknownTypeUse::ProposalEvent),
                (added_proposal(), UnknownTypeUse::ProposalType),
                (added_coin(), UnknownTypeUse::Parameter),
            ])
            .await;
        assert_eq!(
            auditor.unknown_type_findings(&auditor.unknown_types).len(),
            4
        );

        auditor.ignored_types = BTreeSet::from([
            added_event(),
            added_proposal_event(),
            added_proposal(),
            added_coin(),
        ]);

        assert_eq!(
            auditor.unknown_type_findings(&auditor.unknown_types),
            vec![
                MonitorFinding::UnknownType {
                    type_name: added_proposal(),
                    used_as: UnknownTypeUse::ProposalType,
                },
                MonitorFinding::UnknownType {
                    type_name: added_proposal_event(),
                    used_as: UnknownTypeUse::ProposalEvent,
                },
            ]
        );
    }

    #[tokio::test]
    async fn a_type_listed_before_its_first_sighting_stays_quiet_and_reports_once_unlisted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("acknowledgements.yaml");
        let mut cfg = Config::for_tests();
        cfg.acknowledgement_file = Some(path.clone());
        let metrics = Arc::new(MonitorMetrics::new());
        let mut auditor = auditor_with(&cfg, metrics.clone());
        let ignore = |types: &[String]| {
            let listed = types
                .iter()
                .map(|type_name| format!("\"{type_name}\""))
                .collect::<Vec<_>>()
                .join(", ");
            std::fs::write(&path, format!("ignored_types: [{listed}]\n")).unwrap();
        };
        ignore(&[added_event()]);
        auditor.reload_acknowledgements().await;
        ignore(&[added_event(), added_coin()]);

        auditor
            .learn_unknown_types(vec![
                (added_event(), UnknownTypeUse::Event),
                (added_coin(), UnknownTypeUse::Parameter),
            ])
            .await;
        assert!(
            !metrics
                .render()
                .contains(r#"hashi_monitor_last_finding_timestamp_seconds{kind="UnknownType"}"#)
        );

        ignore(&[]);
        auditor.reload_acknowledgements().await;
        assert_eq!(
            auditor.unknown_type_findings(&auditor.unknown_types).len(),
            2
        );
    }

    #[tokio::test]
    async fn a_new_type_not_ignored_reports_before_any_maintenance_tick() {
        let metrics = Arc::new(MonitorMetrics::new());
        let mut auditor = auditor_with(&Config::for_tests(), metrics.clone());

        auditor
            .learn_unknown_types(vec![(added_coin(), UnknownTypeUse::Parameter)])
            .await;

        assert!(
            metrics
                .render()
                .contains(r#"hashi_monitor_last_finding_timestamp_seconds{kind="UnknownType"}"#)
        );
    }

    #[tokio::test]
    async fn a_restore_keeps_the_unknown_types_and_package_versions() {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        let mut state = auditor.state();
        state.package_versions = vec![(2, VERSION_2)];
        state.unknown_types = vec![
            (added_event(), UnknownTypeUse::Event),
            (added_proposal(), UnknownTypeUse::ProposalType),
        ];

        auditor.restore(state);

        assert_eq!(
            auditor.unknown_types,
            BTreeSet::from([
                (added_event(), UnknownTypeUse::Event),
                (added_proposal(), UnknownTypeUse::ProposalType),
            ])
        );
        assert_eq!(
            auditor.rpc_pollers.sui_poller.package_versions().get(&2),
            Some(&VERSION_2)
        );
    }
}
