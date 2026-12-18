// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::time::Duration;

use anyhow::Context;
use hashi_types::move_types::DisableVersion;
use hashi_types::move_types::EnableVersion;
use hashi_types::move_types::MoveType;
use hashi_types::move_types::PackageVersions;
use hashi_types::move_types::Proposal;
use hashi_types::move_types::ProposalExecuted;
use hashi_types::move_types::Upgrade;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::GetObjectRequest;
use sui_sdk_types::Address;
use sui_sdk_types::TypeTag;
use tokio::time::Instant;

use super::SuiPoll;
use super::SuiPoller;
use crate::findings::MonitorFinding;
use crate::findings::VersionChange;

pub(super) const PROPOSAL_READ_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersionProposal {
    Upgrade,
    Change(VersionChange),
}

impl VersionProposal {
    pub fn of(package_versions: &PackageVersions, proposal_type: &TypeTag) -> Option<Self> {
        let TypeTag::Struct(tag) = proposal_type else {
            return None;
        };
        if Upgrade::matches(package_versions, tag) {
            Some(Self::Upgrade)
        } else if EnableVersion::matches(package_versions, tag) {
            Some(Self::Change(VersionChange::Enable))
        } else if DisableVersion::matches(package_versions, tag) {
            Some(Self::Change(VersionChange::Disable))
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum VersionEvent {
    Upgraded {
        version: u64,
        package: Address,
        pair: Option<(String, bool)>,
    },
    Enabled {
        proposal_id: Address,
        version: u64,
    },
    Disabled {
        version: u64,
    },
    EnabledAgain {
        proposal_id: Address,
        version: u64,
    },
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct VersionRead {
    pub hashi_version: u64,
    pub upgrade_cap: Option<(u64, Address)>,
    pub enabled_versions: BTreeSet<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExecutedUpgrade {
    pub package: Address,
    pub digest: String,
    pub exclusive: bool,
}

pub fn digest_hex(digest: &[u8]) -> String {
    format!("0x{}", hex::encode(digest))
}

impl SuiPoller {
    pub(super) fn read_executed_proposal(
        &self,
        executed: &ProposalExecuted,
        hashi_version: u64,
        upgrade_pairs: &mut VecDeque<(String, bool)>,
        poll: &mut SuiPoll,
    ) -> anyhow::Result<()> {
        let proposal_id = executed.proposal_id;
        match VersionProposal::of(&self.package_versions, &executed.proposal_type) {
            Some(VersionProposal::Upgrade) => {
                let Upgrade { digest, exclusive } = decode_data(executed)?;
                upgrade_pairs.push_back((digest_hex(&digest), exclusive));
            }
            Some(VersionProposal::Change(VersionChange::Enable)) => {
                let EnableVersion { version } = decode_data(executed)?;
                poll.versions.push((
                    hashi_version,
                    VersionEvent::Enabled {
                        proposal_id,
                        version,
                    },
                ));
            }
            Some(VersionProposal::Change(VersionChange::Disable)) => {
                let DisableVersion { version } = decode_data(executed)?;
                poll.versions
                    .push((hashi_version, VersionEvent::Disabled { version }));
                poll.findings.push(MonitorFinding::VersionDisabled {
                    proposal_id,
                    version,
                });
            }
            None => {}
        }
        Ok(())
    }

    pub(super) async fn version_proposal_notices(
        &mut self,
        proposals: Vec<(Address, VersionProposal)>,
        budget: Duration,
    ) -> Vec<MonitorFinding> {
        let mut order = (0..proposals.len()).collect::<Vec<_>>();
        order.sort_by_key(|&index| proposals[index].1 != VersionProposal::Upgrade);
        let deadline = Instant::now() + budget;
        let mut unread = 0usize;
        let mut first_error = None;
        let mut notices = proposals
            .iter()
            .map(|&(proposal_id, proposal)| unread_notice(proposal_id, proposal))
            .collect::<Vec<_>>();
        for index in order {
            let (proposal_id, proposal) = proposals[index];
            let read = if Instant::now() < deadline {
                tokio::time::timeout_at(deadline, self.read_notice(proposal_id, proposal))
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("the read budget ran out")))
            } else {
                Err(anyhow::anyhow!("the read budget ran out"))
            };
            match read {
                Ok(notice) => notices[index] = notice,
                Err(error) => {
                    unread += 1;
                    first_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = first_error {
            tracing::warn!(
                unread,
                ?error,
                "could not read version proposals; their notices are unread"
            );
        }
        notices
    }

    async fn read_notice(
        &mut self,
        proposal_id: Address,
        proposal: VersionProposal,
    ) -> anyhow::Result<MonitorFinding> {
        Ok(match proposal {
            VersionProposal::Upgrade => {
                let Upgrade { digest, exclusive } = self.read_proposal_data(proposal_id).await?;
                MonitorFinding::UpgradeProposed {
                    proposal_id,
                    digest: Some(digest_hex(&digest)),
                    exclusive: Some(exclusive),
                }
            }
            VersionProposal::Change(change) => {
                let version = match change {
                    VersionChange::Enable => {
                        self.read_proposal_data::<EnableVersion>(proposal_id)
                            .await?
                            .version
                    }
                    VersionChange::Disable => {
                        self.read_proposal_data::<DisableVersion>(proposal_id)
                            .await?
                            .version
                    }
                };
                MonitorFinding::VersionChangeProposed {
                    proposal_id,
                    change,
                    version: Some(version),
                }
            }
        })
    }

    async fn read_proposal_data<T: DeserializeOwned>(
        &mut self,
        proposal_id: Address,
    ) -> anyhow::Result<T> {
        let object = self
            .client
            .ledger_client()
            .get_object(
                GetObjectRequest::new(&proposal_id)
                    .with_read_mask(FieldMask::from_paths(["contents"])),
            )
            .await
            .with_context(|| format!("failed to fetch proposal {proposal_id}"))?
            .into_inner()
            .object
            .with_context(|| format!("Sui GetObject response is missing proposal {proposal_id}"))?;
        let proposal: Proposal<T> = object
            .contents()
            .deserialize()
            .with_context(|| format!("failed to decode proposal {proposal_id}"))?;
        Ok(proposal.data)
    }
}

fn decode_data<T: DeserializeOwned>(executed: &ProposalExecuted) -> anyhow::Result<T> {
    bcs::from_bytes(&executed.data_bcs).with_context(|| {
        format!(
            "failed to decode the data of executed proposal {}",
            executed.proposal_id
        )
    })
}

pub(super) fn unread_notice(proposal_id: Address, proposal: VersionProposal) -> MonitorFinding {
    match proposal {
        VersionProposal::Upgrade => MonitorFinding::UpgradeProposed {
            proposal_id,
            digest: None,
            exclusive: None,
        },
        VersionProposal::Change(change) => MonitorFinding::VersionChangeProposed {
            proposal_id,
            change,
            version: None,
        },
    }
}
