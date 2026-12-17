// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use sui_sdk_types::CheckpointSummary;
use sui_sdk_types::Digest;
use sui_sdk_types::Intent;
use sui_sdk_types::IntentAppId;
use sui_sdk_types::IntentScope;
use sui_sdk_types::IntentVersion;
use sui_sdk_types::ValidatorCommittee;

use super::reader::DecodeError;
use super::reader::Reader;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SummaryHeader {
    pub epoch: u64,
    pub sequence_number: u64,
    pub content_digest: Digest,
    pub timestamp_ms: u64,
}

impl SummaryHeader {
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new("summary", bytes);
        let epoch = reader.u64()?;
        let sequence_number = reader.u64()?;
        let _network_total_transactions = reader.u64()?;
        let content_digest = reader.digest()?;
        if reader.option_tag()? {
            let _previous_digest = reader.digest()?;
        }
        let _epoch_rolling_gas_cost_summary =
            [reader.u64()?, reader.u64()?, reader.u64()?, reader.u64()?];
        let timestamp_ms = reader.u64()?;
        Ok(Self {
            epoch,
            sequence_number,
            content_digest,
            timestamp_ms,
        })
    }
}

pub fn signing_message(summary_bcs: &[u8], epoch: u64) -> Vec<u8> {
    let intent = Intent {
        scope: IntentScope::CheckpointSummary,
        version: IntentVersion::V0,
        app_id: IntentAppId::Sui,
    };
    [&intent.to_bytes()[..], summary_bcs, &epoch.to_le_bytes()].concat()
}

pub fn next_committee(summary_bcs: &[u8]) -> Result<Option<ValidatorCommittee>, bcs::Error> {
    let summary: CheckpointSummary = bcs::from_bytes(summary_bcs)?;
    Ok(summary
        .end_of_epoch_data
        .map(|end_of_epoch| ValidatorCommittee {
            epoch: summary.epoch.saturating_add(1),
            members: end_of_epoch.next_epoch_committee,
        }))
}
