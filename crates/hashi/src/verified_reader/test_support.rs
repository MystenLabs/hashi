// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use sui_crypto::Signer;
use sui_crypto::bls12381::Bls12381PrivateKey;
use sui_sdk_types::Bitmap;
use sui_sdk_types::CheckpointSummary;
use sui_sdk_types::Digest;
use sui_sdk_types::EndOfEpochData;
use sui_sdk_types::GasCostSummary;
use sui_sdk_types::ValidatorAggregatedSignature;
use sui_sdk_types::ValidatorCommittee;
use sui_sdk_types::ValidatorCommitteeMember;

use super::SignedSummary;
use super::summary::signing_message;

pub(crate) fn key(seed: u8) -> Bls12381PrivateKey {
    Bls12381PrivateKey::new([seed; 32]).unwrap()
}

pub(crate) fn committee(epoch: u64, key: &Bls12381PrivateKey) -> ValidatorCommittee {
    ValidatorCommittee {
        epoch,
        members: vec![ValidatorCommitteeMember {
            public_key: key.public_key(),
            stake: 10_000,
        }],
    }
}

pub(crate) fn summary_bcs(
    epoch: u64,
    sequence_number: u64,
    next: Option<ValidatorCommittee>,
) -> Vec<u8> {
    bcs::to_bytes(&CheckpointSummary {
        epoch,
        sequence_number,
        network_total_transactions: sequence_number,
        content_digest: Digest::new([7; 32]),
        previous_digest: Some(Digest::new([8; 32])),
        epoch_rolling_gas_cost_summary: GasCostSummary::default(),
        timestamp_ms: 1_000 + sequence_number,
        checkpoint_commitments: vec![],
        end_of_epoch_data: next.map(|next| EndOfEpochData {
            next_epoch_committee: next.members,
            next_epoch_protocol_version: 1,
            epoch_commitments: vec![],
        }),
        version_specific_data: vec![],
    })
    .unwrap()
}

pub(crate) fn signed(bcs: Vec<u8>, epoch: u64, key: &Bls12381PrivateKey) -> SignedSummary {
    let mut bitmap = Bitmap::new();
    bitmap.insert(0);
    SignedSummary {
        signature: ValidatorAggregatedSignature {
            epoch,
            signature: key.sign(&signing_message(&bcs, epoch)),
            bitmap,
        },
        bcs: bcs.into(),
    }
}
