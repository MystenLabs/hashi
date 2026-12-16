// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use anyhow::Context;
use bytes::Bytes;
use sui_crypto::SignatureError;
use sui_crypto::Verifier;
use sui_crypto::bls12381::ValidatorCommitteeSignatureVerifier;
use sui_rpc::field::FieldMask;
use sui_rpc::field::FieldMaskUtil;
use sui_rpc::proto::sui::rpc::v2::Checkpoint;
use sui_rpc::proto::sui::rpc::v2::Epoch;
use sui_rpc::proto::sui::rpc::v2::GetCheckpointRequest;
use sui_rpc::proto::sui::rpc::v2::GetEpochRequest;
use sui_sdk_types::ValidatorAggregatedSignature;
use sui_sdk_types::ValidatorCommittee;
use tokio::time::Instant;

use super::summary::DecodeError;
use super::summary::SummaryHeader;
use super::summary::next_committee;
use super::summary::signing_message;

const CATCH_UP_RETRY: Duration = Duration::from_secs(30);
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SUMMARY_BYTES: usize = 64 * 1024;
const MAX_BITMAP_BYTES: usize = 4 * 1024;
const TOTAL_VOTING_POWER: u64 = 10_000;

#[derive(Clone, Debug)]
pub struct SignedSummary {
    pub bcs: Bytes,
    pub signature: ValidatorAggregatedSignature,
}

impl SignedSummary {
    pub fn read_mask_paths() -> [String; 2] {
        [
            Checkpoint::path_builder().summary().bcs().finish(),
            Checkpoint::path_builder().signature().finish(),
        ]
    }

    pub fn carried_by(checkpoint: &Checkpoint) -> bool {
        let bytes = checkpoint
            .summary
            .as_ref()
            .and_then(|summary| summary.bcs.as_ref())
            .is_some_and(|bcs| bcs.value.is_some());
        bytes && checkpoint.signature.is_some()
    }

    pub fn from_proto(checkpoint: &Checkpoint) -> anyhow::Result<Self> {
        let bcs = checkpoint
            .summary
            .as_ref()
            .and_then(|summary| summary.bcs.as_ref())
            .and_then(|bcs| bcs.value.clone())
            .context("the checkpoint carries no summary bytes")?;
        anyhow::ensure!(
            bcs.len() <= MAX_SUMMARY_BYTES,
            "the checkpoint's summary is {} bytes, over {MAX_SUMMARY_BYTES}",
            bcs.len()
        );
        let signature = checkpoint
            .signature
            .as_ref()
            .context("the checkpoint carries no signature")?;
        anyhow::ensure!(
            signature.bitmap().len() <= MAX_BITMAP_BYTES,
            "the checkpoint's signers bitmap is {} bytes, over {MAX_BITMAP_BYTES}",
            signature.bitmap().len()
        );
        Ok(Self {
            bcs: Bytes::copy_from_slice(&bcs),
            signature: signature.try_into()?,
        })
    }
}

pub trait SummarySource: Send {
    fn last_checkpoint(&mut self, epoch: u64) -> impl Future<Output = anyhow::Result<u64>> + Send;

    fn signed_summary(
        &mut self,
        sequence_number: u64,
    ) -> impl Future<Output = anyhow::Result<SignedSummary>> + Send;

    fn latest_signed_summary(
        &mut self,
    ) -> impl Future<Output = anyhow::Result<SignedSummary>> + Send;
}

impl SummarySource for sui_rpc::Client {
    async fn last_checkpoint(&mut self, epoch: u64) -> anyhow::Result<u64> {
        self.ledger_client()
            .get_epoch(
                GetEpochRequest::new(epoch).with_read_mask(FieldMask::from_paths([
                    Epoch::path_builder().last_checkpoint(),
                ])),
            )
            .await?
            .into_inner()
            .epoch
            .and_then(|info| info.last_checkpoint)
            .with_context(|| format!("epoch {epoch} has no last checkpoint"))
    }

    async fn signed_summary(&mut self, sequence_number: u64) -> anyhow::Result<SignedSummary> {
        let checkpoint = self
            .ledger_client()
            .get_checkpoint(
                GetCheckpointRequest::by_sequence_number(sequence_number)
                    .with_read_mask(FieldMask::from_paths(SignedSummary::read_mask_paths())),
            )
            .await?
            .into_inner()
            .checkpoint
            .with_context(|| format!("checkpoint {sequence_number} is missing"))?;
        SignedSummary::from_proto(&checkpoint)
    }

    async fn latest_signed_summary(&mut self) -> anyhow::Result<SignedSummary> {
        let checkpoint = self
            .ledger_client()
            .get_checkpoint(
                GetCheckpointRequest::latest()
                    .with_read_mask(FieldMask::from_paths(SignedSummary::read_mask_paths())),
            )
            .await?
            .into_inner()
            .checkpoint
            .context("the latest checkpoint is missing")?;
        SignedSummary::from_proto(&checkpoint)
    }
}

#[derive(Debug)]
pub enum Checked {
    Advanced(SummaryHeader),
    Stale(SummaryHeader),
}

#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    #[error(transparent)]
    Undecodable(#[from] DecodeError),
    #[error("no verified committee for epoch {epoch}: {cause}")]
    NoCommittee { epoch: u64, cause: String },
    #[error("epoch {epoch}'s committee did not sign it: {error}")]
    Invalid { epoch: u64, error: SignatureError },
    #[error(
        "checkpoint {sequence_number} is in epoch {epoch}, but its signature is for epoch \
         {signature_epoch}"
    )]
    EpochMismatch {
        sequence_number: u64,
        epoch: u64,
        signature_epoch: u64,
    },
    #[error("checkpoint {sequence_number} claims epoch {epoch}, but {bound}")]
    OutOfOrder {
        epoch: u64,
        sequence_number: u64,
        bound: String,
    },
}

pub struct CheckpointVerifier<S> {
    committees: BTreeMap<u64, ValidatorCommitteeSignatureVerifier>,
    latest: Option<SummaryHeader>,
    epoch_floor: u64,
    sources: Vec<S>,
    retry_at: Option<(Instant, String)>,
}

impl<S: SummarySource> CheckpointVerifier<S> {
    pub fn new(anchor: ValidatorCommittee, sources: Vec<S>) -> anyhow::Result<Self> {
        check_anchor(&anchor)?;
        Ok(Self {
            committees: BTreeMap::from([(anchor.epoch, committee_verifier(anchor)?)]),
            latest: None,
            epoch_floor: 0,
            sources,
            retry_at: None,
        })
    }

    pub fn newest_committee_epoch(&self) -> u64 {
        self.committees
            .last_key_value()
            .map_or(0, |(epoch, _)| *epoch)
    }

    pub fn committee(&self, epoch: u64) -> Option<&ValidatorCommittee> {
        self.committees
            .get(&epoch)
            .map(ValidatorCommitteeSignatureVerifier::committee)
    }

    pub async fn start(
        &mut self,
        source: &mut S,
        window: Duration,
    ) -> anyhow::Result<SummaryHeader> {
        let mut deadline = Instant::now() + window;
        loop {
            let held = self.newest_committee_epoch();
            let error = match self.verify_latest(source).await {
                Ok(header) => return Ok(header),
                Err(error) => error,
            };
            if self.newest_committee_epoch() > held {
                deadline = Instant::now() + window;
            }
            let refused = matches!(
                error.downcast_ref::<CheckError>(),
                Some(
                    CheckError::Undecodable(_)
                        | CheckError::Invalid { .. }
                        | CheckError::EpochMismatch { .. }
                        | CheckError::OutOfOrder { .. }
                )
            );
            if refused || Instant::now() + CATCH_UP_RETRY >= deadline {
                return Err(error);
            }
            tracing::warn!(
                "No verified Sui checkpoint to start from yet, retrying in {CATCH_UP_RETRY:?}: \
                 {error:#}"
            );
            tokio::time::sleep(CATCH_UP_RETRY).await;
        }
    }

    async fn verify_latest(&mut self, source: &mut S) -> anyhow::Result<SummaryHeader> {
        let summary = tokio::time::timeout(FETCH_TIMEOUT, source.latest_signed_summary())
            .await
            .with_context(|| format!("no latest checkpoint in {FETCH_TIMEOUT:?}"))??;
        match self.check(&summary).await? {
            Checked::Advanced(header) => Ok(header),
            Checked::Stale(header) => anyhow::bail!(
                "the latest checkpoint {} is not past one already verified",
                header.sequence_number
            ),
        }
    }

    pub async fn check(&mut self, summary: &SignedSummary) -> Result<Checked, CheckError> {
        let header = SummaryHeader::decode(&summary.bcs)?;
        if summary.signature.epoch != header.epoch {
            return Err(CheckError::EpochMismatch {
                sequence_number: header.sequence_number,
                epoch: header.epoch,
                signature_epoch: summary.signature.epoch,
            });
        }
        let stale = self
            .latest
            .is_some_and(|latest| header.sequence_number <= latest.sequence_number);
        if let Some(latest) = self.latest {
            let bound = if stale && header.epoch > latest.epoch {
                Some(format!(
                    "checkpoints up to verified {} are in epoch {} or earlier",
                    latest.sequence_number, latest.epoch
                ))
            } else if !stale && header.epoch < self.epoch_floor {
                Some(format!(
                    "checkpoints after verified {} are in epoch {} or later",
                    latest.sequence_number, self.epoch_floor
                ))
            } else {
                None
            };
            if let Some(bound) = bound {
                return Err(CheckError::OutOfOrder {
                    epoch: header.epoch,
                    sequence_number: header.sequence_number,
                    bound,
                });
            }
        }
        if !stale {
            self.catch_up(header.epoch).await?;
        }
        let committee =
            self.committees
                .get(&header.epoch)
                .ok_or_else(|| CheckError::NoCommittee {
                    epoch: header.epoch,
                    cause: "only a newer summary fetches committees".to_owned(),
                })?;
        verify(committee, &header, summary)?;
        if stale {
            return Ok(Checked::Stale(header));
        }
        self.latest = Some(header);
        let ended = verified_next_committee(&summary.bcs)
            .ok()
            .flatten()
            .map(|(epoch, next)| self.committees.entry(epoch).or_insert(next))
            .is_some();
        self.epoch_floor = header.epoch.saturating_add(u64::from(ended));
        self.committees
            .retain(|epoch, _| epoch.saturating_add(1) >= header.epoch);
        Ok(Checked::Advanced(header))
    }

    async fn catch_up(&mut self, epoch: u64) -> Result<(), CheckError> {
        if self.committees.contains_key(&epoch) {
            return Ok(());
        }
        let no_committee = |cause: String| CheckError::NoCommittee { epoch, cause };
        let newest = self.newest_committee_epoch();
        if epoch < newest {
            return Err(no_committee(format!(
                "it is older than the newest committee held, epoch {newest}"
            )));
        }
        if let Some((at, failure)) = &self.retry_at
            && Instant::now() < *at
        {
            return Err(no_committee(format!("retrying shortly after: {failure}")));
        }
        for ended in newest..epoch {
            match self.fetch_next_committee(ended).await {
                Ok(next) => {
                    self.committees.insert(ended + 1, next);
                }
                Err(error) => {
                    let failure = format!("{error:#}");
                    self.retry_at = Some((Instant::now() + CATCH_UP_RETRY, failure.clone()));
                    return Err(no_committee(failure));
                }
            }
        }
        self.retry_at = None;
        Ok(())
    }

    async fn fetch_next_committee(
        &mut self,
        ended: u64,
    ) -> anyhow::Result<ValidatorCommitteeSignatureVerifier> {
        let Self {
            committees,
            sources,
            ..
        } = self;
        let committee = committees
            .get(&ended)
            .with_context(|| format!("no committee for epoch {ended}"))?;
        let mut failures = Vec::with_capacity(sources.len());
        for source in sources.iter_mut() {
            match fetch_end_of_epoch(source, committee, ended).await {
                Ok(next) => return Ok(next),
                Err(error) => failures.push(format!("{error:#}")),
            }
        }
        anyhow::bail!(
            "no source served epoch {ended}'s last checkpoint: {}",
            failures.join("; ")
        )
    }
}

async fn fetch_end_of_epoch<S: SummarySource>(
    source: &mut S,
    committee: &ValidatorCommitteeSignatureVerifier,
    ended: u64,
) -> anyhow::Result<ValidatorCommitteeSignatureVerifier> {
    let sequence_number = tokio::time::timeout(FETCH_TIMEOUT, source.last_checkpoint(ended))
        .await
        .with_context(|| format!("no last checkpoint of epoch {ended} in {FETCH_TIMEOUT:?}"))??;
    let summary = tokio::time::timeout(FETCH_TIMEOUT, source.signed_summary(sequence_number))
        .await
        .with_context(|| format!("no checkpoint {sequence_number} in {FETCH_TIMEOUT:?}"))??;
    let header = SummaryHeader::decode(&summary.bcs)?;
    anyhow::ensure!(
        header.epoch == ended && header.sequence_number == sequence_number,
        "asked for epoch {ended}'s last checkpoint {sequence_number}, got checkpoint {} of epoch {}",
        header.sequence_number,
        header.epoch
    );
    verify(committee, &header, &summary)?;
    let (_, next) = verified_next_committee(&summary.bcs)?
        .with_context(|| format!("checkpoint {sequence_number} does not end epoch {ended}"))?;
    Ok(next)
}

fn verify(
    committee: &ValidatorCommitteeSignatureVerifier,
    header: &SummaryHeader,
    summary: &SignedSummary,
) -> Result<(), CheckError> {
    committee
        .verify(
            &signing_message(&summary.bcs, header.epoch),
            &summary.signature,
        )
        .map_err(|error| CheckError::Invalid {
            epoch: header.epoch,
            error,
        })
}

fn verified_next_committee(
    summary_bcs: &[u8],
) -> anyhow::Result<Option<(u64, ValidatorCommitteeSignatureVerifier)>> {
    next_committee(summary_bcs)?
        .map(|committee| Ok((committee.epoch, committee_verifier(committee)?)))
        .transpose()
}

fn check_anchor(anchor: &ValidatorCommittee) -> anyhow::Result<()> {
    let stake: u128 = anchor
        .members
        .iter()
        .map(|member| u128::from(member.stake))
        .sum();
    anyhow::ensure!(
        stake == u128::from(TOTAL_VOTING_POWER),
        "the epoch {} anchor committee has {stake} voting power, not Sui's {TOTAL_VOTING_POWER}",
        anchor.epoch
    );
    anyhow::ensure!(
        anchor
            .members
            .windows(2)
            .all(|pair| pair[0].public_key < pair[1].public_key),
        "the epoch {} anchor committee doesn't list distinct keys in ascending order",
        anchor.epoch
    );
    Ok(())
}

fn committee_verifier(
    committee: ValidatorCommittee,
) -> anyhow::Result<ValidatorCommitteeSignatureVerifier> {
    let stake = committee
        .members
        .iter()
        .try_fold(0u64, |total, member| total.checked_add(member.stake));
    anyhow::ensure!(
        stake.is_some_and(|stake| stake > 0),
        "epoch {}'s committee has no stake, or more than a u64 holds",
        committee.epoch
    );
    Ok(ValidatorCommitteeSignatureVerifier::new(committee)?)
}

#[cfg(test)]
mod tests {
    use super::super::test_support::committee;
    use super::super::test_support::key;
    use super::super::test_support::signed;
    use super::super::test_support::summary_bcs;
    use super::*;
    use std::collections::BTreeSet;
    use sui_crypto::bls12381::Bls12381PrivateKey;
    use sui_sdk_types::ValidatorCommitteeMember;

    #[derive(Default)]
    struct Source {
        last_checkpoints: BTreeMap<u64, u64>,
        summaries: BTreeMap<u64, SignedSummary>,
        latest: Option<SignedSummary>,
        latest_failures: usize,
        failing_once: BTreeSet<u64>,
        delay: Duration,
        fetches: usize,
    }

    impl SummarySource for Source {
        fn last_checkpoint(
            &mut self,
            epoch: u64,
        ) -> impl Future<Output = anyhow::Result<u64>> + Send {
            self.fetches += 1;
            let found = self
                .last_checkpoints
                .get(&epoch)
                .copied()
                .with_context(|| format!("no epoch {epoch}"));
            let delay = self.delay;
            async move {
                tokio::time::sleep(delay).await;
                found
            }
        }

        fn signed_summary(
            &mut self,
            sequence_number: u64,
        ) -> impl Future<Output = anyhow::Result<SignedSummary>> + Send {
            self.fetches += 1;
            let found = if self.failing_once.remove(&sequence_number) {
                Err(anyhow::anyhow!("unavailable"))
            } else {
                self.summaries
                    .get(&sequence_number)
                    .cloned()
                    .with_context(|| format!("checkpoint {sequence_number} is pruned"))
            };
            let delay = self.delay;
            async move {
                tokio::time::sleep(delay).await;
                found
            }
        }

        fn latest_signed_summary(
            &mut self,
        ) -> impl Future<Output = anyhow::Result<SignedSummary>> + Send {
            self.fetches += 1;
            let found = if self.latest_failures > 0 {
                self.latest_failures -= 1;
                Err(anyhow::anyhow!("unavailable"))
            } else {
                self.latest.clone().context("no checkpoints")
            };
            async move { found }
        }
    }

    fn verifier(anchor: ValidatorCommittee, sources: Vec<Source>) -> CheckpointVerifier<Source> {
        CheckpointVerifier::new(anchor, sources).unwrap()
    }

    #[tokio::test]
    async fn a_forged_summary_signature_is_rejected() {
        let (signer, forger) = (key(1), key(2));
        let mut verifier = verifier(committee(5, &signer), vec![]);

        let forged = verifier
            .check(&signed(summary_bcs(5, 100, None), 5, &forger))
            .await;
        assert!(
            matches!(forged, Err(CheckError::Invalid { epoch: 5, .. })),
            "{forged:?}"
        );

        let mut altered = signed(summary_bcs(5, 100, None), 5, &signer);
        altered.bcs = summary_bcs(5, 101, None).into();
        let altered = verifier.check(&altered).await;
        assert!(
            matches!(altered, Err(CheckError::Invalid { epoch: 5, .. })),
            "{altered:?}"
        );

        let genuine = verifier
            .check(&signed(summary_bcs(5, 100, None), 5, &signer))
            .await;
        assert!(
            matches!(genuine, Ok(Checked::Advanced(header)) if header.sequence_number == 100),
            "{genuine:?}"
        );
    }

    #[tokio::test]
    async fn an_epoch_change_takes_the_next_committee() {
        let (old, new) = (key(1), key(2));
        let mut verifier = verifier(committee(5, &old), vec![]);

        let end_of_epoch = signed(summary_bcs(5, 100, Some(committee(6, &new))), 5, &old);
        assert!(matches!(
            verifier.check(&end_of_epoch).await,
            Ok(Checked::Advanced(_))
        ));
        assert_eq!(verifier.newest_committee_epoch(), 6);

        let by_old = verifier
            .check(&signed(summary_bcs(6, 101, None), 6, &old))
            .await;
        assert!(
            matches!(by_old, Err(CheckError::Invalid { epoch: 6, .. })),
            "{by_old:?}"
        );
        let by_new = verifier
            .check(&signed(summary_bcs(6, 101, None), 6, &new))
            .await;
        assert!(
            matches!(by_new, Ok(Checked::Advanced(header)) if header.epoch == 6),
            "{by_new:?}"
        );
        let late = verifier.check(&end_of_epoch).await;
        assert!(
            matches!(late, Ok(Checked::Stale(header)) if header.epoch == 5),
            "{late:?}"
        );
    }

    #[tokio::test]
    async fn a_summary_at_or_below_the_newest_verified_is_checked_and_ignored() {
        let (signer, forger) = (key(1), key(2));
        let mut verifier = verifier(committee(5, &signer), vec![]);
        verifier
            .check(&signed(summary_bcs(5, 100, None), 5, &signer))
            .await
            .unwrap();

        for sequence_number in [99, 100] {
            let replayed = verifier
                .check(&signed(summary_bcs(5, sequence_number, None), 5, &signer))
                .await;
            assert!(
                matches!(replayed, Ok(Checked::Stale(header)) if header.sequence_number == sequence_number),
                "{replayed:?}"
            );
            let forged = verifier
                .check(&signed(summary_bcs(5, sequence_number, None), 5, &forger))
                .await;
            assert!(
                matches!(forged, Err(CheckError::Invalid { epoch: 5, .. })),
                "{forged:?}"
            );
        }
        assert!(matches!(
            verifier
                .check(&signed(summary_bcs(5, 101, None), 5, &signer))
                .await,
            Ok(Checked::Advanced(_))
        ));
    }

    #[tokio::test]
    async fn an_epoch_its_sequence_number_rules_out_is_refused() {
        let (old, new) = (key(1), key(2));
        let mut verifier = verifier(committee(4, &old), vec![]);
        verifier
            .check(&signed(
                summary_bcs(4, 90, Some(committee(5, &old))),
                4,
                &old,
            ))
            .await
            .unwrap();
        verifier
            .check(&signed(
                summary_bcs(5, 100, Some(committee(6, &new))),
                5,
                &old,
            ))
            .await
            .unwrap();

        for (epoch, sequence_number, signer) in [(5, 101, &old), (4, 102, &old), (6, 99, &new)] {
            let checked = verifier
                .check(&signed(
                    summary_bcs(epoch, sequence_number, None),
                    epoch,
                    signer,
                ))
                .await;
            assert!(
                matches!(checked, Err(CheckError::OutOfOrder { epoch: refused, .. }) if refused == epoch),
                "{checked:?}"
            );
        }
        assert!(matches!(
            verifier
                .check(&signed(summary_bcs(6, 101, None), 6, &new))
                .await,
            Ok(Checked::Advanced(_))
        ));
    }

    #[test]
    fn an_oversized_summary_or_signers_bitmap_is_refused() {
        use sui_rpc::proto::sui::rpc::v2::Bcs;
        use sui_rpc::proto::sui::rpc::v2::CheckpointSummary;

        let genuine = signed(summary_bcs(5, 100, None), 5, &key(1));
        let checkpoint = |bcs: Vec<u8>, signature: ValidatorAggregatedSignature| {
            let mut value = Bcs::default();
            value.value = Some(bcs.into());
            let mut summary = CheckpointSummary::default();
            summary.bcs = Some(value);
            let mut checkpoint = Checkpoint::default();
            checkpoint.summary = Some(summary);
            checkpoint.signature = Some(signature.into());
            checkpoint
        };
        let mut many_signers = genuine.signature.clone();
        for index in 0..2_100 {
            many_signers.bitmap.insert(index * 3);
        }

        assert!(
            SignedSummary::from_proto(&checkpoint(genuine.bcs.to_vec(), genuine.signature.clone()))
                .is_ok()
        );
        assert!(
            SignedSummary::from_proto(&checkpoint(
                vec![0; MAX_SUMMARY_BYTES + 1],
                genuine.signature.clone()
            ))
            .is_err()
        );
        assert!(
            SignedSummary::from_proto(&checkpoint(genuine.bcs.to_vec(), many_signers)).is_err()
        );
    }

    #[tokio::test]
    async fn a_pruned_end_of_epoch_comes_from_the_archive() {
        let keys = [key(1), key(2), key(3)];
        let mut archive = Source::default();
        for (epoch, sequence_number) in [(5, 100), (6, 200)] {
            let signer = &keys[(epoch - 5) as usize];
            let next = committee(epoch + 1, &keys[(epoch - 4) as usize]);
            archive.last_checkpoints.insert(epoch, sequence_number);
            archive.summaries.insert(
                sequence_number,
                signed(
                    summary_bcs(epoch, sequence_number, Some(next)),
                    epoch,
                    signer,
                ),
            );
        }
        let pruned = Source {
            last_checkpoints: archive.last_checkpoints.clone(),
            ..Source::default()
        };
        let latest = signed(summary_bcs(7, 300, None), 7, &keys[2]);

        let without_archive = verifier(
            committee(5, &keys[0]),
            vec![Source {
                last_checkpoints: pruned.last_checkpoints.clone(),
                ..Source::default()
            }],
        )
        .check(&latest)
        .await;
        assert!(
            matches!(
                without_archive,
                Err(CheckError::NoCommittee { epoch: 7, .. })
            ),
            "{without_archive:?}"
        );

        let mut verifier = verifier(committee(5, &keys[0]), vec![pruned, archive]);
        let checked = verifier.check(&latest).await;
        assert!(
            matches!(checked, Ok(Checked::Advanced(header)) if header.epoch == 7),
            "{checked:?}"
        );
        assert_eq!(verifier.newest_committee_epoch(), 7);
    }

    #[tokio::test]
    async fn a_commitment_kind_the_sdk_does_not_know_stalls_only_the_committee_change() {
        let signer = key(1);
        let mut verifier = verifier(committee(5, &signer), vec![]);
        let decodable = summary_bcs(5, 100, Some(committee(6, &key(2))));
        let commitments = 8 * 3 + 33 + 1 + 33 + 8 * 4 + 8;
        assert_eq!(decodable[commitments], 0);
        let unknown_kind = [&[1u8, 9, 32][..], &[4; 32]].concat();
        let bcs = [
            &decodable[..commitments],
            &unknown_kind,
            &decodable[commitments + 1..],
        ]
        .concat();
        assert!(next_committee(&bcs).is_err());

        let checked = verifier.check(&signed(bcs, 5, &signer)).await;
        assert!(
            matches!(checked, Ok(Checked::Advanced(header)) if header.sequence_number == 100 && header.timestamp_ms == 1_100),
            "{checked:?}"
        );
        assert_eq!(verifier.newest_committee_epoch(), 5);
        let next_epoch = verifier
            .check(&signed(summary_bcs(6, 101, None), 6, &key(2)))
            .await;
        assert!(
            matches!(next_epoch, Err(CheckError::NoCommittee { epoch: 6, .. })),
            "{next_epoch:?}"
        );
    }

    #[tokio::test]
    async fn an_anchor_needs_all_of_suis_voting_power_in_ascending_key_order() {
        let mut keys = [key(1), key(2), key(3), key(4)];
        keys.sort_by_key(|key| key.public_key());
        let committee_of = |members: &[(&Bls12381PrivateKey, u64)]| ValidatorCommittee {
            epoch: 5,
            members: members
                .iter()
                .map(|(key, stake)| ValidatorCommitteeMember {
                    public_key: key.public_key(),
                    stake: *stake,
                })
                .collect(),
        };
        for refused in [
            committee_of(&[(&keys[0], 1), (&keys[1], 1), (&keys[2], 1)]),
            committee_of(&[(&keys[0], 5_000), (&keys[0], 5_000)]),
            committee_of(&[(&keys[1], 5_000), (&keys[0], 5_000)]),
        ] {
            assert!(CheckpointVerifier::<Source>::new(refused, vec![]).is_err());
        }

        let mut verifier = verifier(
            committee_of(&[
                (&keys[0], 2_500),
                (&keys[1], 2_500),
                (&keys[2], 2_500),
                (&keys[3], 2_500),
            ]),
            vec![],
        );
        let minority = verifier
            .check(&signed(summary_bcs(5, 100, None), 5, &keys[0]))
            .await;
        assert!(
            matches!(minority, Err(CheckError::Invalid { epoch: 5, .. })),
            "{minority:?}"
        );
    }

    #[tokio::test]
    async fn a_certified_next_committee_skips_the_anchor_voting_power_rule() {
        let (old, new) = (key(1), key(2));
        let mut verifier = verifier(committee(5, &old), vec![]);
        let next = ValidatorCommittee {
            epoch: 6,
            members: vec![ValidatorCommitteeMember {
                public_key: new.public_key(),
                stake: 1,
            }],
        };

        let end_of_epoch = signed(summary_bcs(5, 100, Some(next)), 5, &old);
        assert!(matches!(
            verifier.check(&end_of_epoch).await,
            Ok(Checked::Advanced(_))
        ));
        assert_eq!(verifier.newest_committee_epoch(), 6);
    }

    #[tokio::test]
    async fn a_signature_for_another_epoch_is_refused_before_any_fetch() {
        let signer = key(1);
        let mut verifier = verifier(committee(9, &signer), vec![Source::default()]);

        let checked = verifier
            .check(&signed(summary_bcs(10, 100, None), 9, &signer))
            .await;
        assert!(
            matches!(
                checked,
                Err(CheckError::EpochMismatch {
                    epoch: 10,
                    signature_epoch: 9,
                    ..
                })
            ),
            "{checked:?}"
        );
        assert_eq!(verifier.sources[0].fetches, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn start_retries_a_failed_fetch_but_never_a_forged_checkpoint() {
        let (signer, forger) = (key(1), key(2));
        let window = Duration::from_secs(300);
        let mut forged = Source {
            latest: Some(signed(summary_bcs(5, 100, None), 5, &forger)),
            ..Source::default()
        };
        let refused = verifier(committee(5, &signer), vec![])
            .start(&mut forged, window)
            .await;
        assert!(refused.is_err());
        assert_eq!(forged.fetches, 1);

        let mut briefly_down = Source {
            latest: Some(signed(summary_bcs(5, 100, None), 5, &signer)),
            latest_failures: 2,
            ..Source::default()
        };
        let mut verifier = verifier(committee(5, &signer), vec![]);
        let start = verifier.start(&mut briefly_down, window).await.unwrap();
        assert_eq!((start.sequence_number, briefly_down.fetches), (100, 3));
        let earlier = verifier
            .check(&signed(summary_bcs(5, 99, None), 5, &signer))
            .await;
        assert!(
            matches!(earlier, Ok(Checked::Stale(header)) if header.sequence_number == 99),
            "{earlier:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn start_keeps_retrying_a_slow_catch_up_that_makes_progress() {
        let keys: Vec<_> = (1..=11).map(key).collect();
        let mut archive = Source {
            failing_once: BTreeSet::from([1_400]),
            delay: Duration::from_secs(15),
            ..Source::default()
        };
        for (index, epoch) in (5..15u64).enumerate() {
            let sequence_number = 100 * epoch;
            let next = committee(epoch + 1, &keys[index + 1]);
            archive.last_checkpoints.insert(epoch, sequence_number);
            archive.summaries.insert(
                sequence_number,
                signed(
                    summary_bcs(epoch, sequence_number, Some(next)),
                    epoch,
                    &keys[index],
                ),
            );
        }
        let mut endpoint = Source {
            latest: Some(signed(summary_bcs(15, 1_500, None), 15, &keys[10])),
            ..Source::default()
        };
        let mut verifier = verifier(committee(5, &keys[0]), vec![archive]);

        let start = verifier
            .start(&mut endpoint, Duration::from_secs(300))
            .await
            .unwrap();
        assert_eq!(start.sequence_number, 1_500);
    }
}
