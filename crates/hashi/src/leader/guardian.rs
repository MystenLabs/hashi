// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use super::LeaderService;
use super::parse_member_signature;
use crate::Hashi;
use crate::onchain::types::WithdrawalTransaction;
use hashi_types::committee::CommitteeMember;
use hashi_types::committee::MemberSignature;
use hashi_types::committee::SignedMessage;
use hashi_types::committee::certificate_threshold;
use hashi_types::guardian::CommitteeTransitionRequest;
use hashi_types::guardian::GuardianSignedResponse;
use hashi_types::guardian::StandardWithdrawalRequest;
use hashi_types::guardian::StandardWithdrawalResponse;
use hashi_types::guardian::proto_conversions::signed_committee_transition_to_pb;
use hashi_types::guardian::proto_conversions::signed_standard_withdrawal_request_to_pb;
use hashi_types::proto::SignCommitteeTransitionRequest;
use hashi_types::proto::SignGuardianWithdrawalRequestRequest;
use hashi_types::proto::UpdateCommitteeChainRequest;
use std::sync::Arc;
use tokio::task::JoinSet;
use tokio_util::task::AbortOnDropHandle;
use tracing::error;
use tracing::info;
use tracing::trace;
use tracing::warn;

#[derive(Debug, Default)]
pub(super) struct GuardianReconcileSchedule {
    last_epoch: Option<u64>,
    last_turn: Option<u64>,
}

impl GuardianReconcileSchedule {
    fn is_due(&self, current_epoch: u64, turn: u64) -> bool {
        self.last_epoch != Some(current_epoch) || self.last_turn != Some(turn)
    }

    fn begin(&mut self, current_epoch: u64, turn: u64) {
        self.last_epoch = Some(current_epoch);
        self.last_turn = Some(turn);
    }
}

impl LeaderService {
    pub(super) fn check_reconcile_guardian_committee(&mut self, checkpoint_height: u64) {
        if self.inner.guardian_client().is_none() {
            return;
        }
        // Don't overwrite an existing handle — finished or not. The select!
        // arm clears the slot and logs the result. Letting it run first
        // avoids dropping a completed task's error on the floor.
        if self.guardian_committee_reconcile_task.is_some() {
            return;
        }
        // Only kick a reconcile once per leader turn, or when the hashi epoch
        // advances; a failed one is left to the next turn. A no-op reconcile
        // still costs a GetGuardianInfo RPC, so don't run it every checkpoint.
        let hashi_epoch = self.inner.onchain_state().epoch();
        let turn = super::leader_turn(checkpoint_height);
        if !self.guardian_reconcile_schedule.is_due(hashi_epoch, turn) {
            return;
        }
        self.guardian_reconcile_schedule.begin(hashi_epoch, turn);
        let inner = self.inner.clone();
        let handle = tokio::spawn(async move { Self::reconcile_guardian_committee(&inner).await });
        self.guardian_committee_reconcile_task = Some(AbortOnDropHandle::new(handle));
    }

    // ========================================================================
    // Guardian: post-MPC enclave-signature RPC
    // ========================================================================

    /// Returns the per-input guardian Schnorr signatures (64 bytes each)
    /// for inclusion in the on-chain `sign_withdrawal` PTB.
    #[tracing::instrument(level = "info", skip_all, fields(withdrawal_txn_id = %txn.id, seq))]
    pub(super) async fn finalize_withdrawal_through_guardian(
        inner: &Arc<Hashi>,
        txn: &WithdrawalTransaction,
        members: &[CommitteeMember],
        guardian: &crate::grpc::guardian_client::GuardianClient,
        timestamp_secs: u64,
        seq: u64,
    ) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
        let signed_request =
            Self::collect_guardian_withdrawal_signatures(inner, txn, members, timestamp_secs, seq)
                .await?;
        if inner.onchain_state().state().hashi().config.paused() {
            info!("Hashi is paused; not sending the withdrawal to the guardian");
            return Ok(None);
        }
        let proto_request = signed_standard_withdrawal_request_to_pb(&signed_request);

        let rpc_start = std::time::Instant::now();
        let rpc_result = guardian.standard_withdrawal(proto_request).await;
        let rpc_elapsed = rpc_start.elapsed().as_secs_f64();

        let response_pb = rpc_result.map_err(|status| {
            let (rpc_outcome, retry_label) = match status.code() {
                tonic::Code::Aborted => (
                    crate::metrics::GUARDIAN_RPC_OUTCOME_SEQ_MISMATCH,
                    "GuardianSeqMismatch",
                ),
                tonic::Code::ResourceExhausted => {
                    warn!("Guardian rate-limited withdrawal, will retry later");
                    (
                        crate::metrics::GUARDIAN_RPC_OUTCOME_RATE_LIMITED,
                        "GuardianRateLimited",
                    )
                }
                _ => {
                    error!("Guardian call failed: {}", status.message());
                    (
                        crate::metrics::GUARDIAN_RPC_OUTCOME_UNAVAILABLE,
                        "GuardianUnavailable",
                    )
                }
            };
            Self::record_guardian_rpc_outcome(inner, rpc_outcome, rpc_elapsed);
            inner
                .metrics
                .leader_retries_total
                .with_label_values(&["withdrawal_signing", retry_label])
                .inc();
            anyhow::anyhow!("Guardian rejected withdrawal: {}", status.message())
        })?;

        let signed_response: GuardianSignedResponse<StandardWithdrawalResponse> = response_pb
            .try_into()
            .inspect_err(|_| {
                Self::record_guardian_rpc_outcome(
                    inner,
                    crate::metrics::GUARDIAN_RPC_OUTCOME_PARSE_ERROR,
                    rpc_elapsed,
                );
            })
            .map_err(|e| anyhow::anyhow!("Failed to parse guardian withdrawal response: {e}"))?;
        // Authenticated by TLS; the per-input BTC witness signatures below only
        // spend the 2-of-2 if they verify against the on-chain guardian BTC key
        // (enforced by Bitcoin), so the response itself isn't signature-checked.
        let response = signed_response.into_data_unchecked().response;

        anyhow::ensure!(
            response.enclave_signatures.len() == txn.inputs.len(),
            "Guardian returned {} enclave_signatures but tx has {} inputs",
            response.enclave_signatures.len(),
            txn.inputs.len(),
        );
        let guardian_signatures: Vec<Vec<u8>> = response
            .enclave_signatures
            .iter()
            .enumerate()
            .map(|(i, sig)| {
                let bytes = sig.to_vec();
                anyhow::ensure!(
                    bytes.len() == 64,
                    "Guardian enclave_signatures[{i}] is {} bytes, expected 64",
                    bytes.len(),
                );
                Ok(bytes)
            })
            .collect::<anyhow::Result<_>>()?;

        Self::record_guardian_rpc_outcome(
            inner,
            crate::metrics::GUARDIAN_RPC_OUTCOME_OK,
            rpc_elapsed,
        );
        info!(seq, "Guardian approved withdrawal");
        Ok(Some(guardian_signatures))
    }

    fn record_guardian_rpc_outcome(inner: &Arc<Hashi>, outcome: &str, elapsed_secs: f64) {
        inner.metrics.record_guardian_rpc(
            crate::metrics::GUARDIAN_RPC_METHOD_STANDARD_WITHDRAWAL,
            outcome,
            elapsed_secs,
        );
    }

    async fn collect_guardian_withdrawal_signatures(
        inner: &Arc<Hashi>,
        txn: &WithdrawalTransaction,
        members: &[CommitteeMember],
        timestamp_secs: u64,
        seq: u64,
    ) -> anyhow::Result<SignedMessage<StandardWithdrawalRequest>> {
        let guardian_request =
            crate::withdrawals::build_guardian_withdrawal_request(inner, txn, timestamp_secs, seq)?;

        let committee = inner
            .onchain_state()
            .current_committee()
            .expect("No current committee");
        let required_weight = certificate_threshold(committee.total_weight());

        let proto_request = SignGuardianWithdrawalRequestRequest {
            withdrawal_txn_id: txn.id.as_bytes().to_vec().into(),
            timestamp_secs,
            seq,
        };

        let mut sig_tasks = JoinSet::new();
        for member in members {
            let inner = inner.clone();
            let proto_request = proto_request.clone();
            let member = member.clone();
            sig_tasks.spawn(async move {
                Self::request_guardian_withdrawal_signature(&inner, proto_request, &member).await
            });
        }

        let mut aggregator = committee
            .signature_aggregator(inner.config.hashi_ids().hashi_object_id, guardian_request);
        while let Some(result) = sig_tasks.join_next().await {
            let Ok(Some(sig)) = result else { continue };
            if let Err(e) = aggregator.add_signature(sig) {
                error!(
                    withdrawal_txn_id = %txn.id,
                    "Failed to add guardian withdrawal signature: {e}"
                );
            }
            if aggregator.weight() >= required_weight {
                break;
            }
        }

        let weight = aggregator.weight();
        if weight < required_weight {
            anyhow::bail!(
                "Insufficient guardian withdrawal signatures: weight {weight} < {required_weight}"
            );
        }

        Ok(aggregator.finish()?)
    }

    #[tracing::instrument(level = "debug", skip_all, fields(validator = %member.validator_address()))]
    async fn request_guardian_withdrawal_signature(
        inner: &Arc<Hashi>,
        proto_request: SignGuardianWithdrawalRequestRequest,
        member: &CommitteeMember,
    ) -> Option<MemberSignature> {
        let validator_address = member.validator_address();
        trace!("Requesting guardian withdrawal signature");

        let response = Self::call_peer_with_retry(
            inner,
            validator_address,
            "guardian withdrawal signature",
            move |mut client| {
                let request = proto_request.clone();
                async move { client.sign_guardian_withdrawal_request(request).await }
            },
        )
        .await?;

        response
            .into_inner()
            .member_signature
            .ok_or_else(|| anyhow::anyhow!("No member_signature in response"))
            .and_then(parse_member_signature)
            .inspect_err(|e| {
                error!(
                    "Failed to parse guardian withdrawal member signature from {validator_address}: {e}"
                );
            })
            .ok()
    }

    // ========================================================================
    // Guardian: committee handoff (post-rotation)
    // ========================================================================

    /// Replay stored guardian handoffs until the guardian matches the chain.
    async fn reconcile_guardian_committee(inner: &Arc<Hashi>) -> anyhow::Result<()> {
        let Some(guardian) = inner.guardian_client() else {
            return Ok(());
        };

        // Seed `guardian_epoch` once from `GetGuardianInfo`, then build the
        // full stored handoff chain and submit it to the guardian in one RPC.
        let info = inner.fetch_guardian_info_data().await?;
        let Some(mut guardian_epoch) = info.current_committee_epoch else {
            // Not activated yet; activation installs the committee.
            return Ok(());
        };
        inner
            .metrics
            .guardian_current_committee_epoch
            .set(guardian_epoch as i64);

        let hashi_epoch = inner.onchain_state().epoch();
        let initial_guardian_epoch = guardian_epoch;
        let mut transitions = Vec::new();
        let mut final_to_epoch = guardian_epoch;
        loop {
            if guardian_epoch > hashi_epoch {
                // The guardian only advances via certs that hashi signs, so
                // it should never run ahead of the hashi chain. If we see
                // this, something is wrong (e.g., a stale onchain read).
                warn!(
                    guardian_epoch,
                    hashi_epoch, "guardian is ahead of hashi — unexpected"
                );
                return Ok(());
            }
            if guardian_epoch == hashi_epoch {
                break;
            }

            let from_epoch = guardian_epoch;
            info!(
                from_epoch,
                hashi_epoch, "Queueing stored guardian committee handoff"
            );
            let signed = inner
                .onchain_state()
                .committee_handoff(from_epoch)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "missing on-chain committee handoff for epoch {from_epoch}; cannot advance guardian"
                    )
                })?;
            let to_epoch = signed.message().new_committee.epoch;
            if to_epoch <= from_epoch {
                anyhow::bail!("stored guardian handoff did not advance: {from_epoch}->{to_epoch}");
            }
            transitions.push(signed_committee_transition_to_pb(&signed));
            final_to_epoch = to_epoch;
            guardian_epoch = to_epoch;
        }

        if transitions.is_empty() {
            return Ok(());
        }

        let resp = guardian
            .update_committee_chain(UpdateCommitteeChainRequest { transitions })
            .await
            .map_err(|status| {
                anyhow::anyhow!("UpdateCommitteeChain failed: {}", status.message())
            })?;
        let new_guardian_epoch = resp.current_committee_epoch.ok_or_else(|| {
            anyhow::anyhow!("UpdateCommitteeChain response missing current_committee_epoch")
        })?;
        inner
            .metrics
            .guardian_current_committee_epoch
            .set(new_guardian_epoch as i64);
        info!(
            from_epoch = initial_guardian_epoch,
            to_epoch = new_guardian_epoch,
            "Advanced guardian committee"
        );

        if new_guardian_epoch < final_to_epoch {
            anyhow::bail!(
                "guardian failed to advance to {final_to_epoch}: ended at {new_guardian_epoch}"
            );
        }

        Ok(())
    }

    pub(crate) async fn collect_committee_transition_signatures(
        inner: &Arc<Hashi>,
        from_epoch: u64,
    ) -> anyhow::Result<SignedMessage<CommitteeTransitionRequest>> {
        let (from_committee, new_committee) = inner
            .onchain_state()
            .committee_transition(from_epoch)
            .ok_or_else(|| {
                anyhow::anyhow!("no on-chain committee transition from epoch {from_epoch}")
            })?;
        let to_epoch = new_committee.epoch;

        // The verbatim on-chain committee: Move's
        // `submit_committee_handoff` verifies the aggregated cert over a
        // `CommitteeTransitionRequest` it rebuilds from the stored
        // committee, and every member signed exactly these bytes.
        let transition = CommitteeTransitionRequest { new_committee };
        let required_weight = certificate_threshold(from_committee.total_weight());

        let proto_request = SignCommitteeTransitionRequest { from_epoch };
        let mut sig_tasks = JoinSet::new();
        for member in from_committee.members() {
            let inner = inner.clone();
            let member = member.clone();
            sig_tasks.spawn(async move {
                Self::request_committee_transition_signature(&inner, proto_request, &member).await
            });
        }

        let mut aggregator = from_committee
            .signature_aggregator(inner.config.hashi_ids().hashi_object_id, transition);
        while let Some(result) = sig_tasks.join_next().await {
            let Ok(Some(sig)) = result else { continue };
            if let Err(e) = aggregator.add_signature(sig) {
                error!(
                    from_epoch,
                    "Failed to add committee transition signature: {e}"
                );
            }
            if aggregator.weight() >= required_weight {
                break;
            }
        }
        let weight = aggregator.weight();
        if weight < required_weight {
            anyhow::bail!(
                "insufficient committee transition signatures for {from_epoch}->{to_epoch}: weight {weight} < {required_weight}"
            );
        }
        Ok(aggregator.finish()?)
    }

    #[tracing::instrument(
        level = "debug",
        skip_all,
        fields(validator = %member.validator_address())
    )]
    async fn request_committee_transition_signature(
        inner: &Arc<Hashi>,
        proto_request: SignCommitteeTransitionRequest,
        member: &CommitteeMember,
    ) -> Option<MemberSignature> {
        let validator_address = member.validator_address();
        let response = Self::call_peer_with_retry(
            inner,
            validator_address,
            "committee transition signature",
            move |mut client| async move { client.sign_committee_transition(proto_request).await },
        )
        .await?;
        response
            .into_inner()
            .member_signature
            .ok_or_else(|| anyhow::anyhow!("No member_signature in response"))
            .and_then(parse_member_signature)
            .inspect_err(|e| {
                error!(
                    "Failed to parse committee transition signature from {validator_address}: {e}"
                );
            })
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::GuardianReconcileSchedule;

    #[test]
    fn a_guardian_reconcile_is_due_once_per_leader_turn_and_epoch() {
        let mut schedule = GuardianReconcileSchedule::default();
        assert!(schedule.is_due(7, 1));
        schedule.begin(7, 1);
        assert!(!schedule.is_due(7, 1));
        assert!(schedule.is_due(7, 2));
        assert!(schedule.is_due(8, 1));
    }
}
