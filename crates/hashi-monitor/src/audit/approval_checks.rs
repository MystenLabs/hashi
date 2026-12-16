// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The auditor checks that each deposit approval names an output that pays
//! it, on the monitor's node and on a reference source.
//!
//! Why it exists:
//! - Move refuses only the outpoints that it tracks. A dishonest committee
//!   can approve a deposit that Bitcoin never paid, or spend an untracked
//!   bridge output through the recovery leaf, then approve a deposit of it.
//! - Whoever controls the peers of the monitor's node can withhold blocks
//!   from it, so an honest payment looks missing there. The reference source
//!   (see `rpc::esplora`) has other peers.
//!
//! How it works:
//! 1. On ingest, keep each approval.
//! 2. At each Bitcoin tick, even when the node fails its sync check, look the
//!    kept approvals up on the node, then on the reference source unless the
//!    node already settled them (see `reference_outpoints`). A source that
//!    fails answers nothing.
//! 3. While the approval is fresh, either source showing the outpoint spent,
//!    also in the mempool, is `DepositUnbacked` (`Spent`). Withholding blocks
//!    cannot fake a spend. An approval is fresh until `DELAY_END_MARGIN`
//!    before its mint delay ends.
//! 4. Otherwise, either source showing an output that pays the approval,
//!    spent or not, settles it.
//! 5. Neither source showing that by the deadline is `DepositUnbacked`
//!    (`Unverified`). The deadline is `APPROVAL_DEADLINE` after the first
//!    check of the approval finished.
//!
//! Each approval is settled once, then dropped.
//!
//! Assumptions:
//! - An honest deposit is confirmed when Hashi approves it, so a working
//!   source shows it paid at the first lookup. Both sources failing until the
//!   deadline gives a false `Unverified`.
//! - No honest transaction spends a deposit outpoint before its delay ends:
//!   it joins Move's active pool at `confirm_deposit`. After that, a
//!   withdrawal may spend it.
//! - The snapshot keeps the approvals but not their deadlines. After a
//!   restart, each deadline starts again at the approval's first check.

use super::Auditor;
use crate::domain::SuiDepositApprovedEvent;
use crate::findings::DepositUnbackedReason;
use crate::findings::MonitorFinding;
use crate::rpc::btc::OutpointState;
use crate::rpc::esplora::ReferenceOutput;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use std::collections::HashMap;

/// How long before the mint delay ends a spend stops counting, in seconds.
/// It covers lookup time and clock skew between the monitor and Sui.
const DELAY_END_MARGIN: u64 = 2 * 60;

/// How long after the first check of an approval a source must show its
/// payment, in seconds. Starting when the first check finishes gives each
/// approval at least 2 checks, even after a long catch-up. It leaves most of
/// Move's ten-minute delay for the pause.
const APPROVAL_DEADLINE: u64 = 3 * 60;

/// Whether the delay of `event` ends more than `DELAY_END_MARGIN` after `now`.
fn is_fresh(event: &SuiDepositApprovedEvent, now: UnixSeconds, delay: u64) -> bool {
    now.saturating_add(DELAY_END_MARGIN) < event.timestamp_secs.saturating_add(delay)
}

/// Whether an output of `amount` sats to `script_pubkey` pays `event`.
fn pays(event: &SuiDepositApprovedEvent, amount: u64, script_pubkey: &ScriptBuf) -> bool {
    amount == event.amount && *script_pubkey == event.script_pubkey
}

/// Whether `node` shows the outpoint of `event` spent, and whether it shows
/// an output there that pays `event`.
fn node_answer(
    node: &HashMap<OutPoint, OutpointState>,
    event: &SuiDepositApprovedEvent,
) -> (bool, bool) {
    match node.get(&OutPoint::from(event.deposit_id)) {
        Some(OutpointState::Spent { output }) => (
            true,
            pays(event, output.value.to_sat(), &output.script_pubkey),
        ),
        Some(OutpointState::Unspent { output, .. }) => (
            false,
            pays(event, output.value.to_sat(), &output.script_pubkey),
        ),
        Some(OutpointState::Missing) | None => (false, false),
    }
}

impl Auditor {
    /// Keep each request's first approval, even if another request names the same output.
    pub(super) fn note_approval(&mut self, event: &SuiDepositApprovedEvent) {
        self.unsettled_approvals
            .entry(event.request_id)
            .or_insert_with(|| (event.clone(), None));
    }

    /// Judge each kept approval on the answers, at `finished`, when the
    /// lookups returned. Keep only the approvals that neither source settled,
    /// until their deadline. The first check of an approval sets its deadline.
    fn judge_approvals(
        &mut self,
        node: &HashMap<OutPoint, OutpointState>,
        reference: &HashMap<OutPoint, ReferenceOutput>,
        finished: UnixSeconds,
    ) -> Vec<MonitorFinding> {
        let delay = self.rpc_pollers.settings.deposit_delay_secs;
        let mut findings = Vec::new();
        self.unsettled_approvals.retain(|_, (event, deadline)| {
            let outpoint = OutPoint::from(event.deposit_id);
            let (node_spent, node_paid) = node_answer(node, event);
            let (reference_spent, reference_paid) = match reference.get(&outpoint) {
                Some(ReferenceOutput::Spent {
                    amount,
                    script_pubkey,
                }) => (true, pays(event, *amount, script_pubkey)),
                Some(ReferenceOutput::Unspent {
                    amount,
                    script_pubkey,
                }) => (false, pays(event, *amount, script_pubkey)),
                Some(ReferenceOutput::Missing) | None => (false, false),
            };
            let unbacked = |reason| MonitorFinding::DepositUnbacked {
                sui: event.clone(),
                reason,
            };
            if (node_spent || reference_spent) && is_fresh(event, finished, delay) {
                findings.push(unbacked(DepositUnbackedReason::Spent));
                return false;
            }
            if node_paid || reference_paid {
                return false;
            }
            match *deadline {
                None => *deadline = Some(finished.saturating_add(APPROVAL_DEADLINE)),
                Some(deadline) if finished >= deadline => {
                    findings.push(unbacked(DepositUnbackedReason::Unverified));
                    return false;
                }
                Some(_) => {}
            }
            true
        });
        findings
    }

    /// Returns the outpoints we need to ask the reference source about. We
    /// skip an approval if the node already shows it paid and it is no longer
    /// fresh.
    fn reference_outpoints(
        &self,
        node: &HashMap<OutPoint, OutpointState>,
        now: UnixSeconds,
    ) -> Vec<OutPoint> {
        let delay = self.rpc_pollers.settings.deposit_delay_secs;
        let mut outpoints: Vec<_> = self
            .unsettled_approvals
            .values()
            .filter(|(event, _)| is_fresh(event, now, delay) || !node_answer(node, event).1)
            .map(|(event, _)| OutPoint::from(event.deposit_id))
            .collect();
        outpoints.sort_unstable();
        outpoints.dedup();
        outpoints
    }

    /// Look up the kept approvals on the node at `tip_height`, if it passed
    /// its sync check, and on the reference source.
    pub(super) fn check_approvals(&mut self, tip_height: Option<u64>) -> Vec<MonitorFinding> {
        if self.unsettled_approvals.is_empty() {
            return Vec::new();
        }
        let mut outpoints: Vec<_> = self
            .unsettled_approvals
            .values()
            .map(|(event, _)| OutPoint::from(event.deposit_id))
            .collect();
        outpoints.sort_unstable();
        outpoints.dedup();
        tracing::info!(
            approvals = self.unsettled_approvals.len(),
            "checking deposit approvals"
        );
        let node = match tip_height {
            Some(tip_height) => self
                .rpc_pollers
                .btc_client
                .lookup_outpoint_states(&outpoints, tip_height, true)
                .unwrap_or_else(|error| {
                    tracing::warn!(?error, "node lookup of deposit approvals failed");
                    HashMap::new()
                }),
            None => HashMap::new(),
        };
        let reference = self
            .rpc_pollers
            .reference_btc
            .lookup_outputs(&self.reference_outpoints(&node, now_timestamp_secs()))
            .unwrap_or_else(|error| {
                tracing::warn!(?error, "reference lookup of deposit approvals failed");
                HashMap::new()
            });
        self.judge_approvals(&node, &reference, now_timestamp_secs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::tests::auditor_with_pool;
    use crate::domain::MonitorEvent;
    use crate::test_utils::approval_of;
    use crate::test_utils::deposit_request;
    use bitcoin::Amount;
    use bitcoin::TxOut;

    #[tokio::test]
    async fn the_deadline_starts_at_the_first_check() {
        let mut auditor = auditor_with_pool().await;
        let approval = approval_of(&deposit_request(), 1_000);
        auditor.ingest(MonitorEvent::DepositApproved(approval.clone()));
        let judge = |auditor: &mut Auditor, finished| {
            auditor.judge_approvals(&HashMap::new(), &HashMap::new(), finished)
        };
        // As after a long catch-up, the first check comes long after the
        // monitor read the approval, and neither source answers.
        let first = 10_000;
        assert!(judge(&mut auditor, first).is_empty());
        assert!(judge(&mut auditor, first + APPROVAL_DEADLINE - 1).is_empty());
        assert_eq!(
            judge(&mut auditor, first + APPROVAL_DEADLINE),
            [MonitorFinding::DepositUnbacked {
                sui: approval,
                reason: DepositUnbackedReason::Unverified,
            }]
        );
    }

    #[tokio::test]
    async fn a_restart_keeps_the_approvals_and_restarts_their_deadlines() {
        let mut auditor = auditor_with_pool().await;
        let approval = approval_of(&deposit_request(), 1_000);
        auditor.ingest(MonitorEvent::DepositApproved(approval.clone()));
        let judge = |auditor: &mut Auditor, finished| {
            auditor.judge_approvals(&HashMap::new(), &HashMap::new(), finished)
        };
        assert!(judge(&mut auditor, 10_000).is_empty());

        let mut resumed = auditor_with_pool().await;
        resumed.restore(auditor.state());
        // Down past the old deadline: the first check after the restart
        // starts a new one.
        let first = 10_000 + APPROVAL_DEADLINE;
        assert!(judge(&mut resumed, first).is_empty());
        assert_eq!(
            judge(&mut resumed, first + APPROVAL_DEADLINE),
            [MonitorFinding::DepositUnbacked {
                sui: approval,
                reason: DepositUnbackedReason::Unverified,
            }]
        );
    }

    #[tokio::test]
    async fn approvals_for_the_same_output_are_checked_separately() {
        let mut auditor = auditor_with_pool().await;
        let paid = approval_of(&deposit_request(), 1_000);
        let other = SuiDepositApprovedEvent {
            request_id: sui_sdk_types::Address::new([2; 32]),
            script_pubkey: crate::test_utils::p2wpkh(0x55),
            ..paid.clone()
        };
        auditor.note_approval(&paid);
        auditor.note_approval(&other);
        let reference = HashMap::from([(
            OutPoint::from(paid.deposit_id),
            ReferenceOutput::Unspent {
                amount: paid.amount,
                script_pubkey: paid.script_pubkey,
            },
        )]);
        let deadline = 1_000 + APPROVAL_DEADLINE;
        let node = HashMap::new();
        assert!(auditor.judge_approvals(&node, &reference, 1_000).is_empty());
        assert!(!auditor.unsettled_approvals.contains_key(&paid.request_id));
        assert!(
            auditor
                .judge_approvals(&node, &reference, deadline - 1)
                .is_empty()
        );
        let findings = auditor.judge_approvals(&node, &reference, deadline);
        assert_eq!(
            findings,
            [MonitorFinding::DepositUnbacked {
                sui: other,
                reason: DepositUnbackedReason::Unverified,
            }]
        );
        assert!(findings[0].autopauses());
    }

    #[tokio::test]
    async fn either_source_can_settle_or_condemn_an_approval() {
        use DepositUnbackedReason::*;
        let approval = approval_of(&deposit_request(), 1_000);
        let output = |amount, script_pubkey| TxOut {
            value: Amount::from_sat(amount),
            script_pubkey,
        };
        let paid = output(approval.amount, approval.script_pubkey.clone());
        let node_unspent = OutpointState::Unspent {
            block_time: 900,
            output: paid.clone(),
        };
        let node_spent = OutpointState::Spent {
            output: paid.clone(),
        };
        let reference = |spent, amount| {
            let script_pubkey = approval.script_pubkey.clone();
            if spent {
                ReferenceOutput::Spent {
                    amount,
                    script_pubkey,
                }
            } else {
                ReferenceOutput::Unspent {
                    amount,
                    script_pubkey,
                }
            }
        };
        let amount = approval.amount;
        // First checked at 1_000, so the deadline is 1_180. Fresh until 1_480.
        let deadline = 1_000 + APPROVAL_DEADLINE;
        // First checked at 5_000, after the mint, so the deadline is 5_180.
        let late = 5_000;
        let cases = [
            // (first check at, node, reference, judged at, finding, kept)
            (
                1_000,
                Some(node_spent.clone()),
                None,
                1_000,
                Some(Spent),
                false,
            ),
            (
                1_000,
                Some(node_unspent.clone()),
                Some(reference(true, amount)),
                1_000,
                Some(Spent),
                false,
            ),
            (1_000, Some(node_unspent.clone()), None, 1_000, None, false),
            // A node that peers withhold blocks from does not see the payment.
            (
                1_000,
                Some(OutpointState::Missing),
                Some(reference(false, amount)),
                1_000,
                None,
                false,
            ),
            (
                1_000,
                Some(OutpointState::Missing),
                Some(ReferenceOutput::Missing),
                deadline - 1,
                None,
                true,
            ),
            (1_000, None, None, deadline, Some(Unverified), false),
            // Another amount, or a real output that pays someone else, is
            // not the approved payment.
            (
                1_000,
                None,
                Some(reference(false, amount + 1)),
                deadline,
                Some(Unverified),
                false,
            ),
            (
                1_000,
                Some(OutpointState::Unspent {
                    block_time: 900,
                    output: output(amount, ScriptBuf::new()),
                }),
                None,
                deadline,
                Some(Unverified),
                false,
            ),
            // After the mint, a withdrawal may spend the deposit.
            (late, Some(node_spent.clone()), None, late, None, false),
            (late, None, Some(reference(true, amount)), late, None, false),
            (
                late,
                None,
                None,
                late + APPROVAL_DEADLINE,
                Some(Unverified),
                false,
            ),
        ];
        for (first_check, node, reference, finished, reason, kept) in cases {
            let case =
                format!("first check at {first_check}: {node:?} {reference:?} at {finished}");
            let mut auditor = auditor_with_pool().await;
            auditor.note_approval(&approval);
            // A first check that finds nothing sets the deadline.
            assert!(
                auditor
                    .judge_approvals(&HashMap::new(), &HashMap::new(), first_check)
                    .is_empty()
            );
            let outpoint = OutPoint::from(approval.deposit_id);
            let node = node
                .map(|s| HashMap::from([(outpoint, s)]))
                .unwrap_or_default();
            let reference = reference
                .map(|s| HashMap::from([(outpoint, s)]))
                .unwrap_or_default();
            let findings = auditor.judge_approvals(&node, &reference, finished);
            let expected = reason
                .map(|reason| MonitorFinding::DepositUnbacked {
                    sui: approval.clone(),
                    reason,
                })
                .into_iter()
                .collect::<Vec<_>>();
            assert_eq!(findings, expected, "{case}");
            assert_eq!(auditor.unsettled_approvals.is_empty(), !kept, "{case}");
        }
    }

    #[tokio::test]
    async fn the_reference_source_checks_approvals_the_node_does_not_settle() {
        let mut auditor = auditor_with_pool().await;
        let approval = |fill: u8, timestamp_secs, script_pubkey| SuiDepositApprovedEvent {
            request_id: sui_sdk_types::Address::new([fill; 32]),
            deposit_id: crate::domain::DepositId::new(crate::test_utils::txid(fill), 0),
            script_pubkey,
            ..approval_of(&deposit_request(), timestamp_secs)
        };
        let paying = deposit_request().script_pubkey;
        let other = crate::test_utils::p2wpkh(0x55);
        // With a 600 s delay, an approval at 1_000 is fresh at 1_000, and
        // one at 0 is not.
        let fresh_paid = approval(1, 1_000, paying.clone());
        let stale_paid = approval(2, 0, paying.clone());
        let stale_missing = approval(3, 0, paying.clone());
        let stale_unpaid = approval(4, 0, other);
        // Another approval names the outpoint of `stale_unpaid`, and the
        // node shows that it pays this one.
        let stale_paid_shared = SuiDepositApprovedEvent {
            request_id: sui_sdk_types::Address::new([5; 32]),
            ..approval(4, 0, paying.clone())
        };
        // A withdrawal spent it after the mint.
        let stale_spent = approval(6, 0, paying.clone());
        let approvals = [
            &fresh_paid,
            &stale_paid,
            &stale_missing,
            &stale_unpaid,
            &stale_paid_shared,
            &stale_spent,
        ];
        for event in approvals {
            auditor.note_approval(event);
        }
        let outpoint = |event: &SuiDepositApprovedEvent| OutPoint::from(event.deposit_id);
        let output = TxOut {
            value: Amount::from_sat(fresh_paid.amount),
            script_pubkey: paying,
        };
        let paid = OutpointState::Unspent {
            block_time: 900,
            output: output.clone(),
        };
        let node = HashMap::from([
            (outpoint(&fresh_paid), paid.clone()),
            (outpoint(&stale_paid), paid.clone()),
            (outpoint(&stale_missing), OutpointState::Missing),
            (outpoint(&stale_unpaid), paid),
            (outpoint(&stale_spent), OutpointState::Spent { output }),
        ]);

        let sorted = |mut outpoints: Vec<OutPoint>| {
            outpoints.sort_unstable();
            outpoints
        };
        assert_eq!(
            auditor.reference_outpoints(&node, 1_000),
            sorted(vec![
                outpoint(&fresh_paid),
                outpoint(&stale_missing),
                outpoint(&stale_unpaid),
            ])
        );
        // Without node answers, every outpoint goes to the reference source.
        assert_eq!(
            auditor.reference_outpoints(&HashMap::new(), 1_000),
            sorted(vec![
                outpoint(&fresh_paid),
                outpoint(&stale_paid),
                outpoint(&stale_missing),
                outpoint(&stale_unpaid),
                outpoint(&stale_spent),
            ])
        );
    }
}
