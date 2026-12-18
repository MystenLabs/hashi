// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The auditor checks its unspent transaction output (UTXO) pool against Bitcoin.
//!
//! Why it exists:
//! - Bitcoin can report a spend before the auditor reads its Sui withdrawal record.
//! - A suspect spend is a Bitcoin spend that the auditor has not yet judged.
//!
//! How it works:
//! 1. Check Bitcoin at the first maintenance tick, then `pool_check_interval_secs` after the last successful check.
//!    Every held UTXO is read at any depth up to the tip the check starts at. One
//!    not found there is `UtxoVanished`. One read unspent lets an acknowledged spend
//!    or vanishing of it show again. A suspect spend of it already waiting is dropped
//!    if no pending withdrawal lists it and its report would be suppressed. Otherwise
//!    it is marked, and a marked spend reported without a re-read doesn't suppress the
//!    next one. A later pool check that reads the outpoint spent clears the mark.
//! 2. Drop each suspect spend that the pool no longer holds. A completed
//!    withdrawal spent it.
//! 3. Keep the other suspect spends until Sui polling passes their lookup
//!    completion timestamps.
//! 4. Re-read in the UTXO set, without the mempool, each of them that a
//!    pending withdrawal lists. One that is back in it, as after a reorg that
//!    returns the withdrawal's transaction to the mempool, waits again from
//!    the re-read's time, so a later tick judges it instead of the next pool
//!    check. Finding it back also marks it and lets an acknowledged spend or
//!    vanishing of it show again.
//! 5. Clear a spend of an input that a pending withdrawal lists, if that
//!    withdrawal's transaction is in a block. An output is spent only once,
//!    so that transaction is the spender. Bitcoin Core cannot name the
//!    spender of an output. Move locks an input to one withdrawal, so an
//!    input that two pending withdrawals list is a `WithdrawalInvalid`.
//! 6. Report the remaining spends as `UtxoUnexpectedSpend`. This includes an
//!    input of a pending withdrawal that another transaction spent.
//! 7. Log `DepositNotApproved` for each unapproved deposit whose latest
//!    request is more than `DEPOSIT_REQUEST_WATCH` before the Sui cursor.
//!    The log repeats at each check until an approval comes.
//! 8. Report `SourceStale` for the pool check when none has succeeded for
//!    `pool_check_interval_secs` plus `SOURCE_STALE_LIMIT`. Before the first
//!    success, count from the start of the audit loop, after the first
//!    catch-up.

use super::Auditor;
use super::rpc_pollers::SOURCE_STALE_LIMIT;
use crate::domain::utxo_pool::SuspectSpend;
use crate::findings::MonitorFinding;
use crate::findings::WithdrawalInvalidReason;
use crate::metrics::SOURCE_UTXO;
use crate::rpc::btc::OutpointState;
use bitcoin::OutPoint;
use bitcoin::Txid;
use hashi_types::guardian::WithdrawalID;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::time::now_timestamp_secs;
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::hash_map::Entry;

impl Auditor {
    /// Check each pool UTXO on Bitcoin and keep unexplained spends for `check_suspect_spends`.
    /// Report findings and record the check time after success.
    pub fn check_utxo_pool(&mut self) -> anyhow::Result<()> {
        let tip_height = self.rpc_pollers.btc_client.synced_height()?;
        let outpoints = self.utxo_pool.outpoints();
        tracing::info!(utxos = outpoints.len(), "starting UTXO pool check");
        let states = self
            .rpc_pollers
            .btc_client
            .lookup_outpoint_states_at_any_depth(&outpoints, tip_height)?;
        // Unlike `tick_btc` confirmation checks, `gettxout` reads live state.
        // The pool check does not use one Bitcoin snapshot and can see spends from newer blocks.
        // Record completion time so Sui polling must cover the whole lookup period.
        let now = now_timestamp_secs();
        self.check_pool_states(&states, now);
        self.metrics.set_checked_through(SOURCE_UTXO, now);
        self.last_successful_pool_check = Some(now);
        Ok(())
    }

    pub(super) fn check_pool_states(
        &mut self,
        states: &HashMap<OutPoint, OutpointState>,
        now: UnixSeconds,
    ) {
        let pool = &self.utxo_pool;
        let (findings, suspects) = pool.check(states, now, &self.cfg.timing);
        pool.log_unapproved_past_deadline(self.rpc_pollers.sui_read_until(), &self.cfg.timing);
        tracing::info!(
            utxos = states.len(),
            findings = findings.len(),
            suspects = suspects.len(),
            "finished UTXO pool check"
        );
        // A suspect already waiting keeps its earlier time.
        for (outpoint, suspect) in suspects {
            self.suspect_spends
                .entry(outpoint)
                .and_modify(|waiting| waiting.read_unspent_since = false)
                .or_insert(suspect);
        }
        let (spenders, _) = self.pending_spenders();
        for (&outpoint, state) in states {
            if !matches!(state, OutpointState::Unspent { .. }) {
                continue;
            }
            let spend = MonitorFinding::UtxoUnexpectedSpend {
                outpoint,
                amount: 0,
            };
            let acknowledged_repeat = spend
                .identity()
                .is_some_and(|identity| self.suppresses(&identity));
            if let Entry::Occupied(mut waiting) = self.suspect_spends.entry(outpoint) {
                if acknowledged_repeat && !spenders.contains_key(&outpoint) {
                    let suspect = waiting.remove();
                    tracing::warn!(
                        %outpoint,
                        checked_at = suspect.checked_at,
                        amount = suspect.amount,
                        "the pool check read an acknowledged outpoint unspent; dropping its older spend"
                    );
                } else {
                    waiting.get_mut().read_unspent_since = true;
                    self.suppression_save_due = true;
                }
            }
            self.forget_shown_for(outpoint);
        }
        self.report_findings(SOURCE_UTXO, &findings);
    }

    /// Whether a pool check is due at `now`: none has succeeded in this run,
    /// or the last one finished `pool_check_interval_secs` ago or more.
    pub fn pool_check_due(&self, now: UnixSeconds) -> bool {
        self.last_successful_pool_check
            .is_none_or(|last| now.saturating_sub(last) >= self.cfg.pool_check_interval_secs)
    }

    /// A `SourceStale` finding when no pool check has succeeded for
    /// `pool_check_interval_secs` plus `SOURCE_STALE_LIMIT` at `now`.
    pub fn stale_pool_check(&self, now: UnixSeconds) -> Option<MonitorFinding> {
        let checked_through = self.last_successful_pool_check.unwrap_or(self.started_at);
        let limit_secs = self.cfg.pool_check_interval_secs + SOURCE_STALE_LIMIT;
        (now.saturating_sub(checked_through) > limit_secs).then_some(MonitorFinding::SourceStale {
            source: SOURCE_UTXO,
            checked_through,
            limit_secs,
        })
    }

    /// The pending withdrawal that lists each input, by wid and txid. Also
    /// an `InputClaimed` for each input that a second withdrawal lists. The
    /// order by wid keeps the findings the same at each tick.
    fn pending_spenders(&self) -> (HashMap<OutPoint, (WithdrawalID, Txid)>, Vec<MonitorFinding>) {
        let mut machines = self.pending_withdrawals.values().collect::<Vec<_>>();
        machines.sort_by_key(|sm| sm.wid());
        let mut spenders = HashMap::new();
        let mut claims = Vec::new();
        for sm in machines {
            for input in &sm.tx().inputs {
                let outpoint = OutPoint {
                    txid: Txid::from(input.id.txid),
                    vout: input.id.vout,
                };
                if let Some((other, _)) = spenders.insert(outpoint, (sm.wid(), sm.btc_txid())) {
                    claims.push(MonitorFinding::WithdrawalInvalid {
                        wid: sm.wid(),
                        reason: WithdrawalInvalidReason::InputClaimed { outpoint, other },
                    });
                }
            }
        }
        (spenders, claims)
    }

    /// Wait until Sui polling passes the lookup completion time. Then clear
    /// the spends that a withdrawal explains, keep waiting on a pending
    /// withdrawal's input that is back in the UTXO set, and report the
    /// others as unexpected. Also report each input that two pending
    /// withdrawals list. See the module doc. Return the spend findings for
    /// tests.
    pub fn check_suspect_spends(&mut self) -> Vec<MonitorFinding> {
        let pool = &self.utxo_pool;
        for (outpoint, _) in self
            .suspect_spends
            .extract_if(|outpoint, _| !pool.holds(outpoint))
        {
            tracing::info!(%outpoint, "a completed withdrawal explains the spend the pool check saw");
        }
        let sui_cursor = self.rpc_pollers.sui_read_until();
        let ready = self
            .suspect_spends
            .extract_if(|_, suspect| sui_cursor > suspect.checked_at)
            .collect::<Vec<_>>();
        let (spenders, claims) = self.pending_spenders();
        self.report_findings(SOURCE_UTXO, &claims);
        let ready_count = ready.len();
        let (claimed, unclaimed): (Vec<_>, Vec<_>) = ready
            .into_iter()
            .partition(|(outpoint, _)| spenders.contains_key(outpoint));
        let read_unspent_since = unclaimed
            .iter()
            .filter(|(_, suspect)| suspect.read_unspent_since)
            .map(|(outpoint, _)| *outpoint)
            .collect::<Vec<_>>();
        let mut findings = unclaimed
            .into_iter()
            .map(|(outpoint, suspect)| MonitorFinding::UtxoUnexpectedSpend {
                outpoint,
                amount: suspect.amount,
            })
            .collect::<Vec<_>>();
        self.report_findings(SOURCE_UTXO, &findings);
        for outpoint in read_unspent_since {
            self.forget_shown(&MonitorFinding::UtxoUnexpectedSpend {
                outpoint,
                amount: 0,
            });
        }
        let (unexpected, back, waiting_for_bitcoin) = self.judge_claimed_spends(claimed, &spenders);
        self.report_findings(SOURCE_UTXO, &unexpected);
        findings.extend(unexpected);
        // Only when there is work, so a quiet pool adds no line.
        if ready_count > 0 || !self.suspect_spends.is_empty() {
            tracing::info!(
                judged = ready_count.saturating_sub(back + waiting_for_bitcoin),
                unexpected = findings.len(),
                back_in_utxo_set = back,
                waiting_for_bitcoin,
                waiting_for_sui = self
                    .suspect_spends
                    .len()
                    .saturating_sub(waiting_for_bitcoin),
                "checked the suspect spends"
            );
        }
        findings
    }

    fn judge_claimed_spends(
        &mut self,
        claimed: Vec<(OutPoint, SuspectSpend)>,
        spenders: &HashMap<OutPoint, (WithdrawalID, Txid)>,
    ) -> (Vec<MonitorFinding>, usize, usize) {
        let outpoints = claimed
            .iter()
            .map(|(outpoint, _)| *outpoint)
            .collect::<Vec<_>>();
        let unspent = match self.rpc_pollers.btc_client.lookup_unspent(&outpoints) {
            Ok(unspent) => unspent,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "suspect spends that a pending withdrawal lists wait for the next tick"
                );
                let waiting = claimed.len();
                self.suspect_spends.extend(claimed);
                return (Vec::new(), 0, waiting);
            }
        };
        let reread_at = now_timestamp_secs();
        let (back, ready): (Vec<_>, Vec<_>) = claimed
            .into_iter()
            .partition(|(outpoint, _)| unspent.get(outpoint).copied().unwrap_or(false));
        for (outpoint, suspect) in &back {
            tracing::info!(%outpoint, "no block holds the spend the pool check saw; checking again at a later tick");
            self.forget_shown_for(*outpoint);
            self.suspect_spends.insert(
                *outpoint,
                SuspectSpend {
                    checked_at: reread_at,
                    amount: suspect.amount,
                    read_unspent_since: true,
                },
            );
            self.suppression_save_due = true;
        }
        let txids = ready
            .iter()
            .filter_map(|(outpoint, _)| spenders.get(outpoint))
            .map(|(_, txid)| *txid)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let mined = match self.rpc_pollers.btc_client.lookup_mined(&txids) {
            Ok(mined) => mined,
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "suspect spends that a pending withdrawal lists wait for the next tick"
                );
                let waiting = ready.len();
                self.suspect_spends.extend(ready);
                return (Vec::new(), back.len(), waiting);
            }
        };
        let mut findings = Vec::new();
        for (outpoint, suspect) in ready {
            if spenders
                .get(&outpoint)
                .is_some_and(|(_, txid)| mined.contains(txid))
            {
                tracing::info!(%outpoint, "a pending withdrawal explains the spend the pool check saw");
            } else {
                findings.push(MonitorFinding::UtxoUnexpectedSpend {
                    outpoint,
                    amount: suspect.amount,
                });
            }
        }
        (findings, back.len(), 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Auditor;
    use crate::audit::tests::auditor_with;
    use crate::audit::tests::auditor_with_pool;
    use crate::audit::tests::complete_withdrawal;
    use crate::config::Config;
    use crate::domain::BtcConfirmedDeposit;
    use crate::domain::DepositId;
    use crate::domain::MonitorWithdrawalEvent;
    use crate::domain::WithdrawalEventType;
    use crate::domain::utxo_pool::SuspectSpend;
    use crate::metrics::MonitorMetrics;
    use crate::state_machine::WithdrawalStateMachine;
    use crate::test_utils::approved;
    use crate::test_utils::btc_rpc_answering;
    use crate::test_utils::p2wpkh;
    use crate::test_utils::synced_btc_node_answers;
    use crate::test_utils::txid;
    use crate::test_utils::unapproved;
    use crate::test_utils::withdrawal_tx;
    use bitcoin::Amount;
    use bitcoin::Transaction;
    use bitcoin::TxIn;
    use bitcoin::TxOut;
    use bitcoin::absolute::LockTime;
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin::transaction::Version;
    use hashi_types::guardian::WithdrawalID;
    use std::sync::Arc;
    use std::thread::JoinHandle;

    const SPENT: &str = r#"[{"result":null,"error":null,"id":0}]"#;
    const UNSPENT: &str = r#"[{"result":{"confirmations":7},"error":null,"id":0}]"#;
    const IN_IBD: &str = r#"{"result":{"chain":"regtest","blocks":90,"headers":100,"time":0,"initialblockdownload":true},"error":null,"id":"hashi-monitor"}"#;

    #[tokio::test]
    async fn a_suspect_spend_waits_while_the_sui_cursor_is_not_past_its_time() {
        let mut auditor = auditor_with_pool().await;
        let cursor = auditor.rpc_pollers.sui_read_until();
        let outpoint = OutPoint {
            txid: txid(9),
            vout: 1,
        };
        auditor.suspect_spends.insert(
            outpoint,
            SuspectSpend {
                checked_at: cursor,
                amount: 5_000,
                read_unspent_since: false,
            },
        );
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&unapproved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(txid(9), 1),
                    amount: 5_000,
                    script_pubkey: p2wpkh(0x54),
                    block_time: 900,
                }))
                .is_empty()
        );

        assert!(auditor.check_suspect_spends().is_empty());
        assert!(auditor.suspect_spends.contains_key(&outpoint));
    }

    #[tokio::test]
    async fn a_suspect_spend_is_unexpected_once_the_sui_cursor_is_past_its_time() {
        let mut auditor = auditor_with_pool().await;
        let cursor = auditor.rpc_pollers.sui_read_until();
        let outpoint = OutPoint {
            txid: txid(9),
            vout: 1,
        };
        auditor.suspect_spends.insert(
            outpoint,
            SuspectSpend {
                checked_at: cursor - 1,
                amount: 5_000,
                read_unspent_since: false,
            },
        );
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&unapproved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(txid(9), 1),
                    amount: 5_000,
                    script_pubkey: p2wpkh(0x54),
                    block_time: 900,
                }))
                .is_empty()
        );

        let findings = auditor.check_suspect_spends();

        assert_eq!(
            findings,
            vec![MonitorFinding::UtxoUnexpectedSpend {
                outpoint,
                amount: 5_000,
            }]
        );
        assert!(auditor.suspect_spends.is_empty());
    }

    #[tokio::test]
    async fn a_suspect_spend_back_in_the_utxo_set_waits_from_the_re_read() {
        let mut bodies = synced_btc_node_answers();
        bodies.push(UNSPENT.to_string());
        let (mut auditor, outpoint, server) = auditor_with_spent_pending_input(txid(7), bodies);
        let before = now_timestamp_secs();

        assert!(auditor.check_suspect_spends().is_empty());
        assert!(auditor.suspect_spends[&outpoint].checked_at >= before);
        let requests = server.join().unwrap();
        assert!(
            requests[2].contains(r#""gettxout""#) && requests[2].contains(",1,false]"),
            "{requests:?}"
        );
    }

    fn acknowledge_shown(auditor: &mut Auditor, spend: &MonitorFinding) {
        let identity = spend.identity().unwrap();
        auditor.acknowledged.insert(identity.clone());
        auditor.shown_findings.insert(identity);
    }

    fn auditor_with_older_spend(outpoint: OutPoint) -> Auditor {
        let mut auditor = auditor_with(&Config::for_tests(), Arc::new(MonitorMetrics::new()));
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&approved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(outpoint.txid, outpoint.vout),
                    amount: 5_000,
                    script_pubkey: p2wpkh(0x54),
                    block_time: 900,
                }))
                .is_empty()
        );
        let checked_at = auditor.rpc_pollers.sui_read_until() - 1;
        auditor.suspect_spends.insert(
            outpoint,
            SuspectSpend {
                checked_at,
                amount: 5_000,
                read_unspent_since: false,
            },
        );
        auditor
    }

    fn unspent_states(outpoint: OutPoint, script_byte: u8) -> HashMap<OutPoint, OutpointState> {
        let unspent = OutpointState::Unspent {
            block_time: 900,
            output: TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: p2wpkh(script_byte),
            },
        };
        HashMap::from([(outpoint, unspent)])
    }

    #[tokio::test]
    async fn a_pending_input_back_in_the_utxo_set_shows_its_next_spend() {
        let mut bodies = synced_btc_node_answers();
        bodies.push(UNSPENT.to_string());
        let (mut auditor, outpoint, server) = auditor_with_spent_pending_input(txid(7), bodies);
        let spend = MonitorFinding::UtxoUnexpectedSpend {
            outpoint,
            amount: 5_000,
        };
        acknowledge_shown(&mut auditor, &spend);

        assert!(auditor.check_suspect_spends().is_empty());
        server.join().unwrap();

        assert_eq!(
            auditor.unacknowledged("test", std::slice::from_ref(&spend)),
            vec![spend]
        );
    }

    #[tokio::test]
    async fn an_unspent_read_drops_an_older_spend_an_acknowledgement_suppresses() {
        let outpoint = OutPoint {
            txid: txid(9),
            vout: 1,
        };
        let mut auditor = auditor_with_older_spend(outpoint);
        let spend = MonitorFinding::UtxoUnexpectedSpend {
            outpoint,
            amount: 5_000,
        };
        acknowledge_shown(&mut auditor, &spend);
        let now = auditor.rpc_pollers.sui_read_until();

        auditor.check_pool_states(&unspent_states(outpoint, 0x54), now);

        assert!(auditor.check_suspect_spends().is_empty());
        assert_eq!(
            auditor.unacknowledged("test", std::slice::from_ref(&spend)),
            vec![spend]
        );
    }

    #[tokio::test]
    async fn a_listed_spend_judged_with_no_unspent_read_suppresses_its_repeats() {
        let outpoint = OutPoint {
            txid: txid(9),
            vout: 1,
        };
        let mut auditor = auditor_with_older_spend(outpoint);
        let spend = MonitorFinding::UtxoUnexpectedSpend {
            outpoint,
            amount: 5_000,
        };
        auditor.acknowledged.insert(spend.identity().unwrap());

        assert_eq!(auditor.check_suspect_spends(), vec![spend.clone()]);
        assert!(
            auditor
                .unacknowledged("test", std::slice::from_ref(&spend))
                .is_empty()
        );
    }

    #[tokio::test]
    async fn an_older_spend_read_unspent_is_still_reported_and_the_next_one_shows() {
        let outpoint = OutPoint {
            txid: txid(9),
            vout: 1,
        };
        let mut auditor = auditor_with_older_spend(outpoint);
        let spend = MonitorFinding::UtxoUnexpectedSpend {
            outpoint,
            amount: 5_000,
        };
        auditor.acknowledged.insert(spend.identity().unwrap());
        let now = auditor.rpc_pollers.sui_read_until();

        auditor.check_pool_states(&unspent_states(outpoint, 0x54), now);

        assert!(auditor.suppression_save_due);
        assert_eq!(auditor.check_suspect_spends(), vec![spend.clone()]);
        assert_eq!(
            auditor.unacknowledged("test", std::slice::from_ref(&spend)),
            vec![spend]
        );
    }

    #[tokio::test]
    async fn a_pool_check_keeps_a_pending_inputs_spend_and_lets_its_next_spend_show() {
        let (mut auditor, outpoint, _server) = auditor_with_spent_pending_input(txid(7), vec![]);
        let spend = MonitorFinding::UtxoUnexpectedSpend {
            outpoint,
            amount: 5_000,
        };
        acknowledge_shown(&mut auditor, &spend);
        let now = auditor.rpc_pollers.sui_read_until();

        auditor.check_pool_states(&unspent_states(outpoint, 0x55), now);

        assert!(auditor.suspect_spends.contains_key(&outpoint));
        assert!(!auditor.suppresses(&spend.identity().unwrap()));
    }

    /// An auditor with a Bitcoin node that answers its requests with
    /// `bodies`, in order. Its pool holds `txid(0x51):1`, and a pool check
    /// saw it spent. A pending withdrawal with only E1 and the txid
    /// `btc_txid` lists it as an input.
    fn auditor_with_spent_pending_input(
        btc_txid: Txid,
        bodies: Vec<String>,
    ) -> (Auditor, OutPoint, JoinHandle<Vec<String>>) {
        let (rpc_url, server) = btc_rpc_answering(bodies);
        let mut cfg = Config::for_tests();
        cfg.btc.rpc_url = rpc_url;
        let mut auditor = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        // `withdrawal_tx` spends `txid(0x51):1`.
        let outpoint = OutPoint {
            txid: txid(0x51),
            vout: 1,
        };
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&approved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(txid(0x51), 1),
                    amount: 5_000,
                    script_pubkey: p2wpkh(0x55),
                    block_time: 900,
                }))
                .is_empty()
        );
        let approval = MonitorWithdrawalEvent {
            event_type: WithdrawalEventType::E1HashiApproved,
            wid: WithdrawalID::new([7; 32]),
            timestamp_secs: 1_000,
            btc_txid,
            tx: withdrawal_tx(vec![0x55; 20]),
        };
        let sm = WithdrawalStateMachine::new(approval, &cfg.timing);
        auditor.pending_withdrawals.insert(sm.wid(), sm);
        let checked_at = auditor.rpc_pollers.sui_read_until() - 1;
        auditor.suspect_spends.insert(
            outpoint,
            SuspectSpend {
                checked_at,
                amount: 5_000,
                read_unspent_since: false,
            },
        );
        (auditor, outpoint, server)
    }

    #[tokio::test]
    async fn an_input_that_two_pending_withdrawals_list_is_invalid() {
        let mut auditor = auditor_with_pool().await;
        let timing = auditor.cfg.timing.clone();
        // `withdrawal_tx` spends `txid(0x51):1`.
        let event = |event_type, wid_seed, fill| MonitorWithdrawalEvent {
            event_type,
            wid: WithdrawalID::new([wid_seed; 32]),
            timestamp_secs: 1_000,
            btc_txid: txid(fill),
            tx: withdrawal_tx(vec![0x55; 20]),
        };
        for event in [
            event(WithdrawalEventType::E1HashiApproved, 1, 1),
            event(WithdrawalEventType::E2GuardianApproved, 2, 2),
        ] {
            let sm = WithdrawalStateMachine::new(event, &timing);
            auditor.pending_withdrawals.insert(sm.wid(), sm);
        }

        let (spenders, claims) = auditor.pending_spenders();

        let outpoint = OutPoint {
            txid: txid(0x51),
            vout: 1,
        };
        assert_eq!(
            claims,
            vec![MonitorFinding::WithdrawalInvalid {
                wid: WithdrawalID::new([2; 32]),
                reason: WithdrawalInvalidReason::InputClaimed {
                    outpoint,
                    other: WithdrawalID::new([1; 32]),
                },
            }]
        );
        assert_eq!(spenders[&outpoint], (WithdrawalID::new([2; 32]), txid(2)));
    }

    #[tokio::test]
    async fn a_pending_input_that_another_transaction_spent_is_unexpected() {
        let not_found = r#"[{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":0}]"#;
        let synced = synced_btc_node_answers();
        let mut bodies = synced.clone();
        bodies.extend([SPENT.to_string(), synced[0].clone(), not_found.to_string()]);
        let (mut auditor, outpoint, server) = auditor_with_spent_pending_input(txid(7), bodies);

        assert_eq!(
            auditor.check_suspect_spends(),
            vec![MonitorFinding::UtxoUnexpectedSpend {
                outpoint,
                amount: 5_000,
            }]
        );
        server.join().unwrap();
        assert!(auditor.suspect_spends.is_empty());
    }

    #[tokio::test]
    async fn a_pending_input_that_its_withdrawal_spent_in_a_block_is_cleared() {
        // The withdrawal's transaction is one block deep, below the
        // threshold, so the machine has not found E3 yet.
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: txid(0x51),
                    vout: 1,
                },
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(4_000),
                script_pubkey: p2wpkh(0x53),
            }],
        };
        let body = format!(
            r#"[{{"result":{{"hex":"{}","blockhash":"{}","confirmations":1}},"error":null,"id":0}}]"#,
            serialize_hex(&tx),
            "11".repeat(32),
        );
        let synced = synced_btc_node_answers();
        let mut bodies = synced.clone();
        bodies.extend([SPENT.to_string(), synced[0].clone(), body]);
        let (mut auditor, _, server) = auditor_with_spent_pending_input(tx.compute_txid(), bodies);

        assert!(auditor.check_suspect_spends().is_empty());
        // Before the join: a failed lookup sends fewer requests, and the join
        // would then wait for them.
        assert!(auditor.suspect_spends.is_empty());
        server.join().unwrap();
    }

    #[tokio::test]
    async fn a_suspect_spend_waits_while_the_bitcoin_node_is_not_synced() {
        // A node that is not synced can answer "not found" for a mined
        // transaction, so the lookup must not run.
        let (mut auditor, outpoint, server) =
            auditor_with_spent_pending_input(txid(7), vec![IN_IBD.to_string()]);

        assert!(auditor.check_suspect_spends().is_empty());
        assert!(auditor.suspect_spends.contains_key(&outpoint));
        let requests = server.join().unwrap();
        assert!(requests[0].contains("getblockchaininfo"), "{requests:?}");
    }

    #[tokio::test]
    async fn an_unexpected_spend_is_reported_while_a_pending_input_waits_for_the_bitcoin_node() {
        let (mut auditor, pending_input, server) =
            auditor_with_spent_pending_input(txid(7), vec![IN_IBD.to_string()]);
        let unclaimed = OutPoint {
            txid: txid(9),
            vout: 1,
        };
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&approved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(txid(9), 1),
                    amount: 4_000,
                    script_pubkey: p2wpkh(0x54),
                    block_time: 900,
                }))
                .is_empty()
        );
        let checked_at = auditor.rpc_pollers.sui_read_until() - 1;
        auditor.suspect_spends.insert(
            unclaimed,
            SuspectSpend {
                checked_at,
                amount: 4_000,
                read_unspent_since: false,
            },
        );

        assert_eq!(
            auditor.check_suspect_spends(),
            vec![MonitorFinding::UtxoUnexpectedSpend {
                outpoint: unclaimed,
                amount: 4_000,
            }]
        );
        assert!(
            auditor
                .metrics
                .render()
                .contains(r#"kind="UtxoUnexpectedSpend""#)
        );
        assert!(auditor.suspect_spends.contains_key(&pending_input));
        assert!(!auditor.suspect_spends.contains_key(&unclaimed));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn a_suspect_spend_the_pool_took_a_withdrawal_for_is_cleared_without_a_finding() {
        let mut auditor = auditor_with_pool().await;
        let timing = auditor.cfg.timing.clone();
        let cursor = auditor.rpc_pollers.sui_read_until();
        // `withdrawal_tx` spends `txid(0x51):1`.
        let outpoint = OutPoint {
            txid: txid(0x51),
            vout: 1,
        };
        auditor.suspect_spends.insert(
            outpoint,
            SuspectSpend {
                checked_at: cursor - 1,
                amount: 5_000,
                read_unspent_since: false,
            },
        );
        // The withdrawal completed after the check: the pool took it, and
        // the auditor no longer follows it.
        let withdrawal = complete_withdrawal(7, 7, vec![outpoint], &timing);
        let pool = &mut auditor.utxo_pool;
        assert!(
            pool.add_deposit(&approved(BtcConfirmedDeposit {
                deposit_id: DepositId::new(txid(0x51), 1),
                amount: 5_000,
                script_pubkey: p2wpkh(0x55),
                block_time: 900,
            }))
            .is_empty()
        );
        assert!(
            pool.add_withdrawals(&[withdrawal.finished().unwrap()])
                .is_empty()
        );

        assert!(auditor.check_suspect_spends().is_empty());
        assert!(auditor.suspect_spends.is_empty());
    }

    #[tokio::test]
    async fn a_pool_check_that_does_not_succeed_is_stale() {
        let mut cfg = Config::for_tests();
        cfg.pool_check_interval_secs = 7_200;
        let mut auditor = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        let limit_secs = 7_200 + SOURCE_STALE_LIMIT;
        let stale = |checked_through| {
            Some(MonitorFinding::SourceStale {
                source: SOURCE_UTXO,
                checked_through,
                limit_secs,
            })
        };

        // Before the first success, the run's start counts.
        let start = auditor.started_at;
        assert_eq!(auditor.stale_pool_check(start + limit_secs), None);
        assert_eq!(
            auditor.stale_pool_check(start + limit_secs + 1),
            stale(start)
        );

        auditor.last_successful_pool_check = Some(start + 10);
        assert_eq!(auditor.stale_pool_check(start + 10 + limit_secs), None);
        assert_eq!(
            auditor.stale_pool_check(start + 10 + limit_secs + 1),
            stale(start + 10)
        );
    }

    #[tokio::test]
    async fn a_pool_check_is_due_until_one_succeeds_and_an_interval_after() {
        let mut cfg = Config::for_tests();
        cfg.pool_check_interval_secs = 7_200;
        let mut auditor = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        assert!(auditor.pool_check_due(1_000));

        auditor.last_successful_pool_check = Some(1_000);
        assert!(!auditor.pool_check_due(1_000 + 7_199));
        assert!(auditor.pool_check_due(1_000 + 7_200));
    }

    const MINED_AT_THE_TIP: &str = r#"[{"result":{"hex":"HEX","blockhash":"1111111111111111111111111111111111111111111111111111111111111111","confirmations":1},"error":null,"id":0}]"#;
    const HEADER_AT_THE_TIP: &str = r#"[{"result":{"time":900,"height":100},"error":null,"id":0}]"#;
    const HASH_AT_THE_TIP: &str = r#"[{"result":"1111111111111111111111111111111111111111111111111111111111111111","error":null,"id":0}]"#;

    fn pool_check_with_deposit(lookups: &[&str]) -> (Auditor, OutPoint, JoinHandle<Vec<String>>) {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: p2wpkh(0x54),
            }],
        };
        let mut bodies = synced_btc_node_answers();
        bodies.extend(
            lookups
                .iter()
                .map(|answer| answer.replace("HEX", &serialize_hex(&tx))),
        );
        let (rpc_url, server) = btc_rpc_answering(bodies);
        let mut cfg = Config::for_tests();
        cfg.btc.rpc_url = rpc_url;
        let mut auditor = auditor_with(&cfg, Arc::new(MonitorMetrics::new()));
        assert!(
            auditor
                .utxo_pool
                .add_deposit(&unapproved(BtcConfirmedDeposit {
                    deposit_id: DepositId::new(tx.compute_txid(), 0),
                    amount: 5_000,
                    script_pubkey: p2wpkh(0x54),
                    block_time: 900,
                }))
                .is_empty()
        );

        auditor.check_utxo_pool().unwrap();

        let outpoint = OutPoint {
            txid: tx.compute_txid(),
            vout: 0,
        };
        (auditor, outpoint, server)
    }

    #[tokio::test]
    async fn a_held_utxo_shallower_than_the_threshold_that_is_spent_is_a_suspect() {
        let spent = r#"[{"result":null,"error":null,"id":0}]"#;
        let (auditor, outpoint, server) = pool_check_with_deposit(&[
            MINED_AT_THE_TIP,
            HEADER_AT_THE_TIP,
            HASH_AT_THE_TIP,
            HEADER_AT_THE_TIP,
            spent,
        ]);

        assert!(!auditor.metrics.render().contains("BtcRpcInconsistency"));
        assert!(auditor.suspect_spends.contains_key(&outpoint));
        let requests = server.join().unwrap();
        assert!(requests[6].contains("gettxout"), "{requests:?}");
    }

    #[tokio::test]
    async fn a_held_utxo_in_a_block_shallower_than_the_threshold_has_not_vanished() {
        let unspent = r#"[{"result":{"confirmations":1},"error":null,"id":0}]"#;
        let (auditor, outpoint, server) = pool_check_with_deposit(&[
            MINED_AT_THE_TIP,
            HEADER_AT_THE_TIP,
            HASH_AT_THE_TIP,
            HEADER_AT_THE_TIP,
            unspent,
        ]);

        assert!(!auditor.metrics.render().contains("BtcRpcInconsistency"));
        assert!(!auditor.suspect_spends.contains_key(&outpoint));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn a_held_utxo_in_no_block_has_vanished() {
        let not_found = r#"[{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":0}]"#;
        let (auditor, _, _) = pool_check_with_deposit(&[not_found]);

        assert!(
            auditor.metrics.render().contains(
                r#"hashi_monitor_last_finding_timestamp_seconds{kind="BtcRpcInconsistency"}"#
            ),
            "{}",
            auditor.metrics.render()
        );
    }
}
