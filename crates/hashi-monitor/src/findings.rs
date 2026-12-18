// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The findings the monitor reports.
//!
//! Why it exists: every check in the pollers and the state machines reports
//! its result as one value of `MonitorFinding`. The auditor logs each
//! finding, and the metrics record the time of the last one.
//!
//! Assumptions:
//! - Every finding but a notice needs an operator action.
//! - Every operator must act on an essential finding. It shows a loss of
//!   Bitcoin backing, a broken protocol rule, a check or a pause that cannot
//!   run, or package code or version policy the operator has not checked.
//!   An event that comes before the event it depends on breaks a rule.
//! - A warning shows a delay or a fault that moves no Bitcoin. `AlertMode`
//!   decides if it alerts.
//! - `BtcRpcInconsistency` means a Bitcoin RPC answer contradicts one the
//!   monitor already holds. The bridge cannot cause it. The inner enum names
//!   the contradiction.
//! - `GuardianInconsistency` means a guardian log that an honest guardian
//!   cannot write. The guardian is the cause. The inner enum names the rule
//!   it breaks.

use crate::domain::BtcConfirmedDeposit;
use crate::domain::MonitorEvent;
use crate::domain::MonitorWithdrawalEvent;
use crate::domain::SuiDepositApprovedEvent;
use crate::domain::SuiDepositRequestedEvent;
use crate::domain::UtxoOrigin;
use crate::domain::WithdrawalEventType;
use crate::time::human_duration;
use crate::time::human_timestamp_delta;
use crate::time::utc_timestamp;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Txid;
use hashi_types::guardian::SessionID;
use hashi_types::guardian::WithdrawalID;
use hashi_types::guardian::time::UnixMillis;
use hashi_types::guardian::time::UnixSeconds;
use hashi_types::guardian::unix_millis_to_seconds;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt;
use sui_sdk_types::Address;

/// The findings that alert: an ERROR log line, and the finding metric. A
/// finding that does not alert is a WARN log line.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AlertMode {
    /// Every finding but a notice alerts.
    #[default]
    Strict,
    /// Only the essential findings alert.
    Essential,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    Notice,
    Warning,
    Essential,
}

impl Tier {
    pub fn alerts_in(self, mode: AlertMode) -> bool {
        match mode {
            AlertMode::Strict => self != Self::Notice,
            AlertMode::Essential => self == Self::Essential,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct FindingIdentity {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub subject: String,
}

impl fmt::Display for FindingIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{kind: {}", self.kind)?;
        if let Some(reason) = &self.reason {
            write!(f, ", reason: {reason}")?;
        }
        write!(f, ", subject: {:?}}}", self.subject)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub enum EventRelation {
    Predecessor,
    Successor,
}

/// How a withdrawal event broke its deadline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventTiming {
    /// The event came after the deadline.
    Late { event: MonitorWithdrawalEvent },
    /// The event did not come by `cursor`, the position of its source.
    Missing { cursor: UnixSeconds },
}

/// Why the monitor cannot trust a withdrawal's transaction or events.
// Findings are rare, so the large variant does not cost much.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WithdrawalInvalidReason {
    /// A single event's txid differs from the txid of the transaction that
    /// its own inputs and outputs build.
    TxidMismatch {
        event: MonitorWithdrawalEvent,
        computed: Txid,
    },
    /// The inputs and outputs of a single event do not build a transaction.
    Unbuildable {
        event: MonitorWithdrawalEvent,
        error: String,
    },
    /// A new event disagrees with an event the monitor holds.
    EventsDiffer {
        kind: EventDiff,
        held: MonitorWithdrawalEvent,
        new: MonitorWithdrawalEvent,
    },
    /// The withdrawal lists `outpoint` as an input, and the pending
    /// withdrawal `other` lists it too. Move locks an input to one
    /// withdrawal, so one of the two has no Hashi approval.
    InputClaimed {
        outpoint: OutPoint,
        other: WithdrawalID,
    },
}

/// What a new withdrawal event disagrees on. The monitor checks in this order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventDiff {
    /// The new event names another txid.
    Txid,
    /// The full event differs from a held event of the same type.
    Full,
    /// The events name the same txid but disagree on what it does not
    /// cover, such as which outputs are change.
    Tx,
}

/// Why two events of one deposit request disagree.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DepositMismatchReason {
    /// E2 and E3: the Bitcoin payment and the approval differ in amount or
    /// script.
    PaymentDiffers {
        sui: SuiDepositApprovedEvent,
        btc: BtcConfirmedDeposit,
    },
    /// E1 and E3: the approval differs from its request. Move copies the
    /// request, so Move has a fault or the Sui answer is wrong.
    ApprovalDiffers {
        request: SuiDepositRequestedEvent,
        approval: SuiDepositApprovedEvent,
    },
    /// E1 and E1: a request came again with other contents.
    RequestDiffers {
        held: SuiDepositRequestedEvent,
        new: SuiDepositRequestedEvent,
    },
}

/// Why an approved deposit counts as unbacked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DepositUnbackedReason {
    /// The monitor's node or the reference source shows the output spent
    /// before the mint.
    Spent,
    /// Neither source showed an output that pays the approval in time. See
    /// `approval_checks`.
    Unverified,
    /// The monitor's node alone does not find an output that pays the
    /// approval. A node that peers withhold blocks from gives this, so it does
    /// not autopause.
    NotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PauseKeyUnusableReason {
    Unreadable,
    Underfunded {
        address: Address,
        address_balance: u64,
        coin_balance: u64,
        required: u64,
    },
}

/// Findings emitted by the monitor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MonitorFinding {
    // ========================================================================
    // Withdrawals
    // E1: `WithdrawalPickedForProcessing`, the Hashi approval on Sui.
    // E2: `WithdrawalLogMessage`, the guardian's log of its signature.
    // E3: `BtcConfirmation`, the Bitcoin confirmation.
    // ========================================================================
    /// The monitor saw the successor of `event_type`, but `event_type` is
    /// missing or more than its skew late. The monitor looks up E3 from E1,
    /// so a Bitcoin spend with no guardian log gives a missing E2.
    WithdrawalUnapproved {
        wid: WithdrawalID,
        event_type: WithdrawalEventType,
        deadline: UnixSeconds,
        timing: EventTiming,
    },
    /// The monitor saw the predecessor of `event_type`, but `event_type` is
    /// missing or more than its delay late.
    WithdrawalStuck {
        wid: WithdrawalID,
        event_type: WithdrawalEventType,
        deadline: UnixSeconds,
        timing: EventTiming,
    },
    /// The withdrawal's transaction or events contradict each other. See
    /// `WithdrawalInvalidReason`.
    WithdrawalInvalid {
        wid: WithdrawalID,
        reason: WithdrawalInvalidReason,
    },

    // ========================================================================
    // Deposits
    // E1: `SuiDepositRequestedEvent`, the request on Sui.
    // E2: `BtcConfirmedDeposit`, the Bitcoin payment.
    // E3: `SuiDepositApprovedEvent`, the Hashi approval on Sui.
    // ========================================================================
    /// E3 without E2: Hashi approved a deposit, but its outpoint holds no
    /// unspent Bitcoin output. See `DepositUnbackedReason`.
    DepositUnbacked {
        sui: SuiDepositApprovedEvent,
        reason: DepositUnbackedReason,
    },
    /// Two events of one deposit request disagree. See
    /// `DepositMismatchReason`.
    DepositMismatch {
        request_id: Address,
        reason: DepositMismatchReason,
    },
    /// E3 and E2 found, but the E2 block is later than E3 plus the skew.
    ///
    /// Hashi approved a deposit whose block is later than `deadline`, the
    /// approval plus the skew. The skew covers a block that a miner dates
    /// ahead, so Hashi approved before Bitcoin confirmed the payment.
    DepositLate {
        sui: SuiDepositApprovedEvent,
        deadline: UnixSeconds,
        block_time: UnixSeconds,
    },
    /// At least `MIN_STALLED_DEPOSITS` deposits that look valid are unapproved
    /// `deposit_approval_overdue` after their latest request and E2, and no
    /// deposit was approved since. A sanction also leaves one such deposit
    /// unapproved, so a single one is not a finding.
    DepositApprovalStalled {
        outpoints: Vec<OutPoint>,
        last_approval: Option<UnixSeconds>,
    },

    // ========================================================================
    // UTXO pool and hBTC supply
    // ========================================================================
    /// A UTXO in the monitor's UTXO pool was spent on Bitcoin, and no Hashi
    /// withdrawal confirmed on Bitcoin spent it.
    UtxoUnexpectedSpend {
        outpoint: OutPoint,
        amount: u64,
    },
    /// A confirmed Hashi withdrawal spent a UTXO that is not in Move's pool,
    /// by the monitor's account. `held` is `None` if the pool never held it.
    /// The monitor missed an event, or Move has a fault.
    UtxoOutsideMovePoolSpent {
        outpoint: OutPoint,
        txid: Txid,
        held: Option<UtxoOrigin>,
    },
    /// A deposit and a withdrawal's change claim one outpoint. Move refuses a
    /// request for held change, so an insider or a Move fault is the cause.
    UtxoOriginConflict {
        outpoint: OutPoint,
        held: UtxoOrigin,
        new: UtxoOrigin,
    },
    /// A UTXO in Move's pool has sat unspent on Bitcoin past the warn age.
    /// The committee can spend a UTXO alone 60 days after it confirms.
    UtxoTooOld {
        outpoint: OutPoint,
        age_secs: u64,
        threshold_secs: u64,
    },
    /// Sui's hBTC supply has exceeded the value of the UTXO pool since
    /// `since`, for longer than the grace. Bitcoin does not back every hBTC.
    HbtcSupplyExceedsPool {
        hbtc_supply: u64,
        pool_value: u64,
        since: UnixSeconds,
    },

    // ========================================================================
    // Sources and the monitor
    // Bitcoin answers, guardian logs, and the monitor's own progress.
    // ========================================================================
    /// A Bitcoin RPC answer contradicts one the monitor already holds. See
    /// `BtcRpcInconsistency`.
    BtcRpcInconsistency(BtcRpcInconsistency),
    /// The guardian's logs break a rule that an honest guardian keeps. See
    /// `GuardianInconsistency`.
    GuardianInconsistency(GuardianInconsistency),
    /// The time the guardian signed into a log differs from the time S3
    /// recorded the object by more than `MAX_EXPECTED_LOG_CLOCK_SKEW`.
    GuardianClockSkew {
        session_id: SessionID,
        object_key: String,
        /// The guardian's signed time.
        logged_at_ms: UnixMillis,
        /// S3's `LastModified` time.
        stored_at_ms: UnixMillis,
    },
    /// A source was last checked longer ago than its limit. Its events go
    /// unchecked until it catches up.
    SourceStale {
        source: &'static str,
        checked_through: UnixSeconds,
        limit_secs: u64,
    },
    /// No snapshot save has succeeded for longer than the limit. A restart
    /// repeats the work done since the last save.
    SnapshotStale {
        last_saved: UnixSeconds,
        limit_secs: u64,
    },
    /// A pause key can't pay for every pause step it may sign, so a pause
    /// can't count on it.
    PauseKeyUnusable {
        validator: Address,
        reason: PauseKeyUnusableReason,
    },
    AcknowledgementFileUnreadable {
        path: String,
        error: String,
    },
    UnknownType {
        type_name: String,
        used_as: UnknownTypeUse,
    },
    UpgradeProposed {
        proposal_id: Address,
        digest: Option<String>,
        exclusive: Option<bool>,
    },
    VersionChangeProposed {
        proposal_id: Address,
        change: VersionChange,
        version: Option<u64>,
    },
    VersionDisabled {
        proposal_id: Address,
        version: u64,
    },
    UpgradeUnlisted {
        version: u64,
        package: Address,
        digest: String,
        exclusive: bool,
    },
    UpgradeWithoutProposal {
        version: u64,
        package: Address,
    },
    VersionEnabled {
        proposal_id: Address,
        version: u64,
    },
    VersionNotRebuilt {
        version: u64,
    },
    VersionChangeUnexplained {
        previous_hashi_version: u64,
        hashi_version: u64,
        upgrade_cap: Option<(u64, Address)>,
        enabled_versions: BTreeSet<u64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersionChange {
    Enable,
    Disable,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum UnknownTypeUse {
    Event,
    ProposalEvent,
    ProposalType,
    Parameter,
}

impl UnknownTypeUse {
    pub fn ignorable(self) -> bool {
        matches!(self, Self::Event | Self::Parameter)
    }
}

impl MonitorFinding {
    /// The finding for a withdrawal event that broke its deadline. A late
    /// or missing `Predecessor` is `WithdrawalUnapproved`, else
    /// `WithdrawalStuck`.
    pub fn withdrawal_timing(
        wid: WithdrawalID,
        event_type: WithdrawalEventType,
        relation: EventRelation,
        deadline: UnixSeconds,
        timing: EventTiming,
    ) -> Self {
        match relation {
            EventRelation::Predecessor => Self::WithdrawalUnapproved {
                wid,
                event_type,
                deadline,
                timing,
            },
            EventRelation::Successor => Self::WithdrawalStuck {
                wid,
                event_type,
                deadline,
                timing,
            },
        }
    }

    pub fn tier(&self) -> Tier {
        match self {
            // No hBTC was minted. Users wait for it.
            Self::DepositApprovalStalled { .. } => Tier::Warning,
            // A bad guardian clock or a slow S3 write. The checks still run.
            Self::GuardianClockSkew { .. } => Tier::Warning,
            // A user waits for Bitcoin. A spend with no guardian log is a
            // `WithdrawalUnapproved`, and a theft of an input is a `UtxoUnexpectedSpend`.
            Self::WithdrawalStuck { .. } => Tier::Warning,
            Self::AcknowledgementFileUnreadable { .. } => Tier::Warning,
            Self::UpgradeProposed { .. }
            | Self::VersionChangeProposed { .. }
            | Self::VersionDisabled { .. } => Tier::Notice,
            Self::WithdrawalUnapproved { .. }
            | Self::WithdrawalInvalid { .. }
            | Self::DepositUnbacked { .. }
            | Self::DepositMismatch { .. }
            | Self::DepositLate { .. }
            | Self::BtcRpcInconsistency(_)
            | Self::UtxoTooOld { .. }
            | Self::UtxoUnexpectedSpend { .. }
            | Self::UtxoOutsideMovePoolSpent { .. }
            | Self::UtxoOriginConflict { .. }
            | Self::HbtcSupplyExceedsPool { .. }
            | Self::SourceStale { .. }
            | Self::SnapshotStale { .. }
            | Self::PauseKeyUnusable { .. }
            | Self::UnknownType { .. }
            | Self::UpgradeUnlisted { .. }
            | Self::UpgradeWithoutProposal { .. }
            | Self::VersionEnabled { .. }
            | Self::VersionNotRebuilt { .. }
            | Self::VersionChangeUnexplained { .. }
            | Self::GuardianInconsistency(_) => Tier::Essential,
        }
    }

    /// Whether the finding alerts in `mode`.
    pub fn alerts_in(&self, mode: AlertMode) -> bool {
        self.tier().alerts_in(mode)
    }

    /// Whether the finding pauses Hashi when autopause is armed.
    pub fn autopauses(&self) -> bool {
        match self {
            Self::DepositUnbacked {
                reason: DepositUnbackedReason::Spent | DepositUnbackedReason::Unverified,
                ..
            }
            | Self::DepositMismatch {
                reason: DepositMismatchReason::PaymentDiffers { .. },
                ..
            }
            | Self::WithdrawalUnapproved { .. }
            | Self::UtxoUnexpectedSpend { .. } => true,
            Self::DepositUnbacked {
                reason: DepositUnbackedReason::NotFound,
                ..
            }
            | Self::DepositMismatch {
                reason:
                    DepositMismatchReason::ApprovalDiffers { .. }
                    | DepositMismatchReason::RequestDiffers { .. },
                ..
            }
            | Self::WithdrawalStuck { .. }
            | Self::WithdrawalInvalid { .. }
            | Self::DepositLate { .. }
            | Self::DepositApprovalStalled { .. }
            | Self::BtcRpcInconsistency(_)
            | Self::UtxoTooOld { .. }
            | Self::UtxoOutsideMovePoolSpent { .. }
            | Self::UtxoOriginConflict { .. }
            | Self::HbtcSupplyExceedsPool { .. }
            | Self::SourceStale { .. }
            | Self::SnapshotStale { .. }
            | Self::PauseKeyUnusable { .. }
            | Self::GuardianClockSkew { .. }
            | Self::GuardianInconsistency(_)
            | Self::AcknowledgementFileUnreadable { .. }
            | Self::UnknownType { .. }
            | Self::UpgradeProposed { .. }
            | Self::VersionChangeProposed { .. }
            | Self::VersionDisabled { .. }
            | Self::UpgradeUnlisted { .. }
            | Self::UpgradeWithoutProposal { .. }
            | Self::VersionEnabled { .. }
            | Self::VersionNotRebuilt { .. }
            | Self::VersionChangeUnexplained { .. } => false,
        }
    }

    /// The variant name. Alerting labels each finding with it.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::WithdrawalUnapproved { .. } => "WithdrawalUnapproved",
            Self::WithdrawalStuck { .. } => "WithdrawalStuck",
            Self::WithdrawalInvalid { .. } => "WithdrawalInvalid",
            Self::DepositUnbacked { .. } => "DepositUnbacked",
            Self::DepositLate { .. } => "DepositLate",
            Self::DepositMismatch { .. } => "DepositMismatch",
            Self::DepositApprovalStalled { .. } => "DepositApprovalStalled",
            Self::BtcRpcInconsistency(_) => "BtcRpcInconsistency",
            Self::UtxoTooOld { .. } => "UtxoTooOld",
            Self::UtxoUnexpectedSpend { .. } => "UtxoUnexpectedSpend",
            Self::UtxoOutsideMovePoolSpent { .. } => "UtxoOutsideMovePoolSpent",
            Self::UtxoOriginConflict { .. } => "UtxoOriginConflict",
            Self::HbtcSupplyExceedsPool { .. } => "HbtcSupplyExceedsPool",
            Self::SourceStale { .. } => "SourceStale",
            Self::SnapshotStale { .. } => "SnapshotStale",
            Self::PauseKeyUnusable { .. } => "PauseKeyUnusable",
            Self::GuardianClockSkew { .. } => "GuardianClockSkew",
            Self::GuardianInconsistency(_) => "GuardianInconsistency",
            Self::AcknowledgementFileUnreadable { .. } => "AcknowledgementFileUnreadable",
            Self::UnknownType { .. } => "UnknownType",
            Self::UpgradeProposed { .. } => "UpgradeProposed",
            Self::VersionChangeProposed { .. } => "VersionChangeProposed",
            Self::VersionDisabled { .. } => "VersionDisabled",
            Self::UpgradeUnlisted { .. } => "UpgradeUnlisted",
            Self::UpgradeWithoutProposal { .. } => "UpgradeWithoutProposal",
            Self::VersionEnabled { .. } => "VersionEnabled",
            Self::VersionNotRebuilt { .. } => "VersionNotRebuilt",
            Self::VersionChangeUnexplained { .. } => "VersionChangeUnexplained",
        }
    }

    pub fn identity(&self) -> Option<FindingIdentity> {
        let (reason, subject) = match self {
            Self::UtxoUnexpectedSpend { outpoint, .. } => (None, outpoint.to_string()),
            Self::BtcRpcInconsistency(BtcRpcInconsistency::UtxoVanished { outpoint, .. }) => {
                (Some("UtxoVanished"), outpoint.to_string())
            }
            Self::UpgradeWithoutProposal { version, .. } | Self::VersionNotRebuilt { version } => {
                (None, version.to_string())
            }
            Self::VersionEnabled {
                proposal_id,
                version,
            } => (None, format!("{proposal_id}:{version}")),
            Self::VersionChangeUnexplained { hashi_version, .. } => {
                (None, hashi_version.to_string())
            }
            Self::WithdrawalUnapproved { .. }
            | Self::WithdrawalStuck { .. }
            | Self::WithdrawalInvalid { .. }
            | Self::DepositUnbacked { .. }
            | Self::DepositMismatch { .. }
            | Self::DepositLate { .. }
            | Self::DepositApprovalStalled { .. }
            | Self::BtcRpcInconsistency(BtcRpcInconsistency::UtxoMismatch { .. })
            | Self::UtxoTooOld { .. }
            | Self::UtxoOutsideMovePoolSpent { .. }
            | Self::UtxoOriginConflict { .. }
            | Self::HbtcSupplyExceedsPool { .. }
            | Self::SourceStale { .. }
            | Self::SnapshotStale { .. }
            | Self::PauseKeyUnusable { .. }
            | Self::GuardianClockSkew { .. }
            | Self::GuardianInconsistency(_)
            | Self::AcknowledgementFileUnreadable { .. }
            | Self::UnknownType { .. }
            | Self::UpgradeProposed { .. }
            | Self::VersionChangeProposed { .. }
            | Self::VersionDisabled { .. }
            | Self::UpgradeUnlisted { .. } => return None,
        };
        Some(FindingIdentity {
            kind: self.kind().to_string(),
            reason: reason.map(str::to_string),
            subject,
        })
    }
}

/// A Bitcoin RPC answer that contradicts one the monitor already holds. A
/// chain cannot produce it, so it is a lying node, a reorg, or a monitor
/// bug. The bridge is not the cause, and an engineer has to look.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BtcRpcInconsistency {
    /// Bitcoin confirmed an outpoint the monitor's UTXO pool knows with a
    /// second amount or script. An output has one of each.
    UtxoMismatch {
        outpoint: OutPoint,
        held_amount: u64,
        seen_amount: u64,
        held_script: ScriptBuf,
        seen_script: ScriptBuf,
    },
    /// A UTXO the monitor's UTXO pool holds does not exist on Bitcoin at the
    /// pool check. Bitcoin confirmed it once.
    UtxoVanished {
        outpoint: OutPoint,
        first_seen: UnixSeconds,
    },
}

/// A guardian log that an honest guardian cannot write. The guardian is
/// the cause, and an engineer has to look.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuardianInconsistency {
    /// Two withdrawal logs have the same seq. The guardian's limiter takes
    /// each seq once, so two guardian sessions signed from one limiter state.
    SeqDuplicate { seq: u64, object_key: String },
    /// No withdrawal log has `seq` by `expect_by`, but a later seq has one.
    /// The guardian signed a withdrawal without a log, or a log was lost.
    SeqGap { seq: u64, expect_by: UnixSeconds },
    /// A withdrawal log skips more than a few seqs: its seq is far above
    /// `next_seq`, the seq that the monitor expects next.
    SeqJump {
        next_seq: u64,
        seq: u64,
        object_key: String,
    },
    /// The monitor cannot read an output address in the withdrawal log at
    /// `object_key`.
    WithdrawalLogUnreadable {
        object_key: String,
        wid: WithdrawalID,
        error: String,
    },
}

impl fmt::Display for GuardianInconsistency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SeqDuplicate { seq, object_key } => {
                write!(f, "SeqDuplicate(seq={seq}, key={object_key})")
            }
            Self::SeqGap { seq, expect_by } => write!(
                f,
                "SeqGap(seq={seq}, expect_by={})",
                utc_timestamp(*expect_by)
            ),
            Self::SeqJump {
                next_seq,
                seq,
                object_key,
            } => write!(
                f,
                "SeqJump(next_seq={next_seq}, seq={seq}, key={object_key})"
            ),
            Self::WithdrawalLogUnreadable {
                object_key,
                wid,
                error,
            } => write!(
                f,
                "WithdrawalLogUnreadable(key={object_key}, wid={wid}, error={error})"
            ),
        }
    }
}

impl fmt::Display for BtcRpcInconsistency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UtxoMismatch {
                outpoint,
                held_amount,
                seen_amount,
                held_script,
                seen_script,
            } => write!(
                f,
                "UtxoMismatch(outpoint={outpoint}, held_amount={held_amount}, seen_amount={seen_amount}, held_script={held_script:x}, seen_script={seen_script:x})"
            ),
            Self::UtxoVanished {
                outpoint,
                first_seen,
            } => write!(
                f,
                "UtxoVanished(outpoint={outpoint}, first_seen={})",
                utc_timestamp(*first_seen),
            ),
        }
    }
}

impl EventTiming {
    /// The timing for a log line, against the `deadline` it broke.
    fn describe(&self, deadline: UnixSeconds) -> String {
        match self {
            Self::Late { event } => format!(
                "late_by={}, event={}",
                human_duration(event.timestamp_secs.saturating_sub(deadline)),
                MonitorEvent::Withdrawal(event.clone()),
            ),
            Self::Missing { cursor } => {
                format!("missing, checked_through={}", utc_timestamp(*cursor))
            }
        }
    }
}

impl fmt::Display for WithdrawalInvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TxidMismatch { event, computed } => write!(
                f,
                "TxidMismatch(event={}, event_tx={{{}}}, computed={computed})",
                MonitorEvent::Withdrawal(event.clone()),
                event.tx,
            ),
            Self::Unbuildable { event, error } => write!(
                f,
                "Unbuildable(event={}, event_tx={{{}}}, error={error})",
                MonitorEvent::Withdrawal(event.clone()),
                event.tx,
            ),
            Self::EventsDiffer { kind, held, new } => write!(
                f,
                "EventsDiffer(kind={kind:?}, held={}, held_tx={{{}}}, new={}, new_tx={{{}}})",
                MonitorEvent::Withdrawal(held.clone()),
                held.tx,
                MonitorEvent::Withdrawal(new.clone()),
                new.tx,
            ),
            Self::InputClaimed { outpoint, other } => {
                write!(f, "InputClaimed(outpoint={outpoint}, other_wid={other})")
            }
        }
    }
}

impl fmt::Display for DepositMismatchReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PaymentDiffers { sui, btc } => write!(
                f,
                "PaymentDiffers(deposit_id={}, hashi_amount={}, btc_amount={}, hashi_script={:x}, btc_script={:x})",
                sui.deposit_id, sui.amount, btc.amount, sui.script_pubkey, btc.script_pubkey,
            ),
            Self::ApprovalDiffers { request, approval } => write!(
                f,
                "ApprovalDiffers(request={}, approval={})",
                MonitorEvent::DepositRequested(request.clone()),
                MonitorEvent::DepositApproved(approval.clone()),
            ),
            Self::RequestDiffers { held, new } => write!(
                f,
                "RequestDiffers(held={}, new={})",
                MonitorEvent::DepositRequested(held.clone()),
                MonitorEvent::DepositRequested(new.clone()),
            ),
        }
    }
}

impl fmt::Display for MonitorFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WithdrawalUnapproved {
                wid,
                event_type,
                deadline,
                timing,
            } => write!(
                f,
                "WithdrawalUnapproved(wid={wid}, event_type={event_type:?}, deadline={}, {})",
                utc_timestamp(*deadline),
                timing.describe(*deadline),
            ),
            Self::WithdrawalStuck {
                wid,
                event_type,
                deadline,
                timing,
            } => write!(
                f,
                "WithdrawalStuck(wid={wid}, event_type={event_type:?}, deadline={}, {})",
                utc_timestamp(*deadline),
                timing.describe(*deadline),
            ),
            Self::WithdrawalInvalid { wid, reason } => {
                write!(f, "WithdrawalInvalid(wid={wid}, {reason})")
            }
            Self::DepositUnbacked { sui, reason } => write!(
                f,
                "DepositUnbacked({reason:?}, {})",
                MonitorEvent::DepositApproved(sui.clone()),
            ),
            Self::DepositLate {
                sui,
                deadline,
                block_time,
            } => write!(
                f,
                "DepositLate({}, deadline={}, block_time={})",
                MonitorEvent::DepositApproved(sui.clone()),
                utc_timestamp(*deadline),
                utc_timestamp(*block_time),
            ),
            Self::DepositMismatch { request_id, reason } => {
                write!(f, "DepositMismatch(request_id={request_id}, {reason})")
            }
            Self::DepositApprovalStalled {
                outpoints,
                last_approval,
            } => {
                let outpoints = outpoints.iter().map(ToString::to_string);
                write!(
                    f,
                    "DepositApprovalStalled(outpoints=[{}], last_approval=",
                    outpoints.collect::<Vec<_>>().join(", "),
                )?;
                match last_approval {
                    Some(time) => write!(f, "{})", utc_timestamp(*time)),
                    None => write!(f, "none)"),
                }
            }
            Self::BtcRpcInconsistency(inconsistency) => {
                write!(f, "BtcRpcInconsistency({inconsistency})")
            }
            Self::UtxoTooOld {
                outpoint,
                age_secs,
                threshold_secs,
            } => write!(
                f,
                "UtxoTooOld(outpoint={outpoint}, age={}, threshold={})",
                human_duration(*age_secs),
                human_duration(*threshold_secs),
            ),
            Self::UtxoUnexpectedSpend { outpoint, amount } => write!(
                f,
                "UtxoUnexpectedSpend(outpoint={outpoint}, amount={amount})"
            ),
            Self::UtxoOutsideMovePoolSpent {
                outpoint,
                txid,
                held,
            } => write!(
                f,
                "UtxoOutsideMovePoolSpent(outpoint={outpoint}, txid={txid}, held={held:?})"
            ),
            Self::UtxoOriginConflict {
                outpoint,
                held,
                new,
            } => write!(
                f,
                "UtxoOriginConflict(outpoint={outpoint}, held={held:?}, new={new:?})"
            ),
            Self::HbtcSupplyExceedsPool {
                hbtc_supply,
                pool_value,
                since,
            } => write!(
                f,
                "HbtcSupplyExceedsPool(hbtc_supply={hbtc_supply}, pool_value={pool_value}, excess={}, since={})",
                hbtc_supply.saturating_sub(*pool_value),
                utc_timestamp(*since),
            ),
            Self::SourceStale {
                source,
                checked_through,
                limit_secs,
            } => write!(
                f,
                "SourceStale(source={source}, checked_through={}, limit={})",
                utc_timestamp(*checked_through),
                human_duration(*limit_secs),
            ),
            Self::SnapshotStale {
                last_saved,
                limit_secs,
            } => write!(
                f,
                "SnapshotStale(last_saved={}, limit={})",
                utc_timestamp(*last_saved),
                human_duration(*limit_secs),
            ),
            Self::PauseKeyUnusable {
                validator,
                reason: PauseKeyUnusableReason::Unreadable,
            } => write!(f, "PauseKeyUnusable(Unreadable, validator={validator})"),
            Self::PauseKeyUnusable {
                validator,
                reason:
                    PauseKeyUnusableReason::Underfunded {
                        address,
                        address_balance,
                        coin_balance,
                        required,
                    },
            } => write!(
                f,
                "PauseKeyUnusable(Underfunded, validator={validator}, address={address}, address_balance_mist={address_balance}, required_mist={required}, coin_balance_mist={coin_balance})"
            ),
            Self::GuardianClockSkew {
                session_id,
                object_key,
                logged_at_ms,
                stored_at_ms,
            } => {
                let logged_at = unix_millis_to_seconds(*logged_at_ms);
                let stored_at = unix_millis_to_seconds(*stored_at_ms);
                let skew_ms = i128::from(*stored_at_ms) - i128::from(*logged_at_ms);
                write!(
                    f,
                    "GuardianClockSkew(session_id={session_id}, key={object_key}, guardian_time={}, s3_time={}, s3_minus_guardian={} ({skew_ms}ms))",
                    utc_timestamp(logged_at),
                    utc_timestamp(stored_at),
                    human_timestamp_delta(stored_at, logged_at),
                )
            }
            Self::GuardianInconsistency(inconsistency) => {
                write!(f, "GuardianInconsistency({inconsistency})")
            }
            Self::AcknowledgementFileUnreadable { path, error } => {
                write!(
                    f,
                    "AcknowledgementFileUnreadable(path={path}, error={error})"
                )
            }
            Self::UnknownType { type_name, used_as } => {
                write!(f, "UnknownType(type={type_name}, used_as={used_as:?})")
            }
            Self::UpgradeProposed {
                proposal_id,
                digest,
                exclusive,
            } => write!(
                f,
                "UpgradeProposed(proposal={proposal_id}, digest={}, exclusive={})",
                digest.as_deref().unwrap_or("unread"),
                exclusive.map_or("unread".to_string(), |exclusive| exclusive.to_string())
            ),
            Self::VersionChangeProposed {
                proposal_id,
                change,
                version,
            } => write!(
                f,
                "VersionChangeProposed(proposal={proposal_id}, change={change:?}, version={})",
                version.map_or("unread".to_string(), |version| version.to_string())
            ),
            Self::VersionDisabled {
                proposal_id,
                version,
            } => write!(
                f,
                "VersionDisabled(proposal={proposal_id}, version={version})"
            ),
            Self::UpgradeUnlisted {
                version,
                package,
                digest,
                exclusive,
            } => write!(
                f,
                "UpgradeUnlisted(version={version}, package={package}, digest={digest}, exclusive={exclusive})"
            ),
            Self::UpgradeWithoutProposal { version, package } => {
                write!(
                    f,
                    "UpgradeWithoutProposal(version={version}, package={package})"
                )
            }
            Self::VersionEnabled {
                proposal_id,
                version,
            } => write!(
                f,
                "VersionEnabled(proposal={proposal_id}, version={version})"
            ),
            Self::VersionNotRebuilt { version } => {
                write!(f, "VersionNotRebuilt(version={version})")
            }
            Self::VersionChangeUnexplained {
                previous_hashi_version,
                hashi_version,
                upgrade_cap,
                enabled_versions,
            } => write!(
                f,
                "VersionChangeUnexplained(previous_hashi_version={previous_hashi_version}, hashi_version={hashi_version}, upgrade_cap={}, enabled_versions={enabled_versions:?})",
                upgrade_cap.map_or("none".to_string(), |(version, package)| format!(
                    "{version}:{package}"
                ))
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_notice_never_alerts_and_a_warning_alerts_only_in_strict_mode() {
        let alerts =
            |tier: Tier| [AlertMode::Strict, AlertMode::Essential].map(|mode| tier.alerts_in(mode));
        assert_eq!(alerts(Tier::Notice), [false, false]);
        assert_eq!(alerts(Tier::Warning), [true, false]);
        assert_eq!(alerts(Tier::Essential), [true, true]);
    }
}
