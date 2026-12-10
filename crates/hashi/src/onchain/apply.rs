// Copyright (c) Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Structural apply of one transaction's changed objects into the
//! mirror.
//!
//! The unit of work is a [`TxView`]: the full post-state of every
//! object a Hashi-touching transaction wrote, plus the ids it deleted.
//! [`apply_transaction`] routes each object by ownership (see
//! [`super::route`]) and updates the matching `types::Hashi` map, so
//! the mirror no longer depends on events — a Move mutation with no
//! `event::emit` still arrives here as an object write.
//!
//! Side effects that used to ride the event path (limiter advance,
//! notifications) are returned as [`Effect`]s derived from state
//! transitions; the caller owns acting on them.

use std::collections::HashMap;

use anyhow::Context;
use sui_rpc::proto::proto_to_timestamp_ms;
use sui_rpc::proto::sui::rpc::v2 as proto;
use sui_rpc::proto::sui::rpc::v2::changed_object::OutputObjectState;
use sui_sdk_types::Address;
use sui_sdk_types::Object;
use sui_sdk_types::Owner;
use sui_sdk_types::TypeTag;

use hashi_types::move_types;
use hashi_types::move_types::MoveType;
use hashi_types::move_types::is_dof_wrapper;
use hashi_types::move_types::is_dynamic_field;

use super::route::ObjectIndex;
use super::route::RoutingTable;
use super::route::Slot;
use super::route::TrackedKind;
use super::types;
use super::versioned_decode;

/// One successful transaction's object changes, decoded from the gRPC
/// payload into `sui_sdk_types` values.
#[derive(Debug)]
pub(super) struct TxView {
    pub checkpoint: u64,
    /// Zero-based position within the checkpoint. Together with
    /// `checkpoint` this is the transaction's total order on the chain;
    /// the watcher ratchets over `(checkpoint, transaction_index)` so a
    /// transaction delivered by both replay and the live stream applies
    /// exactly once.
    pub transaction_index: u64,
    /// The transaction's checkpoint timestamp; drives the limiter
    /// advance and the withdrawal duration metrics.
    pub timestamp_ms: u64,
    pub changes: Vec<TxChange>,
    /// Changed objects whose `output_state` was missing, unrecognized,
    /// or introduced by a newer proto than this build knows. The mirror
    /// cannot know what happened to them; apply surfaces each through
    /// the unrouted tripwire rather than dropping it silently.
    pub unknown_states: Vec<(Address, &'static str)>,
}

impl TxView {
    /// The transaction's position in the chain's total order.
    pub(super) fn position(&self) -> (u64, u64) {
        (self.checkpoint, self.transaction_index)
    }
}

#[derive(Debug)]
pub(super) enum TxChange {
    /// A created or mutated object, at its post-transaction state.
    Written(Box<Object>),
    /// The object no longer exists after this transaction (deleted or
    /// wrapped). Ids are never reused on Sui, so removal needs no
    /// version guard: within each ordered source a write for this id
    /// always precedes its deletion, and re-applying an overlap replays
    /// the write and the deletion in order.
    Deleted { id: Address },
}

/// Objects keyed by (id, version), BCS-decoded from a proto
/// `ObjectSet`. The set carries both input and output versions of the
/// same id, so the version is part of the key; each changed object is
/// paired with its output version.
type ObjectPool = HashMap<(Address, u64), Object>;

/// Decode a transaction's proto `ObjectSet` into an [`ObjectPool`].
/// Requires the `bcs` field in the read mask.
fn decode_object_pool(set: Option<&proto::ObjectSet>) -> anyhow::Result<ObjectPool> {
    let mut objects = ObjectPool::new();
    let Some(set) = set else {
        return Ok(objects);
    };
    for obj in &set.objects {
        let Some(bytes) = obj.bcs.as_ref().and_then(|b| b.value.as_ref()) else {
            continue;
        };
        let object: Object =
            bcs::from_bytes(bytes).context("failed to BCS-decode an object from an object set")?;
        objects.insert((object.object_id(), object.version()), object);
    }
    Ok(objects)
}

impl TxView {
    /// Decode a proto `ExecutedTransaction` (as delivered by the
    /// filtered transaction stream) into a `TxView`, sourcing
    /// post-state objects from its per-transaction object set. Returns
    /// `Ok(None)` for transactions that did not execute successfully —
    /// their object changes are gas-only and carry no Hashi state.
    pub(super) fn from_proto(tx: &proto::ExecutedTransaction) -> anyhow::Result<Option<Self>> {
        let effects = tx
            .effects
            .as_ref()
            .context("ExecutedTransaction is missing effects")?;
        // Check success before decoding the object set: a failed
        // transaction's changes are gas-only and discarded, so its
        // objects are neither worth decoding nor worth failing on.
        if !effects
            .status
            .as_ref()
            .context("TransactionEffects is missing status")?
            .success()
        {
            return Ok(None);
        }
        let mut pool = decode_object_pool(tx.objects.as_ref())?;

        let mut changes = Vec::new();
        let mut unknown_states = Vec::new();
        for changed in &effects.changed_objects {
            let id: Address = changed
                .object_id
                .as_deref()
                .context("ChangedObject is missing object_id")?
                .parse()
                .context("invalid ChangedObject object_id")?;
            let state = changed
                .output_state
                .and_then(|s| OutputObjectState::try_from(s).ok())
                .unwrap_or(OutputObjectState::Unknown);
            match state {
                OutputObjectState::ObjectWrite => {
                    let version = changed
                        .output_version
                        .context("written ChangedObject is missing output_version")?;
                    let object = pool.remove(&(id, version)).with_context(|| {
                        let mut available: Vec<String> = pool
                            .keys()
                            .map(|(id, version)| format!("{id}@v{version}"))
                            .collect();
                        available.sort();
                        available.truncate(8);
                        format!(
                            "object {id} v{version} not in the object set ({} present: \
                             [{}]) — the read mask needs objects.objects.bcs",
                            pool.len(),
                            available.join(", ")
                        )
                    })?;
                    changes.push(TxChange::Written(Box::new(object)));
                }
                OutputObjectState::DoesNotExist => changes.push(TxChange::Deleted { id }),
                // Package objects are not mirrored (the upgrade effect
                // derives from the root's `UpgradeCap` change), so don't
                // demand one from the object set — failing here would
                // kill the stream on every upgrade if a server ever
                // omitted the package object.
                OutputObjectState::PackageWrite => {}
                // Accumulator writes carry no object contents and no
                // Hashi state.
                OutputObjectState::AccumulatorWrite => {}
                // Missing, unrecognized, or newer-than-this-build
                // states: the one place a change could slip through
                // undecoded, so it feeds the tripwire instead.
                state => unknown_states.push((id, state.as_str_name())),
            }
        }

        // The bare prost accessors default missing fields to zero; a
        // zeroed position would fall below the delivery ratchet and the
        // transaction would be dropped silently, and a zeroed timestamp
        // would corrupt the limiter window. Fail the frame instead —
        // the watcher reconnects and replays.
        Ok(Some(Self {
            checkpoint: tx
                .checkpoint_opt()
                .context("ExecutedTransaction is missing checkpoint")?,
            transaction_index: tx
                .transaction_index_opt()
                .context("ExecutedTransaction is missing transaction_index")?,
            timestamp_ms: proto_to_timestamp_ms(
                tx.timestamp
                    .context("ExecutedTransaction is missing timestamp")?,
            )
            .context("invalid ExecutedTransaction timestamp")?,
            changes,
            unknown_states,
        }))
    }
}

/// A side effect derived from a state transition during apply. The
/// caller (the watcher) owns notifications, the limiter, and metrics.
#[derive(Debug)]
pub(super) enum Effect {
    /// A member's `MemberInfo` entry was written.
    ValidatorInfoUpdated(Address),
    /// The root's `pending_epoch_change` became set for this epoch.
    ReconfigStarted(u64),
    /// The root's `pending_epoch_change` for this epoch was cleared without
    /// activating: the reconfiguration was aborted.
    ReconfigAborted(u64),
    /// The root's `UpgradeCap` now points at a new package id. The
    /// cap's counter starts at 1 on publish and increments in lockstep
    /// with the package chain, so `version` is the new package's
    /// version. Apply extends the version map itself (under the same
    /// state guard); this effect is the caller's signal to log.
    PackageUpgraded { package: Address, version: u64 },
    /// An active deposit request was created or updated.
    DepositRequestUpserted {
        request_id: Address,
        outpoint: bitcoin::OutPoint,
    },
    /// A deposit request left the active queue.
    DepositRequestRemoved(Address),
    /// A withdrawal transaction transitioned to fully signed in this
    /// transaction (2-of-2 witness complete). Drives the local limiter
    /// and the pick-to-sign metric.
    WithdrawalTxnFullySigned(Box<types::WithdrawalTransaction>),
    /// A withdrawal transaction's `confirmed_timestamp_ms` went from
    /// `None` to `Some` in this transaction: the v2 in-place confirm,
    /// which leaves the txn in the in-flight bag until a later archival
    /// GC moves it out. Drives the sign-to-confirm and total duration
    /// metrics in the deferred-archival world (under v1 bytecode the
    /// confirm moves the txn instead, so this never fires there).
    WithdrawalTxnConfirmed(Box<types::WithdrawalTransaction>),
    /// A withdrawal transaction left the in-flight bag (confirmed and
    /// moved to the historical record, or deleted).
    WithdrawalTxnRemoved(Box<types::WithdrawalTransaction>),
}

#[derive(Debug, Default)]
pub(super) struct ApplyOutcome {
    pub effects: Vec<Effect>,
    /// Objects owned by a UID we don't recognize, or carrying a type no
    /// handler decodes. Every entry is a potential mirror gap; the
    /// caller surfaces them as the lossless-coverage tripwire.
    pub unrouted: Vec<(Address, String)>,
    pub untracked_tob_writes: u64,
    pub tob_nonce_fields: Vec<(Address, move_types::TobKey)>,
}

/// Apply one successful transaction's changes to the mirror.
///
/// Order matters within a transaction: the root and `BitcoinState` are
/// applied first (they carry the container UIDs), then DOF wrappers
/// (they extend the routing table), then remaining writes (committee
/// handoffs last, because their certificate references a committee that
/// may be written in the same transaction), then deletions, which route
/// through the object index rather than the routing table so no
/// pre-deletion contents are needed.
pub(super) fn apply_transaction(
    hashi: &mut types::Hashi,
    packages: &mut move_types::PackageVersions,
    routing: &mut RoutingTable,
    index: &mut ObjectIndex,
    tx: &TxView,
) -> ApplyOutcome {
    let mut out = ApplyOutcome::default();

    for (id, state) in &tx.unknown_states {
        out.unrouted.push((*id, format!("output_state {state}")));
    }

    let live_before = types::LiveEpochs::of(&hashi.committees);
    // Pass 1: the Hashi root and the BitcoinState dynamic field.
    for change in &tx.changes {
        let TxChange::Written(obj) = change else {
            continue;
        };
        if obj.object_id() == routing.hashi_id() {
            apply_root(hashi, packages, routing, index, obj, &mut out);
        } else if obj.object_id() == routing.bitcoin_state_field_id() {
            apply_bitcoin_state(routing, index, obj, &mut out);
        }
    }
    if types::LiveEpochs::of(&hashi.committees) != live_before {
        evict_dead_tob_epochs(hashi, routing, index);
    }

    // Pass 2: DOF wrappers, so values created in the same transaction
    // can resolve their container.
    for change in &tx.changes {
        let TxChange::Written(obj) = change else {
            continue;
        };
        let Some(struct_) = obj.as_struct() else {
            continue;
        };
        if is_dof_wrapper(struct_.object_type()) {
            apply_wrapper(routing, index, obj, &mut out);
        }
    }

    // Pass 3: all other writes, in two rounds. Writes that register an
    // interior container go first (a tob entry or per-user request bag
    // is rewritten in the same transaction that touches its children,
    // because the child mutation bumps the embedded container's size),
    // so those children route as known-ignored instead of unrouted.
    // Committee handoffs are deferred past both rounds.
    for change in &tx.changes {
        if let TxChange::Written(obj) = change
            && let Some(field) = tob_bucket_field(packages, routing, obj)
            && field.value.seal.is_some()
        {
            hashi.tob.mirror_mut().fold_seal(&field.name);
        }
    }
    let mut handoffs: Vec<&Object> = Vec::new();
    let mut deferred: Vec<&Object> = Vec::new();
    for change in &tx.changes {
        let TxChange::Written(obj) = change else {
            continue;
        };
        let id = obj.object_id();
        if id == routing.hashi_id() || id == routing.bitcoin_state_field_id() {
            continue;
        }
        let Some(struct_) = obj.as_struct() else {
            // Package writes: the upgrade effect is derived from the
            // root's UpgradeCap change, not the package object.
            continue;
        };
        if is_dof_wrapper(struct_.object_type()) {
            continue;
        }
        if is_committee_handoff(struct_.object_type()) {
            handoffs.push(obj);
            continue;
        }
        let registers_interior = matches!(obj.owner(), Owner::Object(parent)
        if matches!(
            routing.resolve_owner(parent),
            Some(Slot::Tob | Slot::UserRequests)
        ));
        if registers_interior {
            apply_write(hashi, packages, routing, index, obj, &mut out);
        } else {
            deferred.push(obj);
        }
    }
    for obj in deferred {
        apply_write(hashi, packages, routing, index, obj, &mut out);
    }

    // Pass 4: committee handoffs, after any same-transaction committee.
    for obj in handoffs {
        apply_write(hashi, packages, routing, index, obj, &mut out);
    }

    // Pass 5: deletions, routed by what the mirror knows the id to be.
    for change in &tx.changes {
        let TxChange::Deleted { id } = change else {
            continue;
        };
        let Some(entry) = index.remove(id) else {
            continue;
        };
        retire(hashi, routing, id, &entry.kind, &mut out.effects);
    }

    out
}

/// True when the struct tag is a `Field<CommitteeHandoffKey, CommitteeHandoff>`.
fn is_committee_handoff(tag: &sui_sdk_types::StructTag) -> bool {
    move_types::is_field_with_value(tag, "committee_set", "CommitteeHandoff")
}

fn apply_root(
    hashi: &mut types::Hashi,
    packages: &mut move_types::PackageVersions,
    routing: &mut RoutingTable,
    index: &mut ObjectIndex,
    obj: &Object,
    out: &mut ApplyOutcome,
) {
    let id = obj.object_id();
    if index.is_stale_write(&id, obj.version()) {
        return;
    }
    let Some(struct_) = obj.as_struct() else {
        return;
    };
    let root: move_types::Hashi = match bcs::from_bytes(struct_.contents()) {
        Ok(root) => root,
        Err(e) => {
            tracing::error!("failed to decode the Hashi root object: {e}");
            return;
        }
    };
    routing.set_root_containers(&root);

    let move_types::Hashi {
        id: _,
        committees,
        config,
        epoch_config,
        versioning,
        treasury: _,
        proposals: _,
        tob: _,
        num_consumed_presigs,
    } = root;

    let new_config = super::convert_move_config(config, versioning);
    if let (Some(old), Some(new)) = (&hashi.config.upgrade_cap, &new_config.upgrade_cap)
        && old.package != new.package
    {
        out.effects.push(Effect::PackageUpgraded {
            package: new.package,
            version: new.version,
        });
    }
    // The cap always points at the latest package version; record it
    // before pass 3 so objects of a just-upgraded package route (or
    // trip the mirror-gap tripwire) within the same transaction.
    if let Some(cap) = &new_config.upgrade_cap {
        packages.insert(cap.version, cap.package);
    }
    hashi.config = new_config;
    hashi.epoch_config = epoch_config;
    hashi.num_consumed_presigs = num_consumed_presigs;

    let old_pending = hashi.committees.pending_epoch_change();
    let new_pending = committees.pending_epoch_change.as_ref().map(|p| p.epoch);
    if let Some(epoch) = new_pending
        && old_pending != new_pending
    {
        out.effects.push(Effect::ReconfigStarted(epoch));
    }
    // Pending cleared without activating. `end_reconfig` advances the epoch,
    // or, for the genesis DKG on a fresh network where the epoch stays 0,
    // sets the MPC key; an unchanged epoch and key mean `abort_reconfig`.
    if let Some(epoch) = old_pending
        && new_pending.is_none()
        && committees.epoch == hashi.committees.epoch()
        && committees.mpc_public_key.as_slice() == hashi.committees.mpc_public_key()
    {
        out.effects.push(Effect::ReconfigAborted(epoch));
    }
    hashi
        .committees
        .set_epoch(committees.epoch)
        .set_pending_epoch_change(new_pending)
        .set_mpc_public_key(committees.mpc_public_key);

    index.record(id, obj.version(), TrackedKind::HashiRoot);
}

fn apply_bitcoin_state(
    routing: &mut RoutingTable,
    index: &mut ObjectIndex,
    obj: &Object,
    _out: &mut ApplyOutcome,
) {
    let id = obj.object_id();
    if index.is_stale_write(&id, obj.version()) {
        return;
    }
    let Some(struct_) = obj.as_struct() else {
        return;
    };
    let field: move_types::Field<move_types::BitcoinStateKey, move_types::BitcoinState> =
        match bcs::from_bytes(struct_.contents()) {
            Ok(field) => field,
            Err(e) => {
                tracing::error!("failed to decode the BitcoinState dynamic field: {e}");
                return;
            }
        };
    routing.set_bitcoin_state_containers(&field.value);
    index.record(id, obj.version(), TrackedKind::BitcoinStateField);
}

fn apply_wrapper(
    routing: &mut RoutingTable,
    index: &mut ObjectIndex,
    obj: &Object,
    out: &mut ApplyOutcome,
) {
    let id = obj.object_id();
    let Owner::Object(container) = obj.owner() else {
        out.unrouted
            .push((id, "DOF wrapper not object-owned".into()));
        return;
    };
    // Our container set is closed and known a priori (root and
    // BitcoinState inner UIDs), so a wrapper under an unknown container
    // belongs to some foreign object a root-touching transaction also
    // mutated. Don't register or track it.
    if routing.slot_of_container(container).is_none() {
        tracing::debug!(wrapper = %id, container = %container,
            "ignoring a DOF wrapper under a foreign container");
        return;
    }
    // Registration is idempotent, so it runs even for stale replayed
    // writes — the mapping must exist for value routing regardless.
    routing.register_wrapper(id, *container);
    if index.is_stale_write(&id, obj.version()) {
        return;
    }
    index.record(
        id,
        obj.version(),
        TrackedKind::DofWrapper {
            container: *container,
        },
    );
}

fn apply_write(
    hashi: &mut types::Hashi,
    packages: &move_types::PackageVersions,
    routing: &mut RoutingTable,
    index: &mut ObjectIndex,
    obj: &Object,
    out: &mut ApplyOutcome,
) {
    let id = obj.object_id();
    let Some(struct_) = obj.as_struct() else {
        return;
    };
    let slot = match obj.owner() {
        // Address-owned objects (gas coins, user funds) are not part
        // of the mirrored state.
        Owner::Address(_) => return,
        // Immutable objects (packages) carry no mirrored state either.
        Owner::Immutable => return,
        Owner::Object(parent) => match routing.resolve_owner(parent) {
            Some(slot) => Some(slot),
            // A value whose wrapper isn't in this transaction and isn't
            // registered: fall back to what the mirror already knows
            // the id to be.
            None => index.get(&id).and_then(|e| slot_for_kind(&e.kind)),
        },
        // The only hashi shared object is the root, handled in pass 1;
        // other shared objects a root-touching transaction mutates
        // (e.g. the system CoinRegistry) are foreign state.
        _ => {
            tracing::debug!(object = %id, "ignoring a foreign shared object");
            return;
        }
    };
    let Some(slot) = slot else {
        // An unroutable object is a mirror gap only when it carries a
        // hashi-package type (from any published version — the boot
        // scrape seeds the full history, and upgrades extend it);
        // foreign objects under foreign owners are expected companions
        // of root-touching transactions.
        if packages.contains(struct_.object_type().address()) {
            out.unrouted.push((id, struct_.object_type().to_string()));
        } else {
            tracing::debug!(object = %id, r#type = %struct_.object_type(),
                "ignoring a foreign object-owned write");
        }
        return;
    };

    if index.is_stale_write(&id, obj.version()) {
        return;
    }

    let tag = struct_.object_type();
    let contents = struct_.contents();
    let new_kind = match slot {
        Slot::Members => decode::<move_types::Field<Address, move_types::MemberInfo>>(
            contents, &id,
        )
        .map(|field| {
            let info = super::convert_move_member_info(field.value);
            let validator = info.validator_address;
            hashi.committees.update_validator(info);
            out.effects.push(Effect::ValidatorInfoUpdated(validator));
            TrackedKind::Member(validator)
        }),
        Slot::Committees => {
            // The committees bag is heterogeneous: per-epoch committees
            // and committee handoffs, distinguished by value type.
            if is_committee_handoff(tag) {
                decode::<
                    move_types::Field<
                        move_types::CommitteeHandoffKey,
                        move_types::CommitteeHandoff,
                    >,
                >(contents, &id)
                .and_then(|field| {
                    let from_epoch = field.name.epoch;
                    apply_committee_handoff(hashi, from_epoch, field.value)
                        .then_some(TrackedKind::CommitteeHandoff(from_epoch))
                })
            } else if move_types::is_field_with_value(tag, "committee", "Committee") {
                decode::<move_types::Field<u64, move_types::Committee>>(contents, &id).map(
                    |field| {
                        let epoch = field.name;
                        hashi
                            .committees
                            .insert_onchain_committee(epoch, field.value);
                        TrackedKind::Committee(epoch)
                    },
                )
            } else {
                None
            }
        }
        Slot::UtxoRecords => decode::<move_types::Field<types::UtxoId, move_types::UtxoRecord>>(
            contents, &id,
        )
        .map(|field| {
            let utxo_id = field.value.utxo.id;
            hashi
                .bitcoin_mut()
                .utxo_pool
                .utxo_records
                .insert(utxo_id, field.value);
            TrackedKind::UtxoRecord(utxo_id)
        }),
        Slot::SpentUtxos => {
            // A tombstone is created once and never rewritten, moved,
            // or deleted, so there is no version to guard a replay
            // with and nothing for a deletion to retire: recording it
            // would only make the index grow with the bag, the very
            // growth the mirror stopped tracking the bag to avoid.
            return;
        }
        Slot::DepositRequests => {
            decode::<move_types::DepositRequest>(contents, &id).map(|request| {
                let request_id = request.id;
                out.effects.push(Effect::DepositRequestUpserted {
                    request_id,
                    outpoint: request.utxo.id.into(),
                });
                hashi
                    .bitcoin_mut()
                    .deposit_queue
                    .requests
                    .insert(request_id, request);
                TrackedKind::DepositRequest(request_id)
            })
        }
        Slot::WithdrawalRequests => {
            decode::<move_types::WithdrawalRequest>(contents, &id).map(|request| {
                let request_id = request.id;
                hashi
                    .bitcoin_mut()
                    .withdrawal_queue
                    .requests
                    .insert(request_id, request);
                TrackedKind::WithdrawalRequest(request_id)
            })
        }
        Slot::WithdrawalTxns => {
            decode::<move_types::WithdrawalTransaction>(contents, &id).map(|txn| {
                let txn_id = txn.id;
                let withdrawal_queue = &mut hashi.bitcoin_mut().withdrawal_queue;
                let old = withdrawal_queue.withdrawal_txns.get(&txn_id);
                let was_fully_signed = old.is_some_and(|t| t.is_fully_signed());
                let was_confirmed = old.is_some_and(|t| t.confirmed_timestamp_ms.is_some());
                if !was_fully_signed && txn.is_fully_signed() {
                    out.effects
                        .push(Effect::WithdrawalTxnFullySigned(Box::new(txn.clone())));
                }
                if !was_confirmed && txn.is_confirmed() {
                    out.effects
                        .push(Effect::WithdrawalTxnConfirmed(Box::new(txn.clone())));
                }
                withdrawal_queue.withdrawal_txns.insert(txn_id, txn);
                TrackedKind::WithdrawalTxn(txn_id)
            })
        }
        Slot::Treasury => {
            let type_tag = TypeTag::Struct(Box::new(tag.clone()));
            if let Some(cap) = types::TreasuryCap::try_from_contents(&type_tag, contents) {
                let coin_type = cap.coin_type.clone();
                hashi.treasury.treasury_caps.insert(coin_type.clone(), cap);
                Some(TrackedKind::TreasuryCap(coin_type))
            } else if let Some(cap) = types::MetadataCap::try_from_contents(&type_tag, contents) {
                let coin_type = cap.coin_type.clone();
                hashi.treasury.metadata_caps.insert(coin_type.clone(), cap);
                Some(TrackedKind::MetadataCap(coin_type))
            } else {
                None
            }
        }
        Slot::ProposalsActive | Slot::ProposalsExecuted => {
            let type_tag = TypeTag::Struct(Box::new(tag.clone()));
            super::decode_proposal(&type_tag, contents).map(|proposal| {
                let executed = slot == Slot::ProposalsExecuted;
                let proposal_id = proposal.id;
                let bucket = if executed {
                    &mut hashi.proposals.executed
                } else {
                    &mut hashi.proposals.active
                };
                bucket.insert(proposal_id, proposal);
                TrackedKind::Proposal {
                    executed,
                    id: proposal_id,
                }
            })
        }
        Slot::Tob => {
            // A bucket Field is rewritten on every submission (the
            // embedded LinkedTable's head/tail/size live in it); the
            // nodes themselves arrive as TobCerts writes. The Field's
            // value-side type must be the bucket type this binary
            // decodes; any other falls through to the unrouted
            // tripwire rather than misdecoding.
            match known_tob_bucket(packages, tag).and_then(|()| {
                decode::<move_types::Field<move_types::TobKey, move_types::EpochCertsV1>>(
                    contents, &id,
                )
            }) {
                None => None,
                Some(field) => {
                    let live = types::LiveEpochs::of(&hashi.committees);
                    let window = types::tob_window(&hashi.config);
                    let mirror = hashi.tob.mirror_mut();
                    // An untracked bucket leaves no routing and no index
                    // entry, so its nodes fall to the foreign path.
                    if !mirror.tracks(&field.name, live, window) {
                        out.untracked_tob_writes += 1;
                        return;
                    }
                    if field.name.protocol_type == move_types::ProtocolType::NonceGeneration {
                        out.tob_nonce_fields.push((id, field.name));
                    }
                    Some(upsert_tob_bucket(mirror, routing, field))
                }
            }
        }
        Slot::TobCerts => {
            // The owner is the bucket's LinkedTable UID; a node write is
            // a new dealer submission, or a neighbor's prev/next link
            // update from a same-transaction insertion.
            let parent = match obj.owner() {
                Owner::Object(parent) => *parent,
                _ => return,
            };
            routing.tob_key_of_table(&parent).and_then(|key| {
                decode_tob_node(packages, tag, contents, &id).map(|(dealer, node)| {
                    if let Some(bucket) = hashi.tob.mirror_mut().buckets.get_mut(&key) {
                        bucket.nodes.insert(dealer, node);
                    }
                    TrackedKind::TobCert { key, dealer }
                })
            })
        }
        Slot::UserRequests => {
            // Same shape: each per-user value is a Bag with its own UID.
            decode::<move_types::Field<Address, move_types::Bag>>(contents, &id).map(|field| {
                routing.register_interior(field.value.id, Slot::UserRequestBag);
                TrackedKind::Ignored
            })
        }
        Slot::DepositProcessed
        | Slot::WithdrawalProcessed
        | Slot::ConfirmedTxns
        | Slot::TlsPublicKeys
        | Slot::UserRequestBag => Some(TrackedKind::Ignored),
    };

    let Some(new_kind) = new_kind else {
        out.unrouted.push((id, struct_.object_type().to_string()));
        return;
    };

    // A write whose meaning changed is a move between containers (e.g.
    // a proposal executing, a withdrawal txn confirming): retire the
    // old mirror entry before the new one takes over.
    if let Some(old) = index.get(&id)
        && old.kind != new_kind
    {
        let old_kind = old.kind.clone();
        retire(hashi, routing, &id, &old_kind, &mut out.effects);
    }

    index.record(id, obj.version(), new_kind);
}

pub(super) fn upsert_tob_bucket(
    mirror: &mut types::TobMirror,
    routing: &mut RoutingTable,
    field: move_types::Field<move_types::TobKey, move_types::EpochCertsV1>,
) -> TrackedKind {
    let key = field.name;
    let certs_id = field.value.certs.id;
    routing.register_interior(certs_id, Slot::TobCerts);
    routing.register_tob_table(certs_id, key);
    let bucket = mirror
        .buckets
        .entry(key)
        .or_insert_with(|| types::TobBucket {
            certs_id,
            head: None,
            size: 0,
            nodes: std::collections::BTreeMap::new(),
            seal: None,
        });
    bucket.certs_id = certs_id;
    bucket.head = field.value.certs.head;
    bucket.size = field.value.certs.size;
    bucket.seal = field.value.seal;
    TrackedKind::TobBucket(key)
}

fn tob_bucket_field(
    packages: &move_types::PackageVersions,
    routing: &RoutingTable,
    obj: &Object,
) -> Option<move_types::Field<move_types::TobKey, move_types::EpochCertsV1>> {
    let Owner::Object(parent) = obj.owner() else {
        return None;
    };
    let struct_ = obj.as_struct()?;
    (routing.slot_of_container(parent) == Some(Slot::Tob))
        .then(|| known_tob_bucket(packages, struct_.object_type()))
        .flatten()?;
    bcs::from_bytes(struct_.contents()).ok()
}

fn evict_dead_tob_epochs(
    hashi: &mut types::Hashi,
    routing: &mut RoutingTable,
    index: &mut ObjectIndex,
) {
    let live = types::LiveEpochs::of(&hashi.committees);
    let dead = |key: &move_types::TobKey| {
        matches!(key.protocol_type, move_types::ProtocolType::NonceGeneration)
            && !live.contains(key.epoch)
    };
    let mirror = hashi.tob.mirror_mut();
    mirror.buckets.retain(|key, bucket| {
        if dead(key) {
            routing.remove_tob_table(&bucket.certs_id);
            routing.remove_interior(&bucket.certs_id);
        }
        !dead(key)
    });
    mirror.frontier.retain(|epoch, _| live.contains(*epoch));
    mirror.marked.retain(|key| !dead(key));
    index.retain(|kind| {
        !matches!(kind, TrackedKind::TobBucket(key) | TrackedKind::TobCert { key, .. } if dead(key))
    });
}

/// Insert a committee handoff, converting through the raw Move
/// committee its certificate signs. Returns false when the referenced
/// committee is unknown (the mirror can't validate the cert shape).
///
/// The committee embedded in the stored transition is the verbatim
/// on-chain one: Move's `submit_committee_handoff` verified this cert
/// over a `CommitteeTransitionRequest` rebuilt from the stored
/// committee, so those are the only bytes the cert matches (see
/// `CommitteeSet::raw_committees`).
fn apply_committee_handoff(
    hashi: &mut types::Hashi,
    from_epoch: u64,
    handoff: move_types::CommitteeHandoff,
) -> bool {
    let Some(raw) = hashi.committees.raw_committee(handoff.next_epoch).cloned() else {
        tracing::error!(
            from_epoch,
            next_epoch = handoff.next_epoch,
            "committee handoff references a committee the mirror doesn't hold"
        );
        return false;
    };
    match super::convert_move_committee_handoff(handoff, raw) {
        Ok(signed) => {
            hashi
                .committees
                .committee_handoffs_mut()
                .insert(from_epoch, signed);
            true
        }
        Err(e) => {
            tracing::error!(from_epoch, "invalid committee handoff: {e}");
            false
        }
    }
}

/// Remove whatever the mirror holds for a retired object id. Used both
/// for deletions and for cross-container moves.
fn retire(
    hashi: &mut types::Hashi,
    routing: &mut RoutingTable,
    id: &Address,
    kind: &TrackedKind,
    effects: &mut Vec<Effect>,
) {
    match kind {
        TrackedKind::HashiRoot | TrackedKind::BitcoinStateField => {
            tracing::error!(?kind, "refusing to retire a root object");
        }
        TrackedKind::DofWrapper { .. } => {
            routing.remove_wrapper(id);
        }
        TrackedKind::Member(validator) => {
            hashi.committees.remove_validator(validator);
        }
        TrackedKind::Committee(epoch) => {
            hashi.committees.remove_committee(*epoch);
        }
        TrackedKind::CommitteeHandoff(epoch) => {
            hashi.committees.committee_handoffs_mut().remove(epoch);
        }
        TrackedKind::UtxoRecord(utxo_id) => {
            hashi.bitcoin_mut().utxo_pool.utxo_records.remove(utxo_id);
        }
        TrackedKind::DepositRequest(id) => {
            hashi.bitcoin_mut().deposit_queue.requests.remove(id);
            effects.push(Effect::DepositRequestRemoved(*id));
        }
        TrackedKind::WithdrawalRequest(id) => {
            hashi.bitcoin_mut().withdrawal_queue.requests.remove(id);
        }
        TrackedKind::WithdrawalTxn(id) => {
            if let Some(txn) = hashi
                .bitcoin_mut()
                .withdrawal_queue
                .withdrawal_txns
                .remove(id)
            {
                effects.push(Effect::WithdrawalTxnRemoved(Box::new(txn)));
            }
        }
        TrackedKind::TreasuryCap(coin_type) => {
            hashi.treasury.treasury_caps.remove(coin_type);
        }
        TrackedKind::MetadataCap(coin_type) => {
            hashi.treasury.metadata_caps.remove(coin_type);
        }
        TrackedKind::Proposal { executed, id } => {
            let bucket = if *executed {
                &mut hashi.proposals.executed
            } else {
                &mut hashi.proposals.active
            };
            bucket.remove(id);
        }
        TrackedKind::TobBucket(key) => {
            // A destroyed bucket takes its LinkedTable's routing entries
            // with it; the node deletions in the same transaction then
            // resolve through the index alone.
            if let Some(bucket) = hashi.tob.mirror_mut().buckets.remove(key) {
                routing.remove_tob_table(&bucket.certs_id);
                routing.remove_interior(&bucket.certs_id);
            }
        }
        TrackedKind::TobCert { key, dealer } => {
            // The bucket may already be retired if its deletion was
            // processed first within the same transaction.
            if let Some(bucket) = hashi.tob.mirror_mut().buckets.get_mut(key) {
                bucket.nodes.remove(dealer);
            }
        }
        TrackedKind::Ignored => {}
    }
}

/// Slot equivalent of an already-tracked kind, used to route value-only
/// mutations whose wrapper is neither in the transaction nor registered.
fn slot_for_kind(kind: &TrackedKind) -> Option<Slot> {
    match kind {
        TrackedKind::HashiRoot
        | TrackedKind::BitcoinStateField
        | TrackedKind::DofWrapper { .. } => None,
        TrackedKind::Member(_) => Some(Slot::Members),
        TrackedKind::Committee(_) | TrackedKind::CommitteeHandoff(_) => Some(Slot::Committees),
        TrackedKind::UtxoRecord(_) => Some(Slot::UtxoRecords),
        TrackedKind::DepositRequest(_) => Some(Slot::DepositRequests),
        TrackedKind::WithdrawalRequest(_) => Some(Slot::WithdrawalRequests),
        TrackedKind::WithdrawalTxn(_) => Some(Slot::WithdrawalTxns),
        TrackedKind::TreasuryCap(_) | TrackedKind::MetadataCap(_) => Some(Slot::Treasury),
        TrackedKind::Proposal { executed, .. } => Some(if *executed {
            Slot::ProposalsExecuted
        } else {
            Slot::ProposalsActive
        }),
        TrackedKind::TobBucket(_) => Some(Slot::Tob),
        TrackedKind::TobCert { .. } => Some(Slot::TobCerts),
        TrackedKind::Ignored => None,
    }
}

/// Decode a routed object's contents. On failure, log and return
/// `None`; the caller records the object as unrouted (the tripwire).
fn decode<T: serde::de::DeserializeOwned>(contents: &[u8], id: &Address) -> Option<T> {
    match bcs::from_bytes(contents) {
        Ok(value) => Some(value),
        Err(e) => {
            tracing::error!("failed to BCS-decode routed object {id}: {e}");
            None
        }
    }
}

/// The value-side type parameter of a `0x2::dynamic_field::Field<K, V>`
/// struct tag.
fn dynamic_field_value_tag(tag: &sui_sdk_types::StructTag) -> Option<&sui_sdk_types::StructTag> {
    if !is_dynamic_field(tag) {
        return None;
    }
    match tag.type_params().get(1) {
        Some(TypeTag::Struct(value)) => Some(value),
        _ => None,
    }
}

/// Whether a TOB bucket write carries the bucket type this binary
/// decodes, identified from the Field's value-side type. `None` (any
/// other type) surfaces the write as unrouted: loud, never a misdecode.
pub(super) fn known_tob_bucket(
    packages: &move_types::PackageVersions,
    tag: &sui_sdk_types::StructTag,
) -> Option<()> {
    let value = dynamic_field_value_tag(tag)?;
    versioned_decode::ensure_tob_cert_bucket(packages, value).ok()
}

/// Decode a TOB dealer submission node. The value side of a
/// linked-table entry is `0x2::linked_table::Node<address, V>`, and `V`
/// must be the submission type this binary decodes. `None` surfaces the
/// write as unrouted.
fn decode_tob_node(
    packages: &move_types::PackageVersions,
    tag: &sui_sdk_types::StructTag,
    contents: &[u8],
    id: &Address,
) -> Option<(
    Address,
    move_types::LinkedTableNode<Address, move_types::DealerSubmissionV1>,
)> {
    let node_tag = dynamic_field_value_tag(tag)?;
    if node_tag.address() != &Address::TWO
        || node_tag.module() != "linked_table"
        || node_tag.name() != "Node"
    {
        return None;
    }
    let submission_tag = match node_tag.type_params().get(1) {
        Some(TypeTag::Struct(value)) => value,
        _ => return None,
    };
    if !move_types::DealerSubmissionV1::matches(packages, submission_tag) {
        return None;
    }
    decode::<
        move_types::Field<
            Address,
            move_types::LinkedTableNode<Address, move_types::DealerSubmissionV1>,
        >,
    >(contents, id)
    .map(|field| (field.name, field.value))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeMap;
    use std::collections::BTreeSet;

    use hashi_types::bitcoin_txid::BitcoinTxid;
    use sui_sdk_types::Digest;
    use sui_sdk_types::Identifier;
    use sui_sdk_types::MoveStruct;
    use sui_sdk_types::ObjectData;
    use sui_sdk_types::StructTag;

    fn addr(byte: u8) -> Address {
        Address::from_bytes([byte; 32]).unwrap()
    }

    const PACKAGE: u8 = 0xAA;

    fn hashi_id() -> Address {
        addr(0x01)
    }
    fn bs_field_id() -> Address {
        addr(0x02)
    }
    fn members_id() -> Address {
        addr(0x11)
    }
    fn committees_id() -> Address {
        addr(0x12)
    }
    fn treasury_id() -> Address {
        addr(0x13)
    }
    fn active_id() -> Address {
        addr(0x14)
    }
    fn executed_id() -> Address {
        addr(0x15)
    }
    fn tob_id() -> Address {
        addr(0x16)
    }
    fn tls_public_keys_id() -> Address {
        addr(0x17)
    }
    fn dep_requests_id() -> Address {
        addr(0x21)
    }
    fn dep_processed_id() -> Address {
        addr(0x22)
    }
    fn wdr_requests_id() -> Address {
        addr(0x23)
    }
    fn wdr_processed_id() -> Address {
        addr(0x24)
    }
    fn withdrawal_txns_id() -> Address {
        addr(0x25)
    }
    fn confirmed_txns_id() -> Address {
        addr(0x26)
    }
    fn utxo_records_id() -> Address {
        addr(0x27)
    }
    fn spent_utxos_id() -> Address {
        addr(0x28)
    }
    fn user_requests_id() -> Address {
        addr(0x29)
    }

    fn tag(package: Address, module: &str, name: &str, params: Vec<TypeTag>) -> StructTag {
        StructTag::new(
            package,
            Identifier::new(module).unwrap(),
            Identifier::new(name).unwrap(),
            params,
        )
    }

    fn field_tag(name_type: TypeTag, value_type: TypeTag) -> StructTag {
        tag(
            Address::TWO,
            "dynamic_field",
            "Field",
            vec![name_type, value_type],
        )
    }

    fn hashi_struct(module: &str, name: &str, params: Vec<TypeTag>) -> TypeTag {
        TypeTag::Struct(Box::new(tag(addr(PACKAGE), module, name, params)))
    }

    fn wrapper_tag() -> StructTag {
        let wrapper_name = TypeTag::Struct(Box::new(tag(
            Address::TWO,
            "dynamic_object_field",
            "Wrapper",
            vec![TypeTag::Address],
        )));
        field_tag(wrapper_name, TypeTag::Address)
    }

    fn obj(tag: StructTag, version: u64, owner: Owner, contents: Vec<u8>) -> Object {
        let move_struct = MoveStruct::new(tag, true, version, contents).unwrap();
        Object::new(ObjectData::Struct(move_struct), owner, Digest::ZERO, 0)
    }

    fn tx(changes: Vec<TxChange>) -> TxView {
        TxView {
            checkpoint: 1,
            transaction_index: 0,
            timestamp_ms: 1_000,
            changes,
            unknown_states: Vec::new(),
        }
    }

    fn written(object: Object) -> TxChange {
        TxChange::Written(Box::new(object))
    }

    /// Mirror state plus routing/index, pre-seeded with the container
    /// UIDs and package history the way a bootstrap scrape would.
    struct Fixture {
        hashi: types::Hashi,
        packages: move_types::PackageVersions,
        routing: RoutingTable,
        index: ObjectIndex,
    }

    impl Fixture {
        fn new() -> Self {
            let mut routing = RoutingTable::new(hashi_id(), bs_field_id());
            routing.set_root_containers(&move_root(0, None, None));
            routing.set_bitcoin_state_containers(&move_bitcoin_state());
            let packages = move_types::PackageVersions::new(BTreeMap::from([(1, addr(PACKAGE))]));

            let hashi = types::Hashi {
                id: hashi_id(),
                committees: types::CommitteeSet::new(members_id(), committees_id()),
                config: types::Config {
                    config: BTreeMap::new(),
                    enabled_versions: BTreeSet::new(),
                    upgrade_cap: None,
                },
                epoch_config: move_types::Config::default(),
                treasury: types::Treasury {
                    id: treasury_id(),
                    treasury_caps: BTreeMap::new(),
                    metadata_caps: BTreeMap::new(),
                },
                bitcoin: Some(types::BitcoinCollections {
                    deposit_queue: types::DepositRequestQueue {
                        id: dep_requests_id(),
                        requests: BTreeMap::new(),
                        processed_id: dep_processed_id(),
                    },
                    withdrawal_queue: types::WithdrawalRequestQueue {
                        requests_id: wdr_requests_id(),
                        requests: BTreeMap::new(),
                        processed_id: wdr_processed_id(),
                        withdrawal_txns_id: withdrawal_txns_id(),
                        withdrawal_txns: BTreeMap::new(),
                        confirmed_txns_id: confirmed_txns_id(),
                    },
                    utxo_pool: types::UtxoPool {
                        utxo_records_id: utxo_records_id(),
                        utxo_records: BTreeMap::new(),
                        spent_utxos_id: spent_utxos_id(),
                    },
                }),
                proposals: types::Proposals {
                    active_id: active_id(),
                    executed_id: executed_id(),
                    active: BTreeMap::new(),
                    executed: BTreeMap::new(),
                },
                tob: types::Tob {
                    id: tob_id(),
                    mirror: Some(types::TobMirror::default()),
                },
                num_consumed_presigs: 0,
            };

            Self {
                hashi,
                packages,
                routing,
                index: ObjectIndex::new(),
            }
        }

        fn apply(&mut self, tx: &TxView) -> ApplyOutcome {
            apply_transaction(
                &mut self.hashi,
                &mut self.packages,
                &mut self.routing,
                &mut self.index,
                tx,
            )
        }
    }

    fn bag(id: Address) -> move_types::Bag {
        move_types::Bag { id, size: 0 }
    }

    fn move_root(
        num_consumed_presigs: u64,
        pending_epoch: Option<u64>,
        upgrade_cap: Option<(Address, u64)>,
    ) -> move_types::Hashi {
        // Round-trip through the BCS encoder twin because several of
        // the nested structs only derive Deserialize.
        bcs::from_bytes(&root_bytes(
            num_consumed_presigs,
            pending_epoch,
            upgrade_cap,
        ))
        .unwrap()
    }

    fn move_bitcoin_state() -> move_types::BitcoinState {
        move_types::BitcoinState {
            id: addr(0x03),
            deposit_queue: move_types::DepositRequestQueue {
                requests: bag(dep_requests_id()),
                processed: bag(dep_processed_id()),
            },
            withdrawal_queue: move_types::WithdrawalRequestQueue {
                requests: bag(wdr_requests_id()),
                processed: bag(wdr_processed_id()),
                withdrawal_txns: bag(withdrawal_txns_id()),
                confirmed_txns: bag(confirmed_txns_id()),
            },
            utxo_pool: move_types::UtxoPool {
                utxo_records: bag(utxo_records_id()),
                spent_utxos: bag(spent_utxos_id()),
            },
            user_requests: move_types::Table {
                id: user_requests_id(),
                size: 0,
            },
        }
    }

    // ---- BCS encoder twins for Deserialize-only move types ----------

    #[derive(serde_derive::Serialize)]
    struct FieldEnc<N: serde::Serialize, V: serde::Serialize> {
        id: Address,
        name: N,
        value: V,
    }

    #[derive(serde_derive::Serialize)]
    struct BagEnc {
        id: Address,
        size: u64,
    }

    #[derive(serde_derive::Serialize)]
    struct DepositRequestEnc {
        id: Address,
        sender: Address,
        created_timestamp_ms: u64,
        sui_tx_digest: Digest,
        utxo: move_types::Utxo,
        approval_cert: Option<move_types::CommitteeSignature>,
        approved_timestamp_ms: Option<u64>,
        confirmed_timestamp_ms: Option<u64>,
    }

    impl BagEnc {
        fn new(id: Address) -> Self {
            Self { id, size: 0 }
        }
    }

    #[derive(serde_derive::Serialize)]
    struct CommitteeSetEnc {
        members: BagEnc,
        tls_public_keys: BagEnc,
        epoch: u64,
        committees: BagEnc,
        pending_epoch_change: Option<PendingEnc>,
        mpc_public_key: Vec<u8>,
    }

    #[derive(serde_derive::Serialize)]
    struct PendingEnc {
        epoch: u64,
        committee_handoff_cert: Option<move_types::CommitteeSignature>,
    }

    #[derive(serde_derive::Serialize)]
    struct VersioningEnc {
        enabled_versions: VecSetEnc,
        upgrade_cap: Option<UpgradeCapEnc>,
    }

    #[derive(serde_derive::Serialize)]
    struct VecSetEnc {
        contents: Vec<u64>,
    }

    #[derive(serde_derive::Serialize)]
    struct UpgradeCapEnc {
        id: Address,
        package: Address,
        version: u64,
        policy: u8,
    }

    #[derive(serde_derive::Serialize)]
    struct HashiEnc {
        id: Address,
        committees: CommitteeSetEnc,
        config: move_types::Config,
        epoch_config: move_types::Config,
        versioning: VersioningEnc,
        treasury: TreasuryEnc,
        proposals: ProposalsEnc,
        tob: BagEnc,
        num_consumed_presigs: u64,
    }

    #[derive(serde_derive::Serialize)]
    struct TreasuryEnc {
        objects: BagEnc,
    }

    #[derive(serde_derive::Serialize)]
    struct ProposalsEnc {
        active: BagEnc,
        executed: BagEnc,
    }

    #[derive(serde_derive::Serialize)]
    struct MemberInfoEnc {
        validator_address: Address,
        operator_address: Address,
        next_epoch_public_key: Vec<u8>,
        endpoint_url: String,
        tls_public_key: Vec<u8>,
        next_epoch_encryption_public_key: Vec<u8>,
        ignored: bool,
        resigned: bool,
        extra_fields: move_types::Config,
    }

    #[derive(serde_derive::Serialize)]
    struct UtxoRecordEnc {
        utxo: move_types::Utxo,
        produced_by: Option<Address>,
        spent_by: Option<Address>,
        spent_epoch: Option<u64>,
    }

    fn root_bytes(
        num_consumed_presigs: u64,
        pending_epoch: Option<u64>,
        upgrade_cap: Option<(Address, u64)>,
    ) -> Vec<u8> {
        root_bytes_at(
            7,
            vec![9u8; 4],
            num_consumed_presigs,
            pending_epoch,
            upgrade_cap,
        )
    }

    /// `root_bytes` with the committee set's epoch and MPC key chosen, for
    /// transitions that advance the epoch or set the key.
    fn root_bytes_at(
        epoch: u64,
        mpc_public_key: Vec<u8>,
        num_consumed_presigs: u64,
        pending_epoch: Option<u64>,
        upgrade_cap: Option<(Address, u64)>,
    ) -> Vec<u8> {
        bcs::to_bytes(&HashiEnc {
            id: hashi_id(),
            committees: CommitteeSetEnc {
                members: BagEnc::new(members_id()),
                tls_public_keys: BagEnc::new(tls_public_keys_id()),
                epoch,
                committees: BagEnc::new(committees_id()),
                pending_epoch_change: pending_epoch.map(|epoch| PendingEnc {
                    epoch,
                    committee_handoff_cert: None,
                }),
                mpc_public_key,
            },
            config: move_types::Config::from_entries(vec![]),
            epoch_config: move_types::Config::from_entries(vec![]),
            versioning: VersioningEnc {
                enabled_versions: VecSetEnc { contents: vec![1] },
                upgrade_cap: upgrade_cap.map(|(package, version)| UpgradeCapEnc {
                    id: addr(0x40),
                    package,
                    version,
                    policy: 0,
                }),
            },
            treasury: TreasuryEnc {
                objects: BagEnc::new(treasury_id()),
            },
            proposals: ProposalsEnc {
                active: BagEnc::new(active_id()),
                executed: BagEnc::new(executed_id()),
            },
            tob: BagEnc::new(tob_id()),
            num_consumed_presigs,
        })
        .unwrap()
    }

    fn utxo(byte: u8, vout: u32, amount: u64) -> move_types::Utxo {
        move_types::Utxo {
            id: move_types::UtxoId {
                txid: BitcoinTxid::from(addr(byte)),
                vout,
            },
            amount,
            derivation_path: None,
        }
    }

    fn utxo_field_object(field_id: Address, version: u64, amount: u64) -> Object {
        let record_utxo = utxo(0x77, 0, amount);
        let contents = bcs::to_bytes(&FieldEnc {
            id: field_id,
            name: record_utxo.id,
            value: UtxoRecordEnc {
                utxo: record_utxo,
                produced_by: None,
                spent_by: None,
                spent_epoch: None,
            },
        })
        .unwrap();
        obj(
            field_tag(
                hashi_struct("utxo", "UtxoId", vec![]),
                hashi_struct("utxo_pool", "UtxoRecord", vec![]),
            ),
            version,
            Owner::Object(utxo_records_id()),
            contents,
        )
    }

    /// A `spent_utxos` bag entry (`Field<UtxoId, u64>`) for the UTXO
    /// `utxo_field_object` records, as `cleanup_spent_utxos` writes it.
    fn spent_utxo_tombstone_object(field_id: Address, version: u64) -> Object {
        let contents = bcs::to_bytes(&FieldEnc {
            id: field_id,
            name: utxo(0x77, 0, 1_000).id,
            value: 7u64,
        })
        .unwrap();
        obj(
            field_tag(hashi_struct("utxo", "UtxoId", vec![]), TypeTag::U64),
            version,
            Owner::Object(spent_utxos_id()),
            contents,
        )
    }

    fn deposit_request_object(id: Address, version: u64, approved: bool) -> Object {
        obj(
            tag(addr(PACKAGE), "deposit_queue", "DepositRequest", vec![]),
            version,
            Owner::Object(dep_requests_id()),
            bcs::to_bytes(&DepositRequestEnc {
                id,
                sender: addr(0x41),
                created_timestamp_ms: 1_000,
                sui_tx_digest: Digest::ZERO,
                utxo: utxo(0x77, 0, 1_000),
                approval_cert: None,
                approved_timestamp_ms: approved.then_some(2_000),
                confirmed_timestamp_ms: None,
            })
            .unwrap(),
        )
    }

    fn withdrawal_txn(value_id: Address, fully_signed: bool) -> move_types::WithdrawalTransaction {
        move_types::WithdrawalTransaction {
            id: value_id,
            txid: BitcoinTxid::from(addr(0x66)),
            request_ids: vec![],
            inputs: vec![utxo(0x77, 0, 1_000)],
            withdrawal_outputs: vec![],
            change_outputs: vec![],
            created_timestamp_ms: 5,
            signed_timestamp_ms: fully_signed.then_some(6),
            confirmed_timestamp_ms: None,
            randomness: vec![],
            signing: move_types::SigningBatch {
                signatures: vec![if fully_signed {
                    move_types::MpcSig::Signed(vec![1, 2, 3])
                } else {
                    move_types::MpcSig::Pending(0)
                }],
                epoch: 7,
            },
            guardian_signatures: fully_signed.then(|| vec![vec![4, 5, 6]]),
        }
    }

    fn withdrawal_txn_object(
        value: &move_types::WithdrawalTransaction,
        version: u64,
        owner: Address,
    ) -> Object {
        obj(
            tag(
                addr(PACKAGE),
                "withdrawal_queue",
                "WithdrawalTransaction",
                vec![],
            ),
            version,
            Owner::Object(owner),
            bcs::to_bytes(value).unwrap(),
        )
    }

    fn wrapper_object(
        wrapper_id: Address,
        value_id: Address,
        version: u64,
        container: Address,
    ) -> Object {
        let contents = bcs::to_bytes(&FieldEnc {
            id: wrapper_id,
            name: value_id,
            value: value_id,
        })
        .unwrap();
        obj(wrapper_tag(), version, Owner::Object(container), contents)
    }

    // ---- tests ------------------------------------------------------

    #[test]
    fn deposit_request_writes_and_deletion_emit_tracker_effects() {
        let mut fixture = Fixture::new();
        let request_id = addr(0x50);

        for (version, approved) in [(1, false), (2, true)] {
            let out = fixture.apply(&tx(vec![written(deposit_request_object(
                request_id, version, approved,
            ))]));
            assert!(matches!(
                out.effects.as_slice(),
                [Effect::DepositRequestUpserted { request_id: id, outpoint }]
                    if *id == request_id && *outpoint == utxo(0x77, 0, 1_000).id.into()
            ));
        }

        let out = fixture.apply(&tx(vec![TxChange::Deleted { id: request_id }]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::DepositRequestRemoved(id)] if *id == request_id
        ));
    }

    #[test]
    fn utxo_record_write_then_eventless_cleanup_delete() {
        let mut fixture = Fixture::new();
        let field_id = addr(0x50);

        let out = fixture.apply(&tx(vec![written(utxo_field_object(field_id, 1, 1_000))]));
        assert!(out.unrouted.is_empty());
        assert_eq!(fixture.hashi.bitcoin().utxo_pool.utxo_records.len(), 1);

        // The cleanup transaction deletes the Field object with no
        // event and writes the UTXO's `spent_utxos` tombstone. The
        // mirror must still drop the record, and must route the
        // tombstone as a known write without indexing it: the bag is
        // not mirrored, and indexing would grow with it.
        let tombstone_id = addr(0x51);
        let out = fixture.apply(&tx(vec![
            written(spent_utxo_tombstone_object(tombstone_id, 1)),
            TxChange::Deleted { id: field_id },
        ]));
        assert!(out.unrouted.is_empty());
        assert!(fixture.hashi.bitcoin().utxo_pool.utxo_records.is_empty());
        assert!(fixture.index.get(&field_id).is_none());
        assert!(fixture.index.get(&tombstone_id).is_none());
        assert_eq!(fixture.index.len(), 0);

        // A replayed tombstone write is equally inert.
        let out = fixture.apply(&tx(vec![written(spent_utxo_tombstone_object(
            tombstone_id,
            1,
        ))]));
        assert!(out.unrouted.is_empty());
        assert_eq!(fixture.index.len(), 0);
    }

    #[test]
    fn stale_and_duplicate_writes_are_skipped() {
        let mut fixture = Fixture::new();
        let field_id = addr(0x50);

        fixture.apply(&tx(vec![written(utxo_field_object(field_id, 2, 2_000))]));
        // An older version replayed out of order must not clobber.
        fixture.apply(&tx(vec![written(utxo_field_object(field_id, 1, 1_000))]));
        // A duplicate of the current version is a no-op.
        fixture.apply(&tx(vec![written(utxo_field_object(field_id, 2, 2_000))]));

        let record = fixture
            .hashi
            .bitcoin()
            .utxo_pool
            .utxo_records
            .values()
            .next()
            .unwrap();
        assert_eq!(record.utxo.amount, 2_000);
    }

    #[test]
    fn withdrawal_txn_lifecycle_signing_and_confirmation() {
        let mut fixture = Fixture::new();
        let wrapper1 = addr(0x51);
        let value_id = addr(0x52);

        // Committed: wrapper and value created together.
        let unsigned = withdrawal_txn(value_id, false);
        let out = fixture.apply(&tx(vec![
            written(wrapper_object(wrapper1, value_id, 1, withdrawal_txns_id())),
            written(withdrawal_txn_object(&unsigned, 1, wrapper1)),
        ]));
        assert!(out.unrouted.is_empty());
        assert!(out.effects.is_empty());
        assert_eq!(
            fixture
                .hashi
                .bitcoin()
                .withdrawal_queue
                .withdrawal_txns
                .len(),
            1
        );

        // Finalized: value-only mutation (the wrapper is not part of
        // the transaction) flips it to fully signed exactly once.
        let signed = withdrawal_txn(value_id, true);
        let out = fixture.apply(&tx(vec![written(withdrawal_txn_object(
            &signed, 2, wrapper1,
        ))]));
        assert!(
            matches!(out.effects.as_slice(), [Effect::WithdrawalTxnFullySigned(txn)] if txn.id == value_id)
        );

        // Replay of the same frame: no duplicate effect.
        let out = fixture.apply(&tx(vec![written(withdrawal_txn_object(
            &signed, 2, wrapper1,
        ))]));
        assert!(out.effects.is_empty());

        // Confirmed the v1 way: the value moves to the confirmed_txns
        // bag (new wrapper, old wrapper deleted) with no prior in-place
        // confirm, so the removal carries `confirmed_timestamp_ms:
        // None` — the mirror observes the durations at this point.
        let wrapper2 = addr(0x53);
        let out = fixture.apply(&tx(vec![
            written(wrapper_object(wrapper2, value_id, 3, confirmed_txns_id())),
            written(withdrawal_txn_object(&signed, 3, wrapper2)),
            TxChange::Deleted { id: wrapper1 },
        ]));
        assert!(
            matches!(out.effects.as_slice(), [Effect::WithdrawalTxnRemoved(txn)]
                if txn.id == value_id && txn.confirmed_timestamp_ms.is_none())
        );
        assert!(
            fixture
                .hashi
                .bitcoin()
                .withdrawal_queue
                .withdrawal_txns
                .is_empty()
        );
    }

    #[test]
    fn withdrawal_txn_in_place_confirm_then_deferred_archival() {
        let mut fixture = Fixture::new();
        let wrapper1 = addr(0x51);
        let value_id = addr(0x52);

        let signed = withdrawal_txn(value_id, true);
        fixture.apply(&tx(vec![
            written(wrapper_object(wrapper1, value_id, 1, withdrawal_txns_id())),
            written(withdrawal_txn_object(&signed, 1, wrapper1)),
        ]));

        // v2 in-place confirm: a value-only mutation flips
        // `confirmed_timestamp_ms` None -> Some exactly once.
        let mut confirmed = signed.clone();
        confirmed.confirmed_timestamp_ms = Some(8);
        let out = fixture.apply(&tx(vec![written(withdrawal_txn_object(
            &confirmed, 2, wrapper1,
        ))]));
        assert!(
            matches!(out.effects.as_slice(), [Effect::WithdrawalTxnConfirmed(txn)]
                if txn.id == value_id && txn.confirmed_timestamp_ms == Some(8))
        );

        // Replay of the same frame (Some -> Some): no duplicate effect.
        let out = fixture.apply(&tx(vec![written(withdrawal_txn_object(
            &confirmed, 2, wrapper1,
        ))]));
        assert!(out.effects.is_empty());

        // The later archival GC moves the value to the confirmed_txns
        // bag; the removal carries the mirror copy's Some timestamp —
        // the key the mirror's duration-dedup skip relies on.
        let wrapper2 = addr(0x53);
        let out = fixture.apply(&tx(vec![
            written(wrapper_object(wrapper2, value_id, 3, confirmed_txns_id())),
            written(withdrawal_txn_object(&confirmed, 3, wrapper2)),
            TxChange::Deleted { id: wrapper1 },
        ]));
        assert!(
            matches!(out.effects.as_slice(), [Effect::WithdrawalTxnRemoved(txn)]
                if txn.id == value_id && txn.confirmed_timestamp_ms == Some(8))
        );
        assert!(
            fixture
                .hashi
                .bitcoin()
                .withdrawal_queue
                .withdrawal_txns
                .is_empty()
        );
    }

    #[test]
    fn tls_public_key_index_entry_is_tracked_but_not_mirrored() {
        let mut fixture = Fixture::new();
        let field_id = addr(0x57);
        let validator = addr(0x58);

        let contents = bcs::to_bytes(&FieldEnc {
            id: field_id,
            name: vec![7u8; 32],
            value: validator,
        })
        .unwrap();
        let object = obj(
            field_tag(TypeTag::Vector(Box::new(TypeTag::U8)), TypeTag::Address),
            1,
            Owner::Object(tls_public_keys_id()),
            contents,
        );

        let out = fixture.apply(&tx(vec![written(object)]));
        assert!(out.unrouted.is_empty());
        assert!(out.effects.is_empty());
        assert_eq!(
            fixture.index.get(&field_id).map(|e| &e.kind),
            Some(&TrackedKind::Ignored)
        );

        let out = fixture.apply(&tx(vec![TxChange::Deleted { id: field_id }]));
        assert!(out.effects.is_empty());
        assert!(fixture.index.get(&field_id).is_none());
    }

    #[test]
    fn member_write_updates_validator_and_delete_removes_it() {
        let mut fixture = Fixture::new();
        let field_id = addr(0x54);
        let validator = addr(0x55);

        // The G1 identity element, as the Move contract stores it for a
        // not-yet-registered key.
        let mut identity_g1 = vec![0u8; 96];
        identity_g1[0] = 0x40;

        let contents = bcs::to_bytes(&FieldEnc {
            id: field_id,
            name: validator,
            value: MemberInfoEnc {
                validator_address: validator,
                operator_address: addr(0x56),
                next_epoch_public_key: identity_g1,
                endpoint_url: "https://validator.example.com".to_owned(),
                tls_public_key: vec![7u8; 32],
                next_epoch_encryption_public_key: vec![0u8; 32],
                ignored: false,
                resigned: false,
                extra_fields: move_types::Config::from_entries(vec![]),
            },
        })
        .unwrap();
        let object = obj(
            field_tag(
                TypeTag::Address,
                hashi_struct("committee_set", "MemberInfo", vec![]),
            ),
            1,
            Owner::Object(members_id()),
            contents,
        );

        let out = fixture.apply(&tx(vec![written(object)]));
        assert!(out.unrouted.is_empty());
        assert!(
            matches!(out.effects.as_slice(), [Effect::ValidatorInfoUpdated(v)] if *v == validator)
        );
        assert!(fixture.hashi.committees.members().contains_key(&validator));

        let out = fixture.apply(&tx(vec![TxChange::Deleted { id: field_id }]));
        assert!(out.effects.is_empty());
        assert!(!fixture.hashi.committees.members().contains_key(&validator));
    }

    #[test]
    fn pending_cleared_without_activation_is_an_abort() {
        let mut fixture = Fixture::new();
        let root_tag = tag(addr(PACKAGE), "hashi", "Hashi", vec![]);
        let cap = Some((addr(0x60), 1));
        let root =
            |version, bytes| written(obj(root_tag.clone(), version, Owner::Shared(1), bytes));

        let out = fixture.apply(&tx(vec![root(1, root_bytes(0, Some(8), cap))]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::ReconfigStarted(8)]
        ));

        // Pending cleared with the epoch and MPC key unchanged: an abort.
        let out = fixture.apply(&tx(vec![root(2, root_bytes(0, None, cap))]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::ReconfigAborted(8)]
        ));
        assert_eq!(fixture.hashi.committees.epoch(), 7);

        // Started again and cleared by activation (epoch advanced): no abort.
        let out = fixture.apply(&tx(vec![root(3, root_bytes(0, Some(9), cap))]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::ReconfigStarted(9)]
        ));
        let out = fixture.apply(&tx(vec![root(
            4,
            root_bytes_at(9, vec![9u8; 4], 0, None, cap),
        )]));
        assert!(out.effects.is_empty());
        assert_eq!(fixture.hashi.committees.epoch(), 9);
    }

    #[test]
    fn genesis_activation_at_sui_epoch_zero_is_told_from_an_abort_by_the_key() {
        // Fresh network: the genesis committee is pinned to Sui epoch 0, so
        // activation leaves the epoch at 0 and only the MPC key changes.
        let root_tag = tag(addr(PACKAGE), "hashi", "Hashi", vec![]);
        let cap = Some((addr(0x60), 1));
        let root =
            |version, bytes| written(obj(root_tag.clone(), version, Owner::Shared(1), bytes));

        let mut activated = Fixture::new();
        let out = activated.apply(&tx(vec![root(
            1,
            root_bytes_at(0, vec![], 0, Some(0), cap),
        )]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::ReconfigStarted(0)]
        ));
        let out = activated.apply(&tx(vec![root(
            2,
            root_bytes_at(0, vec![9u8; 4], 0, None, cap),
        )]));
        assert!(out.effects.is_empty());

        let mut aborted = Fixture::new();
        aborted.apply(&tx(vec![root(
            1,
            root_bytes_at(0, vec![], 0, Some(0), cap),
        )]));
        let out = aborted.apply(&tx(vec![root(2, root_bytes_at(0, vec![], 0, None, cap))]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::ReconfigAborted(0)]
        ));
    }

    #[test]
    fn root_write_updates_scalars_and_emits_transition_effects() {
        let mut fixture = Fixture::new();
        let root_tag = tag(addr(PACKAGE), "hashi", "Hashi", vec![]);
        let pkg_a = addr(PACKAGE);
        let pkg_b = addr(0x61);

        let out = fixture.apply(&tx(vec![written(obj(
            root_tag.clone(),
            1,
            Owner::Shared(1),
            root_bytes(5, None, Some((pkg_a, 1))),
        ))]));
        assert!(out.effects.is_empty());
        assert_eq!(fixture.hashi.num_consumed_presigs, 5);
        assert_eq!(fixture.hashi.committees.epoch(), 7);
        assert_eq!(fixture.hashi.committees.pending_epoch_change(), None);

        // Pending epoch change appears: exactly one ReconfigStarted.
        let out = fixture.apply(&tx(vec![written(obj(
            root_tag.clone(),
            2,
            Owner::Shared(1),
            root_bytes(6, Some(8), Some((pkg_a, 1))),
        ))]));
        assert!(matches!(
            out.effects.as_slice(),
            [Effect::ReconfigStarted(8)]
        ));
        assert_eq!(fixture.hashi.committees.pending_epoch_change(), Some(8));

        // Same pending value again: no repeat notification.
        let out = fixture.apply(&tx(vec![written(obj(
            root_tag.clone(),
            3,
            Owner::Shared(1),
            root_bytes(6, Some(8), Some((pkg_a, 1))),
        ))]));
        assert!(out.effects.is_empty());

        // The upgrade cap now points at a new package.
        let out = fixture.apply(&tx(vec![written(obj(
            root_tag,
            4,
            Owner::Shared(1),
            root_bytes(6, Some(8), Some((pkg_b, 2))),
        ))]));
        assert!(
            matches!(out.effects.as_slice(), [Effect::PackageUpgraded { package, version: 2 }] if *package == pkg_b)
        );
        // Apply extends the version history itself, so the tripwire
        // covers the new package from this transaction onward — and
        // the earlier version stays in the history.
        assert_eq!(fixture.packages.get(2), Some(pkg_b));
        assert_eq!(fixture.packages.get(1), Some(pkg_a));
    }

    #[test]
    fn unroutable_intermediate_version_types_trip_the_counter() {
        let mut fixture = Fixture::new();
        // The boot scrape's full history: an intermediate v2 that is
        // neither the original package nor the cap's latest.
        let pkg_v2 = addr(0x82);
        let pkg_v3 = addr(0x83);
        fixture.packages.insert(2, pkg_v2);
        fixture.packages.insert(3, pkg_v3);

        // An object typed by the intermediate version under an owner
        // the routing table does not know is a mirror gap, not foreign
        // state.
        let out = fixture.apply(&tx(vec![written(obj(
            tag(pkg_v2, "new_module", "NewThing", vec![]),
            1,
            Owner::Object(addr(0x97)),
            addr(0x71).as_bytes().to_vec(),
        ))]));
        assert_eq!(out.unrouted.len(), 1);
    }

    #[test]
    fn proposal_moves_from_active_to_executed() {
        let mut fixture = Fixture::new();
        let wrapper1 = addr(0x62);
        let wrapper2 = addr(0x63);
        let proposal_id = addr(0x64);

        let proposal = move_types::Proposal {
            id: proposal_id,
            creator: addr(0x65),
            votes: vec![],
            quorum_threshold_bps: 5_000,
            created_timestamp_ms: 42,
            executed_timestamp_ms: None,
            metadata: move_types::VecMap { contents: vec![] },
            data: move_types::UpdateConfig {
                entries: move_types::VecMap { contents: vec![] },
            },
        };
        let proposal_tag = tag(
            addr(PACKAGE),
            "proposal",
            "Proposal",
            vec![hashi_struct("update_config", "UpdateConfig", vec![])],
        );

        let out = fixture.apply(&tx(vec![
            written(wrapper_object(wrapper1, proposal_id, 1, active_id())),
            written(obj(
                proposal_tag.clone(),
                1,
                Owner::Object(wrapper1),
                bcs::to_bytes(&proposal).unwrap(),
            )),
        ]));
        assert!(out.unrouted.is_empty());
        assert!(fixture.hashi.proposals.active.contains_key(&proposal_id));
        assert!(fixture.hashi.proposals.executed.is_empty());

        // Execution moves the object between bags.
        let out = fixture.apply(&tx(vec![
            written(wrapper_object(wrapper2, proposal_id, 2, executed_id())),
            written(obj(
                proposal_tag,
                2,
                Owner::Object(wrapper2),
                bcs::to_bytes(&proposal).unwrap(),
            )),
            TxChange::Deleted { id: wrapper1 },
        ]));
        assert!(out.unrouted.is_empty());
        assert!(fixture.hashi.proposals.active.is_empty());
        assert!(fixture.hashi.proposals.executed.contains_key(&proposal_id));
    }

    #[test]
    fn unknown_owner_trips_the_unrouted_counter() {
        let mut fixture = Fixture::new();
        let out = fixture.apply(&tx(vec![written(obj(
            tag(addr(PACKAGE), "mystery", "Widget", vec![]),
            1,
            Owner::Object(addr(0x99)),
            addr(0x70).as_bytes().to_vec(),
        ))]));
        assert_eq!(out.unrouted.len(), 1);
    }

    #[test]
    fn foreign_objects_do_not_trip_the_unrouted_counter() {
        let mut fixture = Fixture::new();
        // A foreign-typed object under a foreign owner (e.g. a system
        // registry's child), as `finish_publish` legitimately produces.
        let out = fixture.apply(&tx(vec![written(obj(
            tag(
                Address::TWO,
                "coin_registry",
                "Currency",
                vec![TypeTag::U64],
            ),
            1,
            Owner::Object(addr(0x98)),
            addr(0x72).as_bytes().to_vec(),
        ))]));
        assert!(out.unrouted.is_empty());

        // A foreign shared object (the registry itself).
        let out = fixture.apply(&tx(vec![written(obj(
            tag(Address::TWO, "coin_registry", "CoinRegistry", vec![]),
            1,
            Owner::Shared(1),
            addr(0x73).as_bytes().to_vec(),
        ))]));
        assert!(out.unrouted.is_empty());

        // A foreign DOF wrapper under a foreign container is neither
        // registered nor tracked.
        let out = fixture.apply(&tx(vec![written(wrapper_object(
            addr(0x74),
            addr(0x75),
            1,
            addr(0x99),
        ))]));
        assert!(out.unrouted.is_empty());
        assert_eq!(fixture.index.len(), 0);
    }

    // ---- TOB fixtures ------------------------------------------------

    fn tob_certs_table_id() -> Address {
        addr(0x80)
    }

    fn tob_key(epoch: u64) -> move_types::TobKey {
        move_types::TobKey {
            epoch,
            batch_index: None,
            protocol_type: move_types::ProtocolType::Dkg,
        }
    }

    fn dealer_submission(dealer: Address, timestamp_ms: u64) -> move_types::DealerSubmissionV1 {
        move_types::DealerSubmissionV1 {
            message: move_types::DealerMessagesHashV1 {
                dealer_address: dealer,
                messages_hash: vec![0xAB; 32],
            },
            signature: move_types::CommitteeSignature {
                epoch: 7,
                signature: vec![0xCD; 96],
                signers_bitmap: vec![0b1111],
            },
            timestamp_ms,
        }
    }

    /// `value_tag` is the value type the Field's tag advertises, so a
    /// test can present a bucket type this binary does not decode.
    #[allow(clippy::too_many_arguments)]
    fn tob_bucket_object_with_value_tag(
        field_id: Address,
        version: u64,
        key: move_types::TobKey,
        head: Option<Address>,
        tail: Option<Address>,
        size: u64,
        seal: Option<move_types::PresigSealV1>,
        value_tag: TypeTag,
    ) -> Object {
        let value = move_types::EpochCertsV1 {
            epoch: key.epoch,
            protocol_type: key.protocol_type,
            certs: move_types::LinkedTable {
                id: tob_certs_table_id(),
                size,
                head,
                tail,
            },
            seal,
        };
        let contents = bcs::to_bytes(&FieldEnc {
            id: field_id,
            name: key,
            value,
        })
        .unwrap();
        obj(
            field_tag(hashi_struct("tob", "TobKey", vec![]), value_tag),
            version,
            Owner::Object(tob_id()),
            contents,
        )
    }

    fn tob_bucket_object(
        field_id: Address,
        version: u64,
        key: move_types::TobKey,
        head: Option<Address>,
        tail: Option<Address>,
        size: u64,
    ) -> Object {
        tob_bucket_object_with_value_tag(
            field_id,
            version,
            key,
            head,
            tail,
            size,
            None,
            hashi_struct("tob", "EpochCertsV1", vec![]),
        )
    }

    fn tob_node_object(
        node_id: Address,
        version: u64,
        dealer: Address,
        prev: Option<Address>,
        next: Option<Address>,
    ) -> Object {
        tob_node_object_at(node_id, version, dealer, prev, next, 1_000)
    }

    fn tob_node_object_at(
        node_id: Address,
        version: u64,
        dealer: Address,
        prev: Option<Address>,
        next: Option<Address>,
        timestamp_ms: u64,
    ) -> Object {
        tob_node_object_with_submission_tag(
            node_id,
            version,
            dealer,
            prev,
            next,
            timestamp_ms,
            hashi_struct("tob", "DealerSubmissionV1", vec![]),
        )
    }

    /// `submission_tag` is the submission type the node's tag advertises,
    /// so a test can present a node type this binary does not decode.
    fn tob_node_object_with_submission_tag(
        node_id: Address,
        version: u64,
        dealer: Address,
        prev: Option<Address>,
        next: Option<Address>,
        timestamp_ms: u64,
        submission_tag: TypeTag,
    ) -> Object {
        let value = move_types::LinkedTableNode {
            prev,
            next,
            value: dealer_submission(dealer, timestamp_ms),
        };
        let node_type = TypeTag::Struct(Box::new(tag(
            Address::TWO,
            "linked_table",
            "Node",
            vec![TypeTag::Address, submission_tag],
        )));
        let contents = bcs::to_bytes(&FieldEnc {
            id: node_id,
            name: dealer,
            value,
        })
        .unwrap();
        obj(
            field_tag(TypeTag::Address, node_type),
            version,
            Owner::Object(tob_certs_table_id()),
            contents,
        )
    }

    #[test]
    fn tob_submissions_mirror_in_insertion_order() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let (node1, node2, node3) = (addr(0x82), addr(0x83), addr(0x84));
        // Dealers whose BTreeMap order differs from insertion order, so
        // the test fails if the mirror loses the linked-list order.
        let (d1, d2, d3) = (addr(0xE1), addr(0xA2), addr(0xC3));

        // First submission creates the bucket and its first node.
        let out = fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d1),
                1,
            )),
            written(tob_node_object(node1, 1, d1, None, None)),
        ]));
        assert!(out.unrouted.is_empty());

        // Each later submission rewrites the bucket (head/tail/size) and
        // the previous tail's next link.
        let out = fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                2,
                key,
                Some(d1),
                Some(d2),
                2,
            )),
            written(tob_node_object(node1, 2, d1, None, Some(d2))),
            written(tob_node_object(node2, 2, d2, Some(d1), None)),
        ]));
        assert!(out.unrouted.is_empty());
        let out = fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                3,
                key,
                Some(d1),
                Some(d3),
                3,
            )),
            written(tob_node_object(node2, 3, d2, Some(d1), Some(d3))),
            written(tob_node_object(node3, 3, d3, Some(d2), None)),
        ]));
        assert!(out.unrouted.is_empty());

        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        let order: Vec<Address> = bucket
            .certs_in_order()
            .into_iter()
            .map(|(dealer, submission)| {
                assert_eq!(submission.message.dealer_address, dealer);
                dealer
            })
            .collect();
        assert_eq!(order, vec![d1, d2, d3]);
    }

    #[test]
    fn tob_bucket_mirrors_submission_timestamps() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let (node1, node2) = (addr(0x82), addr(0x83));
        let (d1, d2) = (addr(0xE1), addr(0xA2));

        let out = fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d1),
                1,
            )),
            written(tob_node_object_at(node1, 1, d1, None, None, 1_000)),
        ]));
        assert!(out.unrouted.is_empty());
        let out = fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                2,
                key,
                Some(d1),
                Some(d2),
                2,
            )),
            written(tob_node_object_at(node1, 2, d1, None, Some(d2), 1_000)),
            written(tob_node_object_at(node2, 2, d2, Some(d1), None, 2_000)),
        ]));
        assert!(out.unrouted.is_empty());

        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        let stamps: Vec<(Address, u64)> = bucket
            .certs_in_order()
            .into_iter()
            .map(|(dealer, submission)| {
                assert_eq!(submission.message.dealer_address, dealer);
                (dealer, submission.timestamp_ms)
            })
            .collect();
        assert_eq!(stamps, vec![(d1, 1_000), (d2, 2_000)]);
    }

    #[test]
    fn tob_seal_write_reaches_the_mirror() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let node1 = addr(0x82);
        let d1 = addr(0xE1);
        let seal = move_types::PresigSealV1 {
            randomness: vec![5; 32],
            dealer_set_digest: vec![6; 32],
        };

        fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d1),
                1,
            )),
            written(tob_node_object_at(node1, 1, d1, None, None, 1_000)),
        ]));
        assert_eq!(fixture.hashi.tob.buckets().get(&key).unwrap().seal, None);

        let out = fixture.apply(&tx(vec![written(tob_bucket_object_with_value_tag(
            bucket_field,
            2,
            key,
            Some(d1),
            Some(d1),
            1,
            Some(seal.clone()),
            hashi_struct("tob", "EpochCertsV1", vec![]),
        ))]));
        assert!(out.unrouted.is_empty());
        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        assert_eq!(bucket.seal, Some(seal));
        assert_eq!(bucket.certs_in_order().len(), 1);
    }

    #[test]
    fn tob_node_of_unknown_submission_type_trips_the_tripwire() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);
        let d1 = addr(0xE1);

        let out = fixture.apply(&tx(vec![written(tob_bucket_object(
            addr(0x81),
            1,
            key,
            Some(d1),
            Some(d1),
            1,
        ))]));
        assert!(out.unrouted.is_empty());

        // A submission type this binary does not implement must surface
        // as unrouted, never misdecode.
        let out = fixture.apply(&tx(vec![written(tob_node_object_with_submission_tag(
            addr(0x82),
            1,
            d1,
            None,
            None,
            1_000,
            hashi_struct("tob", "DealerSubmissionV2", vec![]),
        ))]));
        assert_eq!(out.unrouted.len(), 1);
        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        assert!(bucket.nodes.is_empty());
    }

    #[test]
    fn tob_bucket_of_unknown_layout_trips_the_tripwire() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);

        // A bucket type this binary does not implement (a hypothetical
        // v3 layout) must surface as unrouted, never misdecode.
        let out = fixture.apply(&tx(vec![written(tob_bucket_object_with_value_tag(
            addr(0x81),
            1,
            key,
            None,
            None,
            0,
            None,
            hashi_struct("tob", "EpochCertsV3", vec![]),
        ))]));
        assert_eq!(out.unrouted.len(), 1);
        assert!(fixture.hashi.tob.buckets().is_empty());
    }

    #[test]
    fn tob_gap_states_fail_the_complete_walk() {
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let (node1, d1, d2) = (addr(0x82), addr(0xE1), addr(0xA2));

        // A bucket Field ahead of its tail node: the walk covers every
        // node the mirror holds, so a held-nodes comparison would pass
        // it; only the on-chain size exposes the missing tail.
        let mut fixture = Fixture::new();
        fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                2,
                key,
                Some(d1),
                Some(d2),
                2,
            )),
            written(tob_node_object(node1, 2, d1, None, Some(d2))),
        ]));
        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        assert_eq!(bucket.size, 2);
        let err = bucket.complete_certs_in_order().unwrap_err();
        assert_eq!((err.walked, err.size), (1, 2));

        // A bucket Field with no nodes applied yet: the walk is empty,
        // which must not read as an empty bucket.
        let mut fixture = Fixture::new();
        fixture.apply(&tx(vec![written(tob_bucket_object(
            bucket_field,
            1,
            key,
            Some(d1),
            Some(d1),
            1,
        ))]));
        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        let err = bucket.complete_certs_in_order().unwrap_err();
        assert_eq!((err.walked, err.size), (0, 1));

        // The converged state passes.
        let mut fixture = Fixture::new();
        fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d1),
                1,
            )),
            written(tob_node_object(node1, 1, d1, None, None)),
        ]));
        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        assert_eq!(bucket.complete_certs_in_order().unwrap().len(), 1);
    }

    #[test]
    fn tob_walk_ahead_of_its_bucket_field_passes() {
        // The bootstrap scrape decodes the bucket Field before it lists
        // the nodes, so a submission landing in between leaves the
        // mirror one linked node ahead of the Field's size. The extra
        // node is a real on-chain submission, so the walk returns it
        // rather than failing as a gap.
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let (node1, node2, d1, d2) = (addr(0x82), addr(0x83), addr(0xE1), addr(0xA2));
        let mut fixture = Fixture::new();
        fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d1),
                1,
            )),
            written(tob_node_object(node1, 2, d1, None, Some(d2))),
            written(tob_node_object(node2, 2, d2, Some(d1), None)),
        ]));
        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        assert_eq!(bucket.size, 1);
        let walked: Vec<Address> = bucket
            .complete_certs_in_order()
            .unwrap()
            .into_iter()
            .map(|(dealer, _)| dealer)
            .collect();
        assert_eq!(walked, vec![d1, d2]);
    }

    #[test]
    fn tob_stale_replay_does_not_clobber_newer_links() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let (node1, node2) = (addr(0x82), addr(0x83));
        let (d1, d2) = (addr(0xE1), addr(0xA2));

        fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                2,
                key,
                Some(d1),
                Some(d2),
                2,
            )),
            written(tob_node_object(node1, 2, d1, None, Some(d2))),
            written(tob_node_object(node2, 2, d2, Some(d1), None)),
        ]));
        // A replayed first-submission frame must not truncate the list.
        let out = fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d1),
                1,
            )),
            written(tob_node_object(node1, 1, d1, None, None)),
        ]));
        assert!(out.unrouted.is_empty());

        let bucket = fixture.hashi.tob.buckets().get(&key).unwrap();
        let order: Vec<Address> = bucket
            .certs_in_order()
            .into_iter()
            .map(|(dealer, _)| dealer)
            .collect();
        assert_eq!(order, vec![d1, d2]);
    }

    fn nonce_key(epoch: u64, batch: u32) -> move_types::TobKey {
        move_types::TobKey {
            epoch,
            batch_index: Some(batch),
            protocol_type: move_types::ProtocolType::NonceGeneration,
        }
    }

    fn presig_seal() -> move_types::PresigSealV1 {
        move_types::PresigSealV1 {
            randomness: vec![1; 32],
            dealer_set_digest: vec![2; 32],
        }
    }

    fn certs_table(
        certs: Address,
        head: Option<Address>,
        tail: Option<Address>,
        size: u64,
    ) -> move_types::LinkedTable<Address> {
        move_types::LinkedTable {
            id: certs,
            size,
            head,
            tail,
        }
    }

    fn nonce_bucket(
        field: Address,
        version: u64,
        key: move_types::TobKey,
        certs: move_types::LinkedTable<Address>,
        seal: Option<move_types::PresigSealV1>,
    ) -> Object {
        let value = move_types::EpochCertsV1 {
            epoch: key.epoch,
            protocol_type: key.protocol_type,
            certs,
            seal,
        };
        let contents = bcs::to_bytes(&FieldEnc {
            id: field,
            name: key,
            value,
        })
        .unwrap();
        obj(
            field_tag(
                hashi_struct("tob", "TobKey", vec![]),
                hashi_struct("tob", "EpochCertsV1", vec![]),
            ),
            version,
            Owner::Object(tob_id()),
            contents,
        )
    }

    fn nonce_node(
        id: Address,
        version: u64,
        certs: Address,
        dealer: Address,
        prev: Option<Address>,
        next: Option<Address>,
    ) -> Object {
        let value = move_types::LinkedTableNode {
            prev,
            next,
            value: dealer_submission(dealer, 1_000),
        };
        let node_type = TypeTag::Struct(Box::new(tag(
            Address::TWO,
            "linked_table",
            "Node",
            vec![
                TypeTag::Address,
                hashi_struct("tob", "DealerSubmissionV1", vec![]),
            ],
        )));
        let contents = bcs::to_bytes(&FieldEnc {
            id,
            name: dealer,
            value,
        })
        .unwrap();
        obj(
            field_tag(TypeTag::Address, node_type),
            version,
            Owner::Object(certs),
            contents,
        )
    }

    fn root_at(version: u64, epoch: u64, pending: Option<u64>) -> TxChange {
        written(obj(
            tag(addr(PACKAGE), "hashi", "Hashi", vec![]),
            version,
            Owner::Shared(1),
            root_bytes_at(epoch, vec![9u8; 4], 0, pending, None),
        ))
    }

    fn walk(fixture: &Fixture, key: &move_types::TobKey) -> Option<Vec<Address>> {
        let bucket = fixture.hashi.tob.buckets().get(key)?;
        let certs = bucket.complete_certs_in_order().ok()?;
        Some(certs.into_iter().map(|(dealer, _)| dealer).collect())
    }

    #[test]
    fn an_untracked_nonce_bucket_leaves_no_state() {
        let mut fixture = Fixture::new();
        let (field, certs, node, dealer) = (addr(0x91), addr(0x92), addr(0x93), addr(0xD1));
        let index_len = fixture.index.len();

        let out = fixture.apply(&tx(vec![
            written(nonce_bucket(
                field,
                1,
                nonce_key(0, 40),
                certs_table(certs, Some(dealer), Some(dealer), 1),
                None,
            )),
            written(nonce_node(node, 1, certs, dealer, None, None)),
        ]));

        assert_eq!(out.untracked_tob_writes, 1);
        assert!(out.unrouted.is_empty());
        assert_eq!(fixture.index.len(), index_len);
        assert!(fixture.hashi.tob.buckets().is_empty());
        assert_eq!(fixture.routing.tob_key_of_table(&certs), None);
        assert_eq!(fixture.routing.slot_of_container(&certs), None);
    }

    #[test]
    fn only_a_tracked_nonce_bucket_field_is_reported_for_the_id_check() {
        let mut fixture = Fixture::new();

        let out = fixture.apply(&tx(vec![
            written(nonce_bucket(
                addr(0x91),
                1,
                nonce_key(0, 0),
                certs_table(addr(0x92), None, None, 0),
                None,
            )),
            written(nonce_bucket(
                addr(0x93),
                1,
                nonce_key(0, 40),
                certs_table(addr(0x94), None, None, 0),
                None,
            )),
            written(tob_bucket_object(addr(0x95), 1, tob_key(0), None, None, 0)),
        ]));

        assert_eq!(out.tob_nonce_fields, vec![(addr(0x91), nonce_key(0, 0))]);
    }

    #[test]
    fn a_seal_admits_a_submission_in_its_own_transaction_whatever_the_order() {
        let mut fixture = Fixture::new();
        let dealer = addr(0xD1);

        let out = fixture.apply(&tx(vec![
            written(nonce_bucket(
                addr(0x91),
                1,
                nonce_key(0, 45),
                certs_table(addr(0x92), Some(dealer), Some(dealer), 1),
                None,
            )),
            written(nonce_node(addr(0x93), 1, addr(0x92), dealer, None, None)),
            written(nonce_bucket(
                addr(0x94),
                1,
                nonce_key(0, 20),
                certs_table(addr(0x95), None, None, 0),
                Some(presig_seal()),
            )),
        ]));

        assert_eq!(out.untracked_tob_writes, 0);
        assert_eq!(fixture.hashi.tob.mirror().frontier(0), 21);
        assert_eq!(walk(&fixture, &nonce_key(0, 45)), Some(vec![dealer]));
    }

    #[test]
    fn an_epoch_change_evicts_nonce_buckets_outside_the_live_epochs() {
        let mut fixture = Fixture::new();
        fixture.apply(&tx(vec![root_at(1, 5, None)]));
        fixture.apply(&tx(vec![
            written(nonce_bucket(
                addr(0x91),
                1,
                nonce_key(4, 0),
                certs_table(addr(0x92), None, None, 0),
                Some(presig_seal()),
            )),
            written(nonce_bucket(
                addr(0x93),
                1,
                nonce_key(5, 0),
                certs_table(addr(0x94), None, None, 0),
                None,
            )),
            written(tob_bucket_object(addr(0x95), 1, tob_key(3), None, None, 0)),
        ]));
        assert_eq!(fixture.hashi.tob.buckets().len(), 3);

        fixture.apply(&tx(vec![root_at(2, 6, None)]));

        let buckets = fixture.hashi.tob.buckets();
        assert!(!buckets.contains_key(&nonce_key(4, 0)));
        assert!(buckets.contains_key(&nonce_key(5, 0)));
        assert!(buckets.contains_key(&tob_key(3)));
        assert!(fixture.index.get(&addr(0x91)).is_none());
        assert_eq!(fixture.routing.tob_key_of_table(&addr(0x92)), None);
        assert_eq!(fixture.hashi.tob.mirror().frontier(4), 0);

        fixture.apply(&tx(vec![root_at(3, 6, Some(7))]));
        fixture.apply(&tx(vec![written(nonce_bucket(
            addr(0x96),
            1,
            nonce_key(7, 0),
            certs_table(addr(0x97), None, None, 0),
            None,
        ))]));
        assert!(fixture.hashi.tob.buckets().contains_key(&nonce_key(7, 0)));

        fixture.apply(&tx(vec![root_at(4, 6, None)]));

        assert!(!fixture.hashi.tob.buckets().contains_key(&nonce_key(7, 0)));
        assert!(fixture.index.get(&addr(0x96)).is_none());
        assert!(fixture.hashi.tob.buckets().contains_key(&nonce_key(5, 0)));
    }

    #[test]
    fn a_tracked_bucket_stays_tracked_when_the_window_narrows() {
        let mut fixture = Fixture::new();
        let (first, second) = (addr(0xD1), addr(0xD2));
        fixture.hashi.config.config.insert(
            "nonce_cert_batch_slack".to_string(),
            types::ConfigValue::U64(100),
        );
        fixture.apply(&tx(vec![
            written(nonce_bucket(
                addr(0x91),
                1,
                nonce_key(0, 50),
                certs_table(addr(0x92), Some(first), Some(first), 1),
                None,
            )),
            written(nonce_node(addr(0x93), 1, addr(0x92), first, None, None)),
        ]));
        fixture.hashi.config.config.remove("nonce_cert_batch_slack");

        let out = fixture.apply(&tx(vec![
            written(nonce_bucket(
                addr(0x91),
                2,
                nonce_key(0, 50),
                certs_table(addr(0x92), Some(first), Some(second), 2),
                None,
            )),
            written(nonce_node(
                addr(0x93),
                2,
                addr(0x92),
                first,
                None,
                Some(second),
            )),
            written(nonce_node(
                addr(0x94),
                2,
                addr(0x92),
                second,
                Some(first),
                None,
            )),
            written(nonce_bucket(
                addr(0x95),
                1,
                nonce_key(0, 51),
                certs_table(addr(0x96), None, None, 0),
                None,
            )),
        ]));

        assert_eq!(out.untracked_tob_writes, 1);
        assert_eq!(walk(&fixture, &nonce_key(0, 50)), Some(vec![first, second]));
        assert!(!fixture.hashi.tob.buckets().contains_key(&nonce_key(0, 51)));
        let live = types::LiveEpochs {
            current: 0,
            pending: None,
        };
        assert!(types::in_window(
            &nonce_key(0, u32::MAX - 1),
            u32::MAX,
            live,
            32
        ));
    }

    #[test]
    fn a_single_early_submission_heals_through_the_stream() {
        let mut fixture = Fixture::new();
        let (early, honest) = (addr(0xD1), addr(0xD2));
        let (field, certs, early_node, honest_node) =
            (addr(0x91), addr(0x92), addr(0x93), addr(0x94));
        fixture.apply(&tx(vec![
            written(nonce_bucket(
                field,
                1,
                nonce_key(0, 40),
                certs_table(certs, Some(early), Some(early), 1),
                None,
            )),
            written(nonce_node(early_node, 1, certs, early, None, None)),
        ]));
        fixture.apply(&tx(vec![written(nonce_bucket(
            addr(0x95),
            1,
            nonce_key(0, 10),
            certs_table(addr(0x96), None, None, 0),
            Some(presig_seal()),
        ))]));

        fixture.apply(&tx(vec![
            written(nonce_bucket(
                field,
                2,
                nonce_key(0, 40),
                certs_table(certs, Some(early), Some(honest), 2),
                None,
            )),
            written(nonce_node(early_node, 2, certs, early, None, Some(honest))),
            written(nonce_node(honest_node, 2, certs, honest, Some(early), None)),
        ]));

        assert_eq!(walk(&fixture, &nonce_key(0, 40)), Some(vec![early, honest]));
    }

    #[test]
    fn two_early_submissions_stay_incomplete_until_a_fetch_merges_the_bucket() {
        let mut fixture = Fixture::new();
        let key = nonce_key(0, 40);
        let (a, b, c) = (addr(0xD1), addr(0xD2), addr(0xD3));
        let (field, certs) = (addr(0x91), addr(0x92));
        let (node_a, node_b, node_c) = (addr(0x93), addr(0x94), addr(0x95));
        fixture.apply(&tx(vec![
            written(nonce_bucket(
                field,
                1,
                key,
                certs_table(certs, Some(a), Some(a), 1),
                None,
            )),
            written(nonce_node(node_a, 1, certs, a, None, None)),
        ]));
        fixture.apply(&tx(vec![
            written(nonce_bucket(
                field,
                2,
                key,
                certs_table(certs, Some(a), Some(b), 2),
                None,
            )),
            written(nonce_node(node_a, 2, certs, a, None, Some(b))),
            written(nonce_node(node_b, 2, certs, b, Some(a), None)),
        ]));
        fixture.apply(&tx(vec![written(nonce_bucket(
            addr(0x96),
            1,
            nonce_key(0, 10),
            certs_table(addr(0x97), None, None, 0),
            Some(presig_seal()),
        ))]));
        fixture.apply(&tx(vec![
            written(nonce_bucket(
                field,
                3,
                key,
                certs_table(certs, Some(a), Some(c), 3),
                None,
            )),
            written(nonce_node(node_b, 3, certs, b, Some(a), Some(c))),
            written(nonce_node(node_c, 3, certs, c, Some(b), None)),
        ]));
        assert_eq!(walk(&fixture, &key), None);

        let listed_node = |id, dealer, prev, next| crate::onchain::TobNode {
            id,
            version: 2,
            dealer,
            node: move_types::LinkedTableNode {
                prev,
                next,
                value: dealer_submission(dealer, 1_000),
            },
        };
        let listing = crate::onchain::tob_fetch::Listing {
            field_id: field,
            version: 2,
            field: move_types::Field {
                id: field,
                name: key,
                value: move_types::EpochCertsV1 {
                    epoch: 0,
                    protocol_type: move_types::ProtocolType::NonceGeneration,
                    certs: certs_table(certs, Some(a), Some(b), 2),
                    seal: None,
                },
            },
            nodes: vec![
                listed_node(node_a, a, None, Some(b)),
                listed_node(node_b, b, Some(a), None),
            ],
        };
        let recovered = crate::onchain::tob_fetch::merge_listing(
            &mut fixture.hashi,
            &mut fixture.routing,
            &mut fixture.index,
            listing,
        );

        assert_eq!(recovered, Some(true));
        assert_eq!(walk(&fixture, &key), Some(vec![a, b, c]));
    }

    #[test]
    fn a_merge_whose_epoch_is_no_longer_current_is_dropped() {
        let mut fixture = Fixture::new();
        fixture.apply(&tx(vec![root_at(1, 5, None)]));
        let key = nonce_key(4, 0);
        let listing = crate::onchain::tob_fetch::Listing {
            field_id: addr(0x91),
            version: 1,
            field: move_types::Field {
                id: addr(0x91),
                name: key,
                value: move_types::EpochCertsV1 {
                    epoch: 4,
                    protocol_type: move_types::ProtocolType::NonceGeneration,
                    certs: certs_table(addr(0x92), None, None, 0),
                    seal: None,
                },
            },
            nodes: vec![],
        };
        let index_len = fixture.index.len();

        let merged = crate::onchain::tob_fetch::merge_listing(
            &mut fixture.hashi,
            &mut fixture.routing,
            &mut fixture.index,
            listing,
        );

        assert_eq!(merged, None);
        assert!(fixture.hashi.tob.buckets().is_empty());
        assert_eq!(fixture.index.len(), index_len);
    }

    #[test]
    fn tob_destroy_retires_bucket_nodes_and_routing() {
        let mut fixture = Fixture::new();
        let key = tob_key(7);
        let bucket_field = addr(0x81);
        let (node1, node2) = (addr(0x82), addr(0x83));
        let (d1, d2) = (addr(0xE1), addr(0xA2));

        fixture.apply(&tx(vec![
            written(tob_bucket_object(
                bucket_field,
                1,
                key,
                Some(d1),
                Some(d2),
                2,
            )),
            written(tob_node_object(node1, 1, d1, None, Some(d2))),
            written(tob_node_object(node2, 1, d2, Some(d1), None)),
        ]));
        assert_eq!(fixture.hashi.tob.buckets().len(), 1);

        // A destroy deletes the nodes and the bucket Field in
        // one transaction; the bucket deletion is listed first here to
        // exercise the nodes-after-bucket retirement path.
        let out = fixture.apply(&tx(vec![
            TxChange::Deleted { id: bucket_field },
            TxChange::Deleted { id: node1 },
            TxChange::Deleted { id: node2 },
        ]));
        assert!(out.unrouted.is_empty());
        assert!(fixture.hashi.tob.buckets().is_empty());
        assert!(fixture.index.get(&bucket_field).is_none());
        assert!(fixture.index.get(&node1).is_none());
        assert!(fixture.index.get(&node2).is_none());
        // The table's routing entries are gone: a fresh bucket for a new
        // epoch re-registers cleanly rather than colliding.
        assert_eq!(
            fixture.routing.tob_key_of_table(&tob_certs_table_id()),
            None
        );
    }

    #[test]
    fn address_owned_objects_are_ignored_silently() {
        let mut fixture = Fixture::new();
        let out = fixture.apply(&tx(vec![written(obj(
            tag(Address::TWO, "coin", "Coin", vec![TypeTag::U64]),
            1,
            Owner::Address(addr(0x99)),
            addr(0x71).as_bytes().to_vec(),
        ))]));
        assert!(out.unrouted.is_empty());
        assert!(out.effects.is_empty());
        assert_eq!(fixture.index.len(), 0);
    }

    #[test]
    fn from_proto_rejects_missing_position_or_timestamp() {
        let mut proto_tx = proto::ExecutedTransaction::default();
        let mut effects = proto::TransactionEffects::default();
        let mut status = proto::ExecutionStatus::default();
        status.success = Some(true);
        effects.status = Some(status);
        proto_tx.effects = Some(effects);

        // The bare prost accessors default to zero, and position (0, 0)
        // sits below any delivery ratchet — each missing field must fail
        // the frame instead of silently dropping the transaction.
        assert!(TxView::from_proto(&proto_tx).is_err());
        proto_tx.set_checkpoint(7);
        assert!(TxView::from_proto(&proto_tx).is_err());
        proto_tx.set_transaction_index(0);
        assert!(TxView::from_proto(&proto_tx).is_err());
        proto_tx.timestamp = Some(sui_rpc::proto::timestamp_ms_to_proto(1_234));
        let view = TxView::from_proto(&proto_tx)
            .unwrap()
            .expect("successful transaction decodes to a view");
        assert_eq!(view.position(), (7, 0));
        assert_eq!(view.timestamp_ms, 1_234);
    }

    #[test]
    fn unknown_output_state_feeds_the_unrouted_tripwire() {
        let mut proto_tx = proto::ExecutedTransaction::default();
        let mut status = proto::ExecutionStatus::default();
        status.success = Some(true);
        let mut changed = proto::ChangedObject::default();
        changed.object_id = Some(addr(0x51).to_string());
        // An output state this build does not recognize.
        changed.output_state = Some(999);
        let mut effects = proto::TransactionEffects::default();
        effects.status = Some(status);
        effects.changed_objects.push(changed);
        proto_tx.effects = Some(effects);
        proto_tx.set_checkpoint(7);
        proto_tx.set_transaction_index(0);
        proto_tx.timestamp = Some(sui_rpc::proto::timestamp_ms_to_proto(1_234));

        let view = TxView::from_proto(&proto_tx)
            .unwrap()
            .expect("successful transaction decodes to a view");
        assert_eq!(view.unknown_states.len(), 1);

        let mut fixture = Fixture::new();
        let out = fixture.apply(&view);
        assert_eq!(out.unrouted.len(), 1);
        assert_eq!(out.unrouted[0].0, addr(0x51));
        assert!(out.unrouted[0].1.contains("output_state"));
    }

    /// Move's `submit_committee_handoff` verifies the handoff cert over
    /// a `CommitteeTransitionRequest` rebuilt from the stored on-chain
    /// committee, so the mirror must store the verbatim on-chain
    /// committee in the transition — even when a member's encryption
    /// key bytes do not parse and the enriched view substitutes the
    /// fallback key.
    #[test]
    fn handoff_stores_the_raw_onchain_committee() {
        use fastcrypto::traits::KeyPair as _;
        use fastcrypto::traits::Signer as _;

        let mut fixture = Fixture::new();
        let mut rng = rand::thread_rng();
        let keypair = fastcrypto::bls12381::min_pk::BLS12381KeyPair::generate(&mut rng);

        // 32 bytes that are not a valid ristretto point; Move only
        // asserts the length.
        let junk_key = vec![0xFF; 32];
        let raw_committee = move_types::Committee {
            epoch: 9,
            members: vec![move_types::CommitteeMember {
                validator_address: addr(0x21),
                public_key: fastcrypto::traits::ToFromBytes::as_bytes(keypair.public()).to_vec(),
                encryption_public_key: junk_key.clone(),
                weight: 1,
                extra_fields: move_types::Config::from_entries(vec![]),
            }],
            total_weight: 1,
            config: move_types::Config::from_entries(vec![]),
        };
        let committee_field = obj(
            field_tag(TypeTag::U64, hashi_struct("committee", "Committee", vec![])),
            1,
            Owner::Object(committees_id()),
            bcs::to_bytes(&FieldEnc {
                id: addr(0x22),
                name: 9u64,
                value: raw_committee.clone(),
            })
            .unwrap(),
        );

        let signature: fastcrypto::bls12381::min_pk::BLS12381Signature = keypair.sign(b"handoff");
        let handoff_field = obj(
            field_tag(
                hashi_struct("committee_set", "CommitteeHandoffKey", vec![]),
                hashi_struct("committee_set", "CommitteeHandoff", vec![]),
            ),
            1,
            Owner::Object(committees_id()),
            bcs::to_bytes(&FieldEnc {
                id: addr(0x23),
                name: move_types::CommitteeHandoffKey { epoch: 7 },
                value: move_types::CommitteeHandoff {
                    next_epoch: 9,
                    cert: move_types::CommitteeSignature {
                        epoch: 7,
                        signature: fastcrypto::traits::ToFromBytes::as_bytes(&signature).to_vec(),
                        signers_bitmap: vec![1],
                    },
                },
            })
            .unwrap(),
        );

        let out = fixture.apply(&tx(vec![written(committee_field), written(handoff_field)]));
        assert!(out.unrouted.is_empty(), "unrouted: {:?}", out.unrouted);

        // The enriched view substitutes the fallback key for local use.
        let enriched = fixture.hashi.committees.committees().get(&9).unwrap();
        assert_eq!(
            *enriched.members()[0].encryption_public_key(),
            hashi_types::committee::fallback_encryption_public_key(),
        );

        // The stored transition embeds the verbatim on-chain committee,
        // junk key bytes included — the only payload the cert matches.
        let stored = fixture
            .hashi
            .committees
            .committee_handoffs()
            .get(&7)
            .unwrap();
        assert_eq!(stored.message().new_committee, raw_committee);
        assert_eq!(
            stored.message().new_committee.members[0].encryption_public_key,
            junk_key
        );
    }
}
