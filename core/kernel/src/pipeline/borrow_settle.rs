//! Lifecycle, `OutcomeUnknown` (F192) lease-retention, and resource-scoped generation
//! advance helpers for unfenced ancestor Lease borrowing and `host.invoke` spawned children.

use std::collections::BTreeSet;

use jiff::Timestamp;

use crate::entry::{Admitted as Admitted_, Body, EntryKind, EntryRef, NewEntry, ResultError};
use crate::error::Code;
use crate::id::{LeaseId, OperationId};
use crate::kernel::{Abort, Core};
use crate::lease::{Mode, ResourceKind};
use crate::operation::Operation;
use crate::pipeline::{Conclusion, ResourceDisposition};
use crate::reason;
use crate::state::{EffectClass, TerminalKind, WaitPolicy, WaitSubject};

/// Purpose marker on `Admitted::Wait` when a child waits for a sibling borrower to settle
/// before borrowing an ancestor's exclusive Lease.
pub(crate) const BORROWER_WAIT_PURPOSE: &str = "waiting for sibling borrower to settle";

/// Purpose marker on `Admitted::Wait` when a parent waits for its spawned `host.invoke`
/// children to settle before publishing its result and releasing its exclusive Leases.
pub(crate) const SPAWNED_CHILDREN_WAIT_PURPOSE: &str = "waiting for spawned children to settle";

/// Durable purpose marker on `Admitted::Wait` when a timed-out parent (`SW_EFFECT_TIMEOUT`)
/// defers its conclusion until live spawned children settle, so a crash + reopen cannot
/// replay the timed-out read once those children finish.
pub(crate) const TIMED_OUT_CHILDREN_WAIT_PURPOSE: &str =
    "waiting for spawned children to settle after effect timeout";

/// Wait entry on a sibling borrower's settlement (`operation:<sib>:settled`).
pub(crate) fn borrower_wait(
    operation: OperationId,
    sibling: OperationId,
    now: Timestamp,
) -> Result<NewEntry, Abort> {
    Ok(NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted_::Wait {
            subjects: vec![WaitSubject::OperationSettled(sibling)],
            policy: WaitPolicy::Any,
            until: None,
            ask: None,
            interaction: None,
            deadline: None,
            purpose: Some(BORROWER_WAIT_PURPOSE.to_owned()),
        }),
    )?)
}

/// Maximum number of live child `OperationId`s embedded in a single `SPAWNED_CHILDREN_WAIT_PURPOSE`
/// `Admitted::Wait` entry so the entry stays safely below `MAX_PAYLOAD` (4 KiB). When more children
/// are live, waking re-queries `live_children_of` and emits the next bounded batch until all settle.
pub(crate) const MAX_CHILD_WAIT_SUBJECTS: usize = 32;

/// Wait entry holding a parent Operation open until a bounded batch of live spawned children settles.
pub(crate) fn spawned_children_wait_with_purpose(
    operation: OperationId,
    children: Vec<OperationId>,
    purpose: &str,
    now: Timestamp,
) -> Result<NewEntry, Abort> {
    Ok(NewEntry::new(
        operation,
        now,
        Body::Admitted(Admitted_::Wait {
            subjects: children
                .into_iter()
                .take(MAX_CHILD_WAIT_SUBJECTS)
                .map(WaitSubject::OperationSettled)
                .collect(),
            policy: WaitPolicy::AllSettled,
            until: None,
            ask: None,
            interaction: None,
            deadline: None,
            purpose: Some(purpose.to_owned()),
        }),
    )?)
}

/// Whether `operation` has already appended `Body::Settled` in the uncommitted `core.pending`
/// buffer of the active transaction.
pub(crate) fn settled_in_pending(core: &Core, operation: OperationId) -> bool {
    core.pending
        .iter()
        .any(|(_, e)| e.operation == operation && matches!(e.body, Body::Settled(_)))
}

/// Whether `operation` stands with an unresolved unknown outcome in either `core.pending` (the
/// active transaction) or `core.records` (already committed).
pub(crate) fn op_outcome_unknown(core: &Core, operation: OperationId) -> bool {
    let effect = core
        .records
        .get(&operation)
        .map_or(EffectClass::NonReplayable, |r| r.effect);
    for (_, entry) in core.pending.iter().rev() {
        if entry.operation != operation {
            continue;
        }
        match &entry.body {
            Body::Admitted(Admitted_::Reopen { .. }) => return false,
            Body::Result(res) => return res.outcome_unknown_of(effect),
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::EffectBegun(_)
            | Body::Receipt(_)
            | Body::Published(_)
            | Body::Settled(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => {}
        }
    }
    core.records
        .get(&operation)
        .is_some_and(|r| r.settled() && r.outcome_unknown())
}

fn entry_borrows_lease(body: &Body, lease_id: LeaseId) -> bool {
    match body {
        Body::Accepted(a) => a.borrowed_leases.contains(&lease_id),
        Body::Admitted(
            Admitted_::Acquire {
                borrowed_leases, ..
            }
            | Admitted_::Answer {
                borrowed_leases, ..
            },
        ) => borrowed_leases.contains(&lease_id),
        Body::Intent(_)
        | Body::Admitted(_)
        | Body::EffectBegun(_)
        | Body::Receipt(_)
        | Body::Result(_)
        | Body::Published(_)
        | Body::Settled(_)
        | Body::Note(_)
        | Body::Resnapshot(_) => false,
    }
}

/// First open sibling/cousin borrower of `lease_id` outside `ancestors` and `holder`, inspecting
/// both `core.records` (excluding operations already settled in `core.pending`) and uncommitted
/// acquisitions in `core.pending` so multiple waiters waking in one transaction serialize strictly.
pub(crate) fn active_sibling_borrower(
    core: &Core,
    lease_id: LeaseId,
    holder: OperationId,
    ancestors: &[OperationId],
) -> Option<OperationId> {
    if let Some(id) = core
        .records
        .values()
        .find(|other| {
            other.id != holder
                && !ancestors.contains(&other.id)
                && !other.settled()
                && other.borrowed_leases.contains(&lease_id)
                && !settled_in_pending(core, other.id)
        })
        .map(|other| other.id)
    {
        return Some(id);
    }
    core.pending.iter().find_map(|(_, entry)| {
        (entry.operation != holder
            && !ancestors.contains(&entry.operation)
            && entry_borrows_lease(&entry.body, lease_id)
            && !settled_in_pending(core, entry.operation))
        .then_some(entry.operation)
    })
}

/// Returns the first descendant Operation that borrowed `lease_id` and ended with an unresolved
/// unknown outcome (F192), inspecting both committed `core.records` and uncommitted `core.pending`.
pub(crate) fn unresolved_unknown_borrower(core: &Core, lease_id: LeaseId) -> Option<OperationId> {
    if let Some(id) = core.records.borrowed_by(&lease_id).and_then(|borrowers| {
        borrowers
            .iter()
            .copied()
            .find(|&id| op_outcome_unknown(core, id))
    }) {
        return Some(id);
    }
    core.pending.iter().find_map(|(_, entry)| {
        (entry_borrows_lease(&entry.body, lease_id) && op_outcome_unknown(core, entry.operation))
            .then_some(entry.operation)
    })
}

/// Whether any descendant Operation that borrowed `lease_id` settled with an unknown outcome
/// (F192), so the ancestor Lease must NOT be released automatically until resolved.
pub(crate) fn has_unresolved_unknown_borrower(core: &Core, lease_id: LeaseId) -> bool {
    unresolved_unknown_borrower(core, lease_id).is_some()
}

/// Whether any non-background descendant of `parent` (composite or `host.invoke` spawned)
/// ended with an unknown outcome, inspecting both committed `core.records` and `core.pending`.
pub(crate) fn has_unknown_descendant(core: &Core, parent: OperationId) -> bool {
    let mut visited = BTreeSet::new();
    let mut stack = vec![parent];
    while let Some(current) = stack.pop() {
        if let Some(record) = core.records.get(&current) {
            for child in record
                .children
                .iter()
                .filter(|c| !c.background)
                .filter_map(|c| c.id)
            {
                if visited.insert(child) {
                    if op_outcome_unknown(core, child) {
                        return true;
                    }
                    stack.push(child);
                }
            }
        }
        if let Some(spawned) = core.spawned_children.get(&current) {
            for &child in spawned {
                if visited.insert(child) {
                    let is_bg = core.records.get(&child).is_some_and(|r| r.background);
                    if !is_bg && op_outcome_unknown(core, child) {
                        return true;
                    }
                    stack.push(child);
                }
            }
        }
    }
    false
}

/// Upgrades `conclusion` to F192 `OutcomeUnknown` (`ResourceDisposition::Keep`) if any
/// non-background descendant of `operation` settled with an unknown outcome and `conclusion`
/// does not already carry an unknown outcome or keep its Lease.
pub(crate) fn upgrade_if_unknown_descendant(
    core: &Core,
    operation: OperationId,
    conclusion: Conclusion,
) -> Conclusion {
    if has_unknown_descendant(core, operation)
        && !conclusion.resource.is_keep()
        && conclusion.state != TerminalKind::OutcomeUnknown
        && conclusion
            .error
            .as_ref()
            .is_none_or(|e| e.code != Code::OutcomeUnknown)
    {
        child_unknown_conclusion(core, operation, Some(conclusion))
    } else {
        conclusion
    }
}

/// Upgrades a parent's conclusion to `OutcomeUnknown` (`ResourceDisposition::Keep`, F192) when
/// a spawned descendant ended with an unknown outcome, preserving any receipt/artifacts.
pub(crate) fn child_unknown_conclusion(
    core: &Core,
    operation: OperationId,
    base: Option<Conclusion>,
) -> Conclusion {
    let last_entry = crate::kernel::last_begun(core, operation).map(|(seq, _)| EntryRef {
        seq,
        kind: EntryKind::EffectBegun,
    });
    let (receipt, artifacts) = match base {
        Some(c) => (c.receipt, c.artifacts),
        None => (None, Vec::new()),
    };
    Conclusion {
        state: TerminalKind::Failed,
        error: Some(ResultError {
            code: Code::OutcomeUnknown,
            reason: reason::SW_CHILD_FAILED,
            message: "a spawned child ended with an unknown outcome; the parent's exclusive Lease stays held until resolved".into(),
            chain: Vec::new(),
            persistence: crate::reason::Persistence::Transient,
        }),
        receipt,
        last_entry,
        resource: ResourceDisposition::Keep,
        stated: None,
        artifacts,
        stepped_workspace: None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashedChildWaitKind {
    NonReplayableInterrupted,
    EffectTimedOut,
}

fn crashed_waiting_on_children_kind(
    core: &Core,
    record: &Operation,
) -> Option<CrashedChildWaitKind> {
    if !record.awaiting || record.waiting.is_some() || record.result.is_some() {
        return None;
    }
    if core.pending_conclusions.contains_key(&record.id) {
        return None;
    }
    let last_purpose = core.records.journal(&record.id).and_then(|journal| {
        journal.iter().rev().find_map(|e| match &e.body {
            Body::Admitted(Admitted_::Wait { purpose, .. }) => purpose.as_deref(),
            Body::Accepted(_)
            | Body::Intent(_)
            | Body::Admitted(_)
            | Body::EffectBegun(_)
            | Body::Receipt(_)
            | Body::Result(_)
            | Body::Published(_)
            | Body::Settled(_)
            | Body::Note(_)
            | Body::Resnapshot(_) => None,
        })
    })?;
    if last_purpose == TIMED_OUT_CHILDREN_WAIT_PURPOSE {
        return Some(CrashedChildWaitKind::EffectTimedOut);
    }
    if last_purpose == SPAWNED_CHILDREN_WAIT_PURPOSE && record.effect == EffectClass::NonReplayable
    {
        return Some(CrashedChildWaitKind::NonReplayableInterrupted);
    }
    None
}

/// Computes the borrowed ancestor Leases whose Generation should advance to `generation` when
/// `operation` settles, scoped strictly to `operation`'s unambiguous write target `(kind, id)`
/// and enforcing monotonic advancement (`generation >= lease.resource.generation`).
pub(crate) fn scoped_borrowed_advances(
    core: &Core,
    operation: OperationId,
    generation: u64,
    stepped_workspace: Option<&str>,
) -> Vec<LeaseId> {
    let Some(record) = core.records.get(&operation) else {
        return Vec::new();
    };
    if record.borrowed_leases.is_empty() {
        return Vec::new();
    }
    let target: Option<(ResourceKind, String)> = if let Some(ws) = stepped_workspace {
        Some((ResourceKind::Workspace, ws.to_owned()))
    } else if let Some(decl) = core.decl_for(record) {
        let machines = crate::pipeline::machine_names(core);
        let mut targets: Vec<(ResourceKind, String)> = Vec::new();
        for lease_decl in &decl.leases {
            if lease_decl.mode == Mode::CompatibleRead {
                continue;
            }
            if let Some(id) =
                lease_decl.resource_in_context(&record.arguments, &machines, &record.context)
            {
                let key = (
                    lease_decl.kind,
                    core.leases.held_key_owned(lease_decl.kind, id),
                );
                if !targets.contains(&key) {
                    targets.push(key);
                }
            }
        }
        if targets.len() == 1 {
            targets.pop()
        } else {
            // Multiple declared exclusive Leases: disambiguate via `decl.resource` if it names
            // exactly one resource matching a declared exclusive Lease.
            let named =
                crate::pipeline::resources_in(&machines, &decl, &record.arguments, &record.context);
            if let [single] = named.as_slice() {
                let matching: Vec<(ResourceKind, String)> = targets
                    .into_iter()
                    .filter(|(kind, id)| id == core.leases.held_key(*kind, single))
                    .collect();
                if matching.len() == 1 {
                    matching.into_iter().next()
                } else {
                    None
                }
            } else {
                None
            }
        }
    } else {
        None
    };

    let Some((target_kind, target_id)) = target else {
        return Vec::new();
    };
    record
        .borrowed_leases
        .iter()
        .copied()
        .filter(|id| {
            core.leases.find(*id).is_some_and(|l| {
                !l.fenced
                    && l.mode != Mode::CompatibleRead
                    && l.resource.kind == target_kind
                    && l.resource.id == target_id
                    && generation >= l.resource.generation
            })
        })
        .collect()
}

/// Live, non-background children of `record` (composite children and `host.invoke` spawned),
/// excluding children that have already appended `Body::Settled` in `core.pending`.
pub(crate) fn live_children_of(core: &Core, record: &Operation) -> Vec<OperationId> {
    let mut ids: Vec<OperationId> = record
        .children
        .iter()
        .filter(|c| !c.background)
        .filter_map(|c| c.id)
        .filter(|id| {
            !settled_in_pending(core, *id) && core.records.get(id).is_some_and(|r| !r.settled())
        })
        .collect();
    if let Some(spawned) = core.spawned_children.get(&record.id) {
        for &id in spawned {
            if !ids.contains(&id)
                && !settled_in_pending(core, id)
                && core
                    .records
                    .get(&id)
                    .is_some_and(|r| !r.background && !r.settled())
            {
                ids.push(id);
            }
        }
    }
    ids
}

/// Defers `operation`'s conclusion with a spawned-children wait if any non-background children
/// are still live; otherwise concludes immediately.
pub(crate) fn conclude_or_defer_for_children(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    operation: OperationId,
    conclusion: Conclusion,
    now: Timestamp,
) -> Result<(), Abort> {
    if let Some(record) = core.records.get(&operation).cloned()
        && !crate::schedule::recurs(&record)
    {
        let live = live_children_of(core, &record);
        if !live.is_empty() {
            let purpose = if conclusion
                .error
                .as_ref()
                .is_some_and(|e| e.reason == reason::SW_EFFECT_TIMEOUT)
            {
                TIMED_OUT_CHILDREN_WAIT_PURPOSE
            } else {
                SPAWNED_CHILDREN_WAIT_PURPOSE
            };
            let wait = spawned_children_wait_with_purpose(operation, live, purpose, now)?;
            core.append(tx, vec![wait])?;
            core.pending_conclusions.insert(operation, conclusion);
            return Ok(());
        }
    }
    core.conclude(tx, operation, conclusion, now)
}

/// Advances a parent holding a deferred conclusion once its spawned children settle.
pub(crate) fn step_pending_conclusion(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<bool, Abort> {
    let op = record.id;
    let Some(pending) = core.pending_conclusions.get(&op).cloned() else {
        return Ok(false);
    };
    let live = live_children_of(core, record);
    if !live.is_empty() {
        let purpose = if pending
            .error
            .as_ref()
            .is_some_and(|e| e.reason == reason::SW_EFFECT_TIMEOUT)
        {
            TIMED_OUT_CHILDREN_WAIT_PURPOSE
        } else {
            SPAWNED_CHILDREN_WAIT_PURPOSE
        };
        let wait = spawned_children_wait_with_purpose(op, live, purpose, now)?;
        core.append(tx, vec![wait])?;
        return Ok(true);
    }
    core.conclude(tx, op, pending, now)?;
    core.pending_conclusions.remove(&op);
    Ok(true)
}

/// Handles a parent woken from a deferred child-settlement wait after a daemon crash (either a
/// non-replayable parent or a timed-out effect whose deferred `SW_EFFECT_TIMEOUT` was journaled).
pub(crate) fn step_crashed_waiting_on_children(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<bool, Abort> {
    let Some(kind) = crashed_waiting_on_children_kind(core, record) else {
        return Ok(false);
    };
    let op = record.id;
    let live = live_children_of(core, record);
    if !live.is_empty() {
        let purpose = match kind {
            CrashedChildWaitKind::EffectTimedOut => TIMED_OUT_CHILDREN_WAIT_PURPOSE,
            CrashedChildWaitKind::NonReplayableInterrupted => SPAWNED_CHILDREN_WAIT_PURPOSE,
        };
        let wait = spawned_children_wait_with_purpose(op, live, purpose, now)?;
        core.append(tx, vec![wait])?;
        return Ok(true);
    }
    let ended = if has_unknown_descendant(core, op) {
        child_unknown_conclusion(core, op, None)
    } else {
        let mut concluded = match kind {
            CrashedChildWaitKind::EffectTimedOut => Conclusion::failed(
                TerminalKind::Failed,
                Code::Failed,
                reason::SW_EFFECT_TIMEOUT,
                "effect timed out while waiting on spawned children",
            ),
            CrashedChildWaitKind::NonReplayableInterrupted => Conclusion::failed(
                TerminalKind::Failed,
                Code::OutcomeUnknown,
                reason::SW_EFFECT_INTERRUPTED,
                "a process loss interrupted a non-replayable parent while waiting on spawned children",
            ),
        };
        concluded.last_entry = crate::kernel::last_begun(core, op).map(|(seq, _)| EntryRef {
            seq,
            kind: EntryKind::EffectBegun,
        });
        concluded
    };
    core.conclude(tx, op, ended, now)?;
    Ok(true)
}

/// An Operation whose Lease or sibling borrower wait woke takes its Leases now, or waits again.
pub(crate) fn acquire_after_wait(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    decl: &crate::registry::CapabilityDecl,
    now: Timestamp,
) -> Result<(), Abort> {
    let plan = crate::pipeline::plan_leases(
        core,
        tx,
        decl,
        &record.arguments,
        &record.context,
        record.pinned.resource,
        record.id,
        &record.principal,
        record.parent,
        now,
    );
    match plan {
        Ok(super::borrow::LeasePlan::Free { requests, borrowed }) => {
            let (leases, owner) = crate::pipeline::take_leases(core, tx, requests, now)?;
            let entry = NewEntry::new(
                record.id,
                now,
                Body::Admitted(Admitted_::Acquire {
                    leases: leases.iter().map(|h| h.lease).collect(),
                    borrowed_leases: borrowed,
                    owner,
                }),
            )?;
            core.append(tx, vec![entry])?;
            Ok(())
        }
        Ok(super::borrow::LeasePlan::Wait(super::borrow::WaitTarget::Lease(lease))) => {
            let wait = crate::pipeline_settle::lease_wait(record.id, lease, now)?;
            core.append(tx, vec![wait])?;
            core.leases.wait(tx, lease, record.id)?;
            Ok(())
        }
        Ok(super::borrow::LeasePlan::Wait(super::borrow::WaitTarget::Borrower(sibling))) => {
            let wait = borrower_wait(record.id, sibling, now)?;
            core.append(tx, vec![wait])?;
            Ok(())
        }
        Err(refusal) => core.conclude(
            tx,
            record.id,
            Conclusion::failed(
                TerminalKind::Failed,
                refusal.code,
                refusal.reason,
                refusal.message,
            ),
            now,
        ),
    }
}

/// What a retried call reaches: the key of `principal`'s latest root Operation of `capability`
/// with `arguments`, while in flight or once succeeded with no other write since.
pub(crate) fn retried_write(
    core: &Core,
    principal: &crate::principal::Principal,
    capability: &crate::principal::CapabilityName,
    arguments: &serde_json::Value,
) -> (Option<crate::principal::IntentKey>, Option<OperationId>) {
    let payload = serde_json::json!({"capability": capability.as_str(), "arguments": arguments});
    let Ok(digest) = sw_digest::digest_value::<sw_digest::Payload>(&payload) else {
        return (None, None);
    };
    let mut writes: Vec<&Operation> = core
        .records
        .values()
        .filter(|r| {
            &r.principal == principal
                && r.parent.is_none()
                && r.effect != EffectClass::RepeatableRead
        })
        .collect();
    writes.sort_by_key(|r| r.cursor);
    let latest = writes.last().map(|r| r.id);
    let same = writes
        .iter()
        .rev()
        .find(|r| &r.capability == capability && r.payload_digest == digest);
    let retried = same.and_then(|r| {
        let in_flight = !r.settled();
        let succeeded =
            r.state == crate::state::OperationState::Settled(crate::state::Terminal::Succeeded);
        (in_flight || (succeeded && Some(r.id) == latest)).then(|| r.key.clone())
    });
    (retried, latest)
}
