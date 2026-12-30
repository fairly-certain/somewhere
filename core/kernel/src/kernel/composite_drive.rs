//! Composite child planning, dispatch, reattachment and stage stepping.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use sw_store::{Full, Txn};

use crate::entry::{
    Accepted, Admitted, Body, Entry, IntentRecorded, NewEntry, Published, ResultError,
    ResultRecorded, Settled,
};
use crate::error::{Code, Refusal};
use crate::generation::Generations;
use crate::id::{DecisionId, OperationId};
use crate::intent::{Intent, Scope};
use crate::kernel::{Abort, Core, Submitted};
use crate::observability::{ChildDispatch, OnRefusal};
use crate::operation::{Operation, fold};
use crate::pipeline::{self, Conclusion};
use crate::principal::IntentKey;
use crate::reason::{self, Persistence};
use crate::state::{EffectClass, Retention, TerminalKind, WaitPolicy, WaitSubject};

/// Whether an Operation was woken by the failed settlement of an Operation it waited on.
/// For composites, waits on the composite's own children are governed by `step_composite`
/// (`CompositeAt::ChildFailed` vs `Planned::wait_for`), whereas waits on non-child Operations
/// (such as a sibling `after` dependency) still cancel the Operation before its effect runs.
pub(super) fn waited_on_a_failure(core: &Core, record: &Operation, is_composite: bool) -> bool {
    core.records.journal(&record.id).is_some_and(|journal| {
        journal.iter().any(|e| {
            if let Body::Admitted(Admitted::Event {
                subject: WaitSubject::OperationSettled(waited_id),
                failed: true,
            }) = &e.body
            {
                !(is_composite && record.children.iter().any(|c| c.id == Some(*waited_id)))
            } else {
                false
            }
        })
    })
}

/// A composite's children: each recorded on the parent before it is dispatched and again
/// with its Operation once accepted, then the parent's wait on their settlement.
pub(crate) fn dispatch_children(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    parent: OperationId,
    now: Timestamp,
) -> Result<(), Abort> {
    // The parent is not in memory until its transaction commits: fold what was appended.
    let journal: Vec<Entry> = core
        .pending
        .iter()
        .filter(|(_, e)| e.operation == parent)
        .map(|(_, e)| e.clone())
        .collect();
    let Ok(record) = fold(&journal) else {
        return Ok(());
    };
    let Some(decl) = core.registry.get(&record.capability).cloned() else {
        return Ok(());
    };
    let Some(composite) = decl.composite.clone() else {
        return Ok(());
    };
    // Children are admitted under the parent, which must be live in memory to Admit; it
    // leaves memory again whatever happens, and enters it for good once the transaction
    // commits.
    core.records.overlay_insert(parent, record.clone());
    let dispatched = dispatch_planned(core, tx, &record, &composite, now);
    core.records.overlay_restore(parent, None);
    dispatched.map(|_| ())
}

/// How a composite's recorded children have ended, as its plan sees them.
pub(super) fn dispatched(
    core: &Core,
    conn: &rusqlite::Connection,
    record: &Operation,
) -> Result<Vec<crate::registry::Dispatched>, Abort> {
    let mut out = Vec::with_capacity(record.children.len());
    for c in &record.children {
        let settled_op =
            c.id.and_then(|id| core.operation_of_conn(conn, id))
                .filter(|r| r.settled());
        let (settled, output) = match settled_op.as_deref() {
            Some(op) => match op.result.as_ref() {
                Some(r) => {
                    let keeps_evidence = core.decl_for(op).is_some_and(|d| d.evidence);
                    let native_ref = op
                        .receipts
                        .last()
                        .and_then(|rc| rc.native.get("artifact"))
                        .and_then(serde_json::Value::as_str);
                    let output =
                        pipeline::hydrate_result_output(conn, r, keeps_evidence, native_ref)?;
                    (Some(r.state), output)
                }
                None => (None, serde_json::Map::new()),
            },
            None => (None, serde_json::Map::new()),
        };
        out.push(crate::registry::Dispatched {
            key: c.key.clone(),
            settled,
            operation: c.id,
            output,
        });
    }
    Ok(out)
}

/// Dispatches every child the composite's plan names that it has not dispatched yet, each
/// recorded on the parent before it is sent and again with its Operation once accepted. A
/// child that waits on siblings stores that wait in the same transaction. When anything
/// was dispatched, the parent stores a wait on every owned child still to settle. A child
/// the Decision refuses refuses the whole transaction: nothing ran. It answers whether it
/// dispatched anything.
pub(super) fn dispatch_planned(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    composite: &crate::registry::Composite,
    now: Timestamp,
) -> Result<bool, Abort> {
    let parent = record.id;
    let arguments = pipeline::hydrate_arguments(tx, &record.arguments)?;
    let lender = crate::lend::lender(core, record, &arguments);
    let dispatched_children = dispatched(core, tx, record)?;
    let planned = (composite.plan)(&arguments, &dispatched_children);
    let plan = planned.children;
    let mut known: BTreeMap<IntentKey, OperationId> = record
        .children
        .iter()
        .filter_map(|c| Some((c.key.clone(), c.id?)))
        .collect();
    let mut sent = Vec::new();
    let mut dispatched_any = false;
    for (index, spec) in plan.iter().enumerate() {
        let carried = pipeline::child_intent(record, spec, index, now)?;
        if known.contains_key(&carried.key) {
            continue;
        }
        let remote = spec.authority.filter(|a| *a != core.daemon);
        let intent = match remote {
            Some(authority) => crate::proxy::carrier(core.daemon, authority, carried)?,
            None => carried,
        };
        let key = intent.key.clone();
        if let Some(total) = planned.stages {
            let completed = u32::try_from(index).unwrap_or(u32::MAX);
            core.append(
                tx,
                vec![crate::composite::progress(
                    record,
                    key.as_str(),
                    completed,
                    total,
                    now,
                )?],
            )?;
        }
        let mut child = crate::entry::ChildRef {
            key: key.clone(),
            capability: spec.capability.clone(),
            id: None,
            background: spec.background,
            authority: remote,
        };
        let recorded = NewEntry::new(
            parent,
            now,
            Body::Admitted(Admitted::Child {
                child: child.clone(),
            }),
        )?;
        core.append(tx, vec![recorded])?;
        let is_waited = planned.wait_for.contains(&key);
        let how = ChildDispatch {
            on_refusal: if is_waited {
                OnRefusal::Settle
            } else {
                OnRefusal::Refuse
            },
            // A child another daemon decides is lent nothing here: this log records only the
            // proxy that carries it.
            lender: lender.as_ref().filter(|_| remote.is_none()),
        };
        let (id, new, live) = match crate::observability::submit_with_cause_opts(
            core,
            tx,
            intent.clone(),
            spec.background,
            None,
            how,
            now,
        ) {
            Ok(Submitted::Accepted { operation, .. }) => {
                let already_settled = core
                    .pending
                    .iter()
                    .any(|(_, e)| e.operation == operation && matches!(e.body, Body::Settled(_)));
                (operation, !already_settled, !already_settled)
            }
            Ok(
                Submitted::Existing { operation }
                | Submitted::Asked { operation, .. }
                | Submitted::Delivered { operation },
            ) => (operation, false, true),
            Err(Abort::Refused(refusal)) if is_waited => {
                let id = record_refused_wait_for_child(
                    core,
                    tx,
                    intent,
                    spec.background,
                    &refusal,
                    now,
                )?;
                (id, false, false)
            }
            Err(err) => return Err(err),
        };
        child.id = Some(id);
        let dispatched = NewEntry::new(parent, now, Body::Admitted(Admitted::Child { child }))?;
        core.append(tx, vec![dispatched])?;
        if new && !spec.after.is_empty() {
            let subjects = spec
                .after
                .iter()
                .map(|sibling| {
                    known
                        .get(sibling)
                        .map(|&id| WaitSubject::OperationSettled(id))
                        .ok_or_else(|| {
                            Abort::from(Refusal::new(
                                Code::Failed,
                                reason::SW_ARGUMENTS_INVALID,
                                format!(
                                    "child {key} waits on {sibling}, which its plan has not dispatched"
                                ),
                            ))
                        })
                })
                .collect::<Result<Vec<_>, Abort>>()?;
            let wait = NewEntry::new(
                id,
                now,
                Body::Admitted(Admitted::Wait {
                    subjects,
                    policy: WaitPolicy::AllSettled,
                    until: None,
                    ask: None,
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )?;
            core.append(tx, vec![wait])?;
        }
        known.insert(key, id);
        dispatched_any = true;
        if live {
            sent.push((id, spec.background));
        }
    }
    let is_live = |id: OperationId| match core.records.get(&id) {
        Some(r) => !r.settled(),
        None => sent.iter().any(|(s, _)| *s == id),
    };
    let earlier = record
        .children
        .iter()
        .filter(|c| !c.background)
        .filter_map(|c| c.id)
        .filter(|id| is_live(*id));
    let waited = planned
        .wait_for
        .iter()
        .filter_map(|k| known.get(k).copied())
        .filter(|id| is_live(*id));
    let mut subjects: Vec<WaitSubject> = Vec::new();
    for id in earlier
        .chain(sent.iter().filter(|(_, b)| !b).map(|(id, _)| *id))
        .chain(waited)
    {
        let subject = WaitSubject::OperationSettled(id);
        if !subjects.contains(&subject) {
            subjects.push(subject);
        }
    }
    if !dispatched_any && subjects.is_empty() {
        return Ok(false);
    }
    if !subjects.is_empty() {
        core.append(
            tx,
            vec![NewEntry::new(
                parent,
                now,
                Body::Admitted(Admitted::Wait {
                    subjects,
                    policy: composite.policy,
                    until: None,
                    ask: None,
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )?],
        )?;
    }
    Ok(true)
}

/// Records an admitted-and-immediately-settled `Failed` child Operation for a `wait_for` child
/// refused at admission/policy/lease stage so the composite's next planning turn observes the
/// failure and can still execute subsequent teardown steps (e.g. `placement.release.v1`).
fn record_refused_wait_for_child(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    mut intent: Intent,
    background: bool,
    refusal: &Refusal,
    now: Timestamp,
) -> Result<OperationId, Abort> {
    let decl = core.decl_of_in(&intent.context, &intent.capability, &intent.principal);
    if let Some(redact) = decl.as_ref().and_then(|d| d.redact.as_ref()) {
        (redact.0)(&mut intent.arguments);
    }
    if let Some(redact) = decl.as_ref().and_then(|d| d.redact_journal.as_ref()) {
        (redact.0)(&mut intent.arguments);
    }
    let effect = decl
        .as_ref()
        .map_or(EffectClass::NonReplayable, |d| d.class());
    let retention = decl.as_ref().map_or(Retention::Full, |d| d.retention);
    let payload_digest = intent.payload_digest().map_err(|e| {
        Abort::from(Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            e.to_string(),
        ))
    })?;
    let id: OperationId = core.new_id(now);
    let decision: DecisionId = core.new_id(now);
    let arguments = pipeline::compact_arguments(
        core,
        tx,
        id,
        &intent.arguments,
        crate::entry::EntryKind::Intent,
        now,
    )?;
    let entries = vec![
        NewEntry::new(
            id,
            now,
            Body::Accepted(Box::new(Accepted {
                decision,
                pinned: Generations::default(),
                principal: intent.principal,
                delegation: intent.delegation,
                key: intent.key,
                capability: intent.capability,
                payload_digest,
                context: intent.context,
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        )?,
        NewEntry::new(
            id,
            now,
            Body::Intent(IntentRecorded {
                effect,
                arguments,
                parent: intent.parent,
                expires: intent.expires,
                leases: Vec::new(),
                restart_limit: None,
                retention,
                background,
                schedule: None,
                owner: None,
            }),
        )?,
        NewEntry::new(
            id,
            now,
            Body::Result(ResultRecorded {
                state: TerminalKind::Failed,
                summary: refusal.message.clone(),
                artifacts: Vec::new(),
                error: Some(ResultError {
                    code: refusal.code,
                    reason: refusal.reason.clone(),
                    message: refusal.message.clone(),
                    chain: Vec::new(),
                    persistence: Persistence::Transient,
                }),
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        )?,
        NewEntry::new(
            id,
            now,
            Body::Published(Published {
                views: vec!["operation".to_owned()],
            }),
        )?,
        NewEntry::new(
            id,
            now,
            Body::Settled(Settled {
                leases_released: Vec::new(),
                resource_generation: None,
            }),
        )?,
    ];
    core.append(tx, entries)?;
    Ok(id)
}

/// Whether `record` is a composite still running whose children it recorded.
pub(super) fn live_composite(core: &Core, record: &Operation) -> bool {
    !record.settled()
        && record.result.is_none()
        && !record.children.is_empty()
        && core
            .registry
            .get(&record.capability)
            .is_some_and(|d| d.composite.is_some())
}

/// Reattaches every live composite's children at the start of an epoch: each child the
/// parent recorded is found by its key under the parent and recorded on the parent again
/// with the Operation found, so the parent names in this epoch the children it waits on and
/// never dispatches one twice. A child recorded without its Operation and not found is
/// dispatched by the next step, by the same key.
pub(super) fn reattach(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    now: Timestamp,
) -> Result<Vec<OperationId>, Abort> {
    let parents: Vec<Operation> = core
        .records
        .values()
        .filter(|r| live_composite(core, r))
        .cloned()
        .collect();
    let mut found = Vec::new();
    let mut entries = Vec::new();
    for parent in parents {
        for child in &parent.children {
            let Some(id) = core.lookup_key_in_tx(tx, &Scope::Child(parent.id), &child.key)? else {
                continue;
            };
            let child = crate::entry::ChildRef {
                id: Some(id),
                ..child.clone()
            };
            entries.push(NewEntry::new(
                parent.id,
                now,
                Body::Admitted(Admitted::Child { child }),
            )?);
            found.push(id);
        }
    }
    core.append(tx, entries)?;
    Ok(found)
}

/// What a composite's plan needs next before composing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlanStep {
    /// Dispatch new children or attach a wait on live `wait_for` children.
    Dispatch,
    /// A `wait_for` child is still live and this composite is already waiting on it.
    Wait,
    /// No new children or live `wait_for` children remain.
    Ready,
}

/// Checks whether the composite's plan names a child it has not dispatched or a live
/// `wait_for` child it must wait on, returning the step together with the set of keys
/// explicitly handled via `Planned::wait_for`.
pub(crate) fn plan_step(
    core: &Core,
    tx: &Txn<'_, Full>,
    record: &Operation,
    composite: &crate::registry::Composite,
    now: Timestamp,
) -> Result<(PlanStep, BTreeSet<IntentKey>), Abort> {
    let arguments = pipeline::hydrate_arguments(tx, &record.arguments)?;
    let dispatched_children = dispatched(core, tx, record)?;
    let planned = (composite.plan)(&arguments, &dispatched_children);
    let handled_keys: BTreeSet<IntentKey> = planned.wait_for.iter().cloned().collect();
    let known: BTreeMap<&IntentKey, OperationId> = record
        .children
        .iter()
        .filter_map(|c| Some((&c.key, c.id?)))
        .collect();
    for (index, spec) in planned.children.iter().enumerate() {
        let intent = pipeline::child_intent(record, spec, index, now)?;
        if !known.contains_key(&intent.key) {
            return Ok((PlanStep::Dispatch, handled_keys));
        }
    }
    let has_live_waited = planned.wait_for.iter().any(|k| match known.get(k) {
        Some(&id) => !core.operation_of_conn(tx, id).is_some_and(|r| r.settled()),
        None => record
            .children
            .iter()
            .any(|c| &c.key == k && c.id.is_none()),
    });
    if has_live_waited {
        return Ok((
            if record.waiting.is_none() {
                PlanStep::Dispatch
            } else {
                PlanStep::Wait
            },
            handled_keys,
        ));
    }
    Ok((PlanStep::Ready, handled_keys))
}

/// What a step does with a composite between its stages.
pub(super) enum CompositeStep {
    /// It acted, or has nothing to do until a later step.
    Done,
    /// Its plan names a child to dispatch, in its own transaction after this one.
    Dispatch,
    /// Its children settled: its own effect runs.
    Compose,
}

/// One step of a composite between its stages, by where it stands
/// ([`crate::composite::CompositeAt`]) and whether this process schedules it
/// ([`crate::composite::Scheduler`]).
pub(super) fn step_composite(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    record: &Operation,
    composite: &crate::registry::Composite,
    now: Timestamp,
) -> Result<CompositeStep, Abort> {
    use crate::composite::{self, CompositeAt, Scheduler};
    let at = composite::at(core, tx, record, composite, now)?;
    match Scheduler::of(core, record) {
        // Lost: nothing runs until it has work, and then it resumes before anything else.
        Scheduler::Lost if at == CompositeAt::Waiting => return Ok(CompositeStep::Done),
        Scheduler::Lost => {
            if composite::resume(core, tx, record, now)? {
                composite::apply_steers(core, tx, record, at.idle(), now)?;
            }
            return Ok(CompositeStep::Done);
        }
        Scheduler::Live => {}
    }
    if composite::apply_steers(core, tx, record, at.idle(), now)? {
        // The next step reads the arguments the steers left.
        return Ok(CompositeStep::Done);
    }
    match at {
        CompositeAt::ChildFailed(failed) => {
            let aborted = Conclusion::failed(
                TerminalKind::Cancelled,
                Code::Failed,
                reason::SW_CANCELLED,
                "a sibling failed",
            );
            for child in core.live_children(record) {
                core.abort(tx, child, &aborted, None, now)?;
            }
            core.conclude(tx, record.id, failed.conclusion(), now)?;
            Ok(CompositeStep::Done)
        }
        CompositeAt::Dispatch => Ok(CompositeStep::Dispatch),
        CompositeAt::Waiting => Ok(CompositeStep::Done),
        CompositeAt::Compose => {
            let arguments = pipeline::hydrate_arguments(tx, &record.arguments)?;
            let dispatched_children = dispatched(core, tx, record)?;
            let planned = (composite.plan)(&arguments, &dispatched_children);
            if let Some(total) = planned.stages {
                core.append(
                    tx,
                    vec![composite::progress(record, "done", total, total, now)?],
                )?;
            }
            Ok(CompositeStep::Compose)
        }
    }
}
