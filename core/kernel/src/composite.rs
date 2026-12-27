//! A composite's lifecycle as the step loop drives it (kernel.md, Operation; scenario S12).
//!
//! Three state machines, each an enum with named transitions:
//!
//! - [`CompositeAt`] is where a live composite stands when a step looks at it, decided once
//!   from its record and its children: a child failed, its plan names a child to dispatch,
//!   a child is in flight, or every child settled and its own effect composes the result.
//!   The step does what the variant names and nothing else.
//! - [`Scheduler`] is whether this process schedules the composite. A composite runs no
//!   effect while it waits on its children: the kernel schedules it. A process loss, or a
//!   worker loss the sweep plants, loses that scheduling. A lost composite does nothing
//!   until it next has work, a child settled or a stage to dispatch; it then resumes, which
//!   records a `resume` entry counting the loss against its restart limit, as an effect's
//!   `effect_begun` would.
//! - [`CancelledAt`] is where a cancelled composite that owns a cleanup stands: its
//!   children still settling after the cancel, its cleanup child in flight, or everything
//!   settled and its cleanup plan saying what is left: nothing, a cleanup child to dispatch
//!   once, or the cancelled result that names what the cleanup left. A create cancelled
//!   after its machine stage booted the machine stops it this way and never deletes it;
//!   undo deletes it.
//!
//! Steers and queues admitted to a composite apply on the step loop, never while its own
//! effect runs: a steer at any boundary at which the composite's scheduler is live, a queue
//! only at idle, when no child is in flight. Each applied entry carries the whole arguments
//! after the change, so a stage dispatched later reads them. A composite that resumes
//! applies what was admitted while it was lost first.

use jiff::Timestamp;
use serde_json::Value;

use crate::attempt::RestartCount;
use crate::effect::ChildOutcome;
use crate::entry::{Admitted, Applied, Body, NewEntry};
use crate::error::Code;
use crate::kernel::{Abort, Core};
use crate::operation::Operation;
use crate::pipeline::{self, Conclusion};
use crate::principal::IntentKey;
use crate::reason;
use crate::registry::{CLEANUP_KEY, Cancelled, ChildSpec, Cleanup, CleanupPlan, Composite};
use crate::state::{OperationState, Terminal, TerminalKind};

/// Where a live composite stands at a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CompositeAt {
    /// A child it owns ended other than succeeded: its live children are aborted
    /// bottom-up and it fails, naming the child and the child's own error.
    ChildFailed(Failed),
    /// Its plan names a child it has not dispatched: the step dispatches it, in its own
    /// transaction, once any queue has applied.
    Dispatch,
    /// A child it dispatched is in flight: a steer applies here and a queue waits.
    Waiting,
    /// Every child settled and the plan names no more: its own effect composes the result.
    Compose,
}

/// A child that ended other than succeeded: its key, its terminal state and error, and
/// whether its outcome is unknown, which the composite takes (F192).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failed {
    key: IntentKey,
    state: TerminalKind,
    error: Option<crate::entry::ResultError>,
    unknown: bool,
}

impl Failed {
    /// The composite's own failure, naming the child.
    pub(crate) fn conclusion(&self) -> Conclusion {
        child_failed(&self.key, self.state, self.error.as_ref(), self.unknown)
    }
}

impl CompositeAt {
    /// Whether the composite is idle: no child of it is in flight, so a queue applies.
    pub(crate) fn idle(&self) -> bool {
        matches!(self, CompositeAt::Dispatch | CompositeAt::Compose)
    }
}

/// Whether this process schedules a composite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheduler {
    Live,
    /// Lost with a process or a worker: nothing of the composite runs until it resumes.
    Lost,
}

impl Scheduler {
    pub(crate) fn of(core: &Core, record: &Operation) -> Scheduler {
        if core.lost.contains(&record.id) {
            Scheduler::Lost
        } else {
            Scheduler::Live
        }
    }
}

/// Where `record` stands, from its children and its plan.
pub(crate) fn at(
    core: &Core,
    tx: &sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    composite: &Composite,
    now: Timestamp,
) -> Result<CompositeAt, Abort> {
    let (plan_step_res, handled_keys) = crate::kernel::plan_step(core, tx, record, composite, now)?;
    let mut unsettled = false;
    let mut failed = None;
    let mut handled_unknown = None;
    for child in record.children.iter().filter(|c| !c.background) {
        let handled = handled_keys.contains(&child.key);
        match child.id.and_then(|id| core.operation_of_conn(tx, id)) {
            Some(c) => match &c.state {
                OperationState::Settled(Terminal::Succeeded) => {}
                OperationState::Settled(other) => {
                    let at = CompositeAt::ChildFailed(Failed {
                        key: child.key.clone(),
                        state: other.kind(),
                        error: c.result.as_ref().and_then(|r| r.error.clone()),
                        unknown: c.outcome_unknown(),
                    });
                    if handled {
                        // A child explicitly monitored via `Planned::wait_for` lets the
                        // planner dispatch teardown/next-cleanup steps and lets `Compose`
                        // return its typed error; F192 `OutcomeUnknown` still propagates
                        // once teardown completes.
                        if c.outcome_unknown() && handled_unknown.is_none() {
                            handled_unknown = Some(at);
                        }
                        continue;
                    }
                    // A composite that waits for every child lets the others finish: a
                    // fork's copy that fails does not undo the copies beside it. It names
                    // the first child that failed, or the first whose outcome is unknown.
                    if composite.policy != crate::state::WaitPolicy::AllSettled {
                        return Ok(at);
                    }
                    if c.outcome_unknown()
                        && !matches!(
                            failed,
                            Some(CompositeAt::ChildFailed(Failed { unknown: true, .. }))
                        )
                    {
                        failed = Some(at);
                    } else {
                        failed.get_or_insert(at);
                    }
                }
                OperationState::Live(_) => unsettled = true,
            },
            None => unsettled = true,
        }
    }
    if let Some(at) = failed
        && !unsettled
    {
        return Ok(at);
    }
    match plan_step_res {
        crate::kernel::PlanStep::Dispatch => return Ok(CompositeAt::Dispatch),
        crate::kernel::PlanStep::Wait => return Ok(CompositeAt::Waiting),
        crate::kernel::PlanStep::Ready => {}
    }
    if unsettled {
        return Ok(CompositeAt::Waiting);
    }
    if let Some(at) = handled_unknown {
        return Ok(at);
    }
    Ok(CompositeAt::Compose)
}

/// The transition `Lost → Live`: records the resume, counting the loss, or ends the
/// composite `faulted` at its restart limit. Answers whether the composite still runs.
pub(crate) fn resume(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    now: Timestamp,
) -> Result<bool, Abort> {
    core.lost.remove(&record.id);
    if record.restart_limit.reached(record.restarts) {
        let faulted = Conclusion::failed(
            TerminalKind::Faulted,
            Code::RestartLimit,
            reason::SW_RESTART_LIMIT,
            format!(
                "faulted after {} resumes of its scheduling",
                record.restarts.get()
            ),
        );
        for child in core.live_children(record) {
            core.abort(tx, child, &faulted, None, now)?;
        }
        core.conclude(tx, record.id, faulted, now)?;
        return Ok(false);
    }
    let entry = NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Resume {
            restart: RestartCount::new(record.restarts.get() + 1),
        }),
    )?;
    core.append(tx, vec![entry])?;
    Ok(true)
}

/// Applies the composite's pending steers, and its pending queues when it is `idle`, each
/// as an applied entry with the whole arguments after it. Answers whether any applied.
pub(crate) fn apply_steers(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    idle: bool,
    now: Timestamp,
) -> Result<bool, Abort> {
    if record.pending.is_empty() {
        return Ok(false);
    }
    let mut arguments = pipeline::hydrate_arguments(tx, &record.arguments)?;
    let mut entries = Vec::new();
    for pending in &record.pending {
        if pending.queue && !idle {
            continue;
        }
        pipeline::merge(&mut arguments, &pending.arguments);
        let stored = pipeline::compact_arguments(
            core,
            tx,
            record.id,
            &arguments,
            crate::entry::EntryKind::Admitted,
            now,
        )?;
        let applied = if pending.queue {
            Admitted::Queue {
                key: pending.key.clone(),
                arguments: stored,
                applied: Some(Applied::Idle),
            }
        } else {
            Admitted::Steer {
                key: pending.key.clone(),
                arguments: stored,
                applied: Some(Applied::Boundary),
            }
        };
        entries.push(NewEntry::new(record.id, now, Body::Admitted(applied))?);
    }
    let any = !entries.is_empty();
    core.append(tx, entries)?;
    Ok(any)
}

const CONTEXT_BOUNDARY_REASON: &str = "SW_CONTEXT_BOUNDARY_VIOLATION";

/// The failure of a composite whose child `key` ended `state`, carrying the child's own
/// reason and message, as Go's `childFailed` does, so the composite's result names why and
/// what to do instead. A child whose outcome is `unknown` gives its unknown to the
/// composite: the code `outcome-unknown`, so the composite keeps what it holds (F192).
/// A child refused with `SW_CONTEXT_BOUNDARY_VIOLATION` propagates that reason and message
/// directly so callers see the boundary violation rather than a generic `SW_CHILD_FAILED`.
pub(crate) fn child_failed(
    key: &IntentKey,
    state: TerminalKind,
    error: Option<&crate::entry::ResultError>,
    unknown: bool,
) -> Conclusion {
    if !unknown
        && let Some(e) = error
        && e.reason.as_str() == CONTEXT_BOUNDARY_REASON
    {
        return Conclusion::failed(
            TerminalKind::Failed,
            Code::Failed,
            e.reason.clone(),
            e.message.clone(),
        );
    }
    let ended = format!("its {key} child ended {}", state.as_str());
    let message = match error {
        Some(e) if e.message.starts_with(e.reason.as_str()) => format!("{ended}: {}", e.message),
        Some(e) => format!("{ended}: {}: {}", e.reason.as_str(), e.message),
        None => ended,
    };
    let code = if unknown {
        Code::OutcomeUnknown
    } else {
        Code::Failed
    };
    Conclusion::failed(TerminalKind::Failed, code, reason::SW_CHILD_FAILED, message)
}

/// How a write that is stopped before its answer ends: a non-replayable write whose effect
/// began and may have happened, which no cancel can prove stopped (durability design, "A
/// timeout or cancel request is not proof that a remote effect stopped"), ends unknown and
/// keeps what it holds, cancel or no cancel; so does a parent one of whose children ended so.
/// Anything else ends as `conclusion` says (F192). A capability declared interruptible is
/// stopped by the driver itself, so its cancel stands.
pub(crate) fn cancelled_end(
    core: &Core,
    record: &Operation,
    conclusion: &Conclusion,
) -> Conclusion {
    if stops_unknown(core, record) {
        return Conclusion::failed(
            TerminalKind::Failed,
            Code::OutcomeUnknown,
            reason::SW_EFFECT_INTERRUPTED,
            "it was stopped while its effect was open, which may have happened; its outcome is unknown and it is never run again",
        );
    }
    let unknown_child = record.children.iter().find_map(|c| {
        let child = c.id.and_then(|id| core.records.get(&id))?;
        (child.settled() && child.outcome_unknown()).then_some((c, child))
    });
    match unknown_child {
        Some((c, child)) => child_failed(
            &c.key,
            child
                .result
                .as_ref()
                .map_or(TerminalKind::Failed, |r| r.state),
            child.result.as_ref().and_then(|r| r.error.as_ref()),
            true,
        ),
        None => conclusion.clone(),
    }
}

/// Whether `record` is a non-replayable write whose effect began and may have happened, and
/// which no driver can stop: stopped, it ends unknown.
fn stops_unknown(core: &Core, record: &Operation) -> bool {
    record.effect == crate::state::EffectClass::NonReplayable
        && record.effect_open
        && !core.decl_for(record).is_some_and(|d| d.interruptible)
}

/// Whether a live child of `record`, or one of its own, ends unknown when it is stopped.
pub(crate) fn child_may_end_unknown(core: &Core, record: &Operation) -> bool {
    core.live_children(record).into_iter().any(|id| {
        core.records
            .get(&id)
            .is_some_and(|c| stops_unknown(core, c) || child_may_end_unknown(core, c))
    })
}

/// Where a cancelled composite that owns a cleanup stands at a step: its cancel has reached
/// its children, and it settles only once its cleanup plan says what it made is cleaned up.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CancelledAt {
    /// A child it dispatched before the cancel is still settling.
    Draining,
    /// Its cleanup child is in flight.
    Cleaning,
    /// Every child settled, its cleanup included once dispatched: the plan's answer.
    Settled(Cleanup),
}

/// Where cancelled `record` stands, from its children and its cleanup plan.
pub(crate) fn cancelled_at(
    core: &Core,
    conn: &rusqlite::Connection,
    record: &Operation,
    plan: &CleanupPlan,
) -> Result<CancelledAt, Abort> {
    let mut draining = false;
    let mut cleaning = false;
    for child in record.children.iter().filter(|c| !c.background) {
        let live = child
            .id
            .and_then(|id| core.operation_of_conn(conn, id))
            .is_none_or(|c| !c.settled());
        if live {
            if child.key.as_str() == CLEANUP_KEY {
                cleaning = true;
            } else {
                draining = true;
            }
        }
    }
    if draining {
        Ok(CancelledAt::Draining)
    } else if cleaning {
        Ok(CancelledAt::Cleaning)
    } else {
        let children = outcomes(core, conn, record)?;
        let arguments = pipeline::hydrate_arguments(conn, &record.arguments)?;
        Ok(CancelledAt::Settled(plan(&Cancelled {
            operation: record.id,
            arguments: &arguments,
            children: &children,
        })))
    }
}

/// Whether `record` has dispatched its cleanup child.
fn cleaned(record: &Operation) -> bool {
    record
        .children
        .iter()
        .any(|c| c.key.as_str() == CLEANUP_KEY && c.id.is_some())
}

/// The kernel's own cancelled result.
pub(crate) fn cancelled() -> Conclusion {
    Conclusion::failed(
        TerminalKind::Cancelled,
        Code::Failed,
        reason::SW_CANCELLED,
        "cancelled",
    )
}

/// One step of a cancelled composite that owns a cleanup: the transition its
/// [`CancelledAt`] names. Answers whether a cleanup child is to be dispatched, which the
/// kernel does in its own transaction after this one, so a cleanup the kernel refuses
/// ends only this composite.
pub(crate) fn step_cancelled(
    core: &mut Core,
    tx: &mut sw_store::Txn<'_, sw_store::Full>,
    record: &Operation,
    plan: &CleanupPlan,
    now: Timestamp,
) -> Result<bool, Abort> {
    match cancelled_at(core, tx, record, plan)? {
        CancelledAt::Draining | CancelledAt::Cleaning => Ok(false),
        CancelledAt::Settled(Cleanup::Child(_)) if !cleaned(record) => Ok(true),
        // A plan that asks for a second cleanup once one settled gets the kernel's own
        // result: a cleanup runs once.
        CancelledAt::Settled(Cleanup::Nothing | Cleanup::Child(_)) => {
            core.conclude(tx, record.id, cancelled(), now)?;
            Ok(false)
        }
        CancelledAt::Settled(Cleanup::Done { output, summary }) => {
            let mut done = cancelled();
            done.stated = Some(crate::interaction::Checked { output, summary });
            core.conclude(tx, record.id, done, now)?;
            Ok(false)
        }
    }
}

/// The cleanup child a cancelled composite's plan names now, if it names one it has not
/// dispatched.
pub(crate) fn cleanup_child(
    core: &Core,
    conn: &rusqlite::Connection,
    record: &Operation,
    plan: &CleanupPlan,
) -> Result<Option<ChildSpec>, Abort> {
    match cancelled_at(core, conn, record, plan)? {
        CancelledAt::Settled(Cleanup::Child(spec)) if !cleaned(record) => Ok(Some(spec)),
        CancelledAt::Draining | CancelledAt::Cleaning | CancelledAt::Settled(_) => Ok(None),
    }
}

/// The children a composite dispatched, as its own effect, cleanup, or undo reads them.
/// Reconstructs evicted settled children from SQLite via `conn` and hydrates spilled
/// whole-document / `keeps_evidence` outputs.
pub(crate) fn outcomes(
    core: &Core,
    conn: &rusqlite::Connection,
    record: &Operation,
) -> Result<Vec<ChildOutcome>, Abort> {
    let mut out = Vec::new();
    for child in &record.children {
        let Some(id) = child.id else {
            continue;
        };
        let Some(settled) = core.operation_of_conn(conn, id) else {
            continue;
        };
        let Some(result) = settled.result.as_ref() else {
            continue;
        };
        let keeps_evidence = core.decl_for(&settled).is_some_and(|d| d.evidence);
        let native_ref = settled
            .receipts
            .last()
            .and_then(|r| r.native.get("artifact"))
            .and_then(Value::as_str);
        let output = pipeline::hydrate_result_output(conn, result, keeps_evidence, native_ref)?;
        out.push(ChildOutcome {
            key: child.key.clone(),
            operation: id,
            capability: child.capability.clone(),
            state: result.state,
            output,
            summary: result.summary.clone(),
            error: result.error.as_ref().map(|e| e.message.clone()),
        });
    }
    Ok(out)
}

/// A `progress` entry naming a stage of `total`.
pub(crate) fn progress(
    record: &Operation,
    stage: &str,
    completed: u32,
    total: u32,
    now: Timestamp,
) -> Result<NewEntry, Abort> {
    Ok(NewEntry::new(
        record.id,
        now,
        Body::Admitted(Admitted::Progress {
            stage: stage.to_owned(),
            completed,
            total,
        }),
    )?)
}

/// The members a steer or queue names that its capability does not let it change.
pub(crate) fn unsteerable<'a>(steerable: &[String], arguments: &'a Value) -> Vec<&'a str> {
    if steerable.is_empty() {
        return Vec::new();
    }
    arguments
        .as_object()
        .map(|members| {
            members
                .keys()
                .map(String::as_str)
                .filter(|m| !steerable.iter().any(|s| s == m))
                .collect()
        })
        .unwrap_or_default()
}

/// Enforces [`crate::registry::ChildOnly`] at Stage 1 Admit: refuses root or wrong-parent
/// dispatches before any child or effect runs.
pub(crate) fn admit_child_only(
    core: &crate::kernel::Core,
    tx: &sw_store::Txn<'_, sw_store::Full>,
    decl: &crate::registry::CapabilityDecl,
    parent: Option<crate::id::OperationId>,
) -> Result<(), crate::kernel::Abort> {
    let Some(child_of) = &decl.child_of else {
        return Ok(());
    };
    let valid = parent
        .and_then(|parent_id| core.operation_of_conn(tx, parent_id))
        .is_some_and(|parent_op| parent_op.capability == child_of.parent);
    if !valid {
        return Err(crate::kernel::Abort::from(crate::error::Refusal::new(
            Code::Failed,
            child_of.reason.clone(),
            format!(
                "{} may only be dispatched as a child of {}",
                decl.name, child_of.parent
            ),
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A composite that fails because a child did names the child's own reason and message,
    /// as Go's `childFailed` does, so its result says why and what to do instead.
    #[test]
    fn a_child_failure_carries_its_reason_and_message() {
        let key = IntentKey::new("machine").expect("a key");
        let error = crate::entry::ResultError {
            code: Code::Failed,
            reason: crate::Reason::new("SW_MACHINE_EXISTS"),
            message: "apple/int-9313 already exists".into(),
            chain: Vec::new(),
            persistence: crate::reason::Persistence::Transient,
        };
        let failed = child_failed(&key, TerminalKind::Failed, Some(&error), false);
        let message = failed.error.expect("an error").message;
        assert_eq!(
            message,
            "its machine child ended failed: SW_MACHINE_EXISTS: apple/int-9313 already exists"
        );
        let bare = child_failed(&key, TerminalKind::Cancelled, None, false);
        assert_eq!(
            bare.error.expect("an error").message,
            "its machine child ended cancelled"
        );
    }

    #[test]
    fn a_context_boundary_child_failure_propagates_its_reason_and_message() {
        let key = IntentKey::new("machine").expect("a key");
        let error = crate::entry::ResultError {
            code: Code::Failed,
            reason: crate::Reason::new(CONTEXT_BOUNDARY_REASON),
            message: "context \"other\" cannot access compute provider instance \"boat\" owned by context \"default\"".into(),
            chain: Vec::new(),
            persistence: crate::reason::Persistence::Permanent,
        };
        let failed = child_failed(&key, TerminalKind::Failed, Some(&error), false);
        let err = failed.error.expect("an error");
        assert_eq!(err.reason.as_str(), CONTEXT_BOUNDARY_REASON);
        assert_eq!(err.message, error.message);

        // F192: unknown outcome still keeps Code::OutcomeUnknown.
        let unknown = child_failed(&key, TerminalKind::Failed, Some(&error), true);
        let err = unknown.error.expect("an error");
        assert_eq!(err.code, Code::OutcomeUnknown);
        assert_eq!(err.reason, reason::SW_CHILD_FAILED);
    }
}
