//! Observability helpers for settled Operations, flight-recorder evidence capture, and
//! causal lineage decoration (Phase 1 & Phase 2).

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_store::{Full, Txn};

use crate::entry::{ArtifactRef, Body, NewEntry, Published, ResultError, ResultRecorded, Settled};
use crate::error::{Code, Refusal};
use crate::evidence::EvidenceRef;
use crate::id::{LeaseId, OperationId};
use crate::intent::Intent;
use crate::kernel::{Abort, Core, Submitted, dispatch_children};
use crate::operation::Operation;
use crate::pipeline::{self, Admission, Decide};
use crate::reason::{self, Persistence};
use crate::state::TerminalKind;
use sw_kernel_types::Mode;

/// Validates causal lineage hops (`hops <= MAX_CAUSAL_HOPS`).
pub(crate) fn check_cause(cause: Option<crate::CausalLineage>) -> Result<(), Abort> {
    if let Some(lineage) = cause
        && !lineage.within_bound()
    {
        return Err(Abort::Refused(Box::new(Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            format!(
                "causal lineage hops {} exceeds maximum {}",
                lineage.hops,
                crate::MAX_CAUSAL_HOPS
            ),
        ))));
    }
    Ok(())
}

/// Stages 1 to 5 for one Intent with optional causal lineage, and a composite's children in
/// the same transaction.
pub(crate) fn submit_with_cause(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    intent: Intent,
    background: bool,
    cause: Option<crate::CausalLineage>,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    submit_with_cause_opts(
        core,
        tx,
        intent,
        background,
        cause,
        ChildDispatch::default(),
        now,
    )
}

/// What the kernel's own dispatch of a composite's child adds to its submission. The default
/// is every other Intent's: nothing settles in its place and nothing is lent to it.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ChildDispatch<'a> {
    pub(crate) on_refusal: OnRefusal,
    /// The approved Operation whose plan dispatched the Intent, which may lend its approval
    /// to it (`crate::lend`). None for every Intent a client submits.
    pub(crate) lender: Option<&'a crate::policy::Lender>,
}

/// What happens when a recorded child's own child dispatch is refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum OnRefusal {
    /// The refusal refuses the whole submission.
    #[default]
    Refuse,
    /// The child settles failed at once, as one its parent's plan waits on does, so the plan's
    /// next turn sees the failure.
    Settle,
}

/// Stages 1 to 5 for one Intent with optional causal lineage. A child the kernel dispatches
/// from a composite's plan is submitted as `how` says: with optional synchronous
/// settlement when its own child dispatch is refused after it was recorded, and with its
/// lender.
pub(crate) fn submit_with_cause_opts(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    intent: Intent,
    background: bool,
    cause: Option<crate::CausalLineage>,
    how: ChildDispatch<'_>,
    now: Timestamp,
) -> Result<Submitted, Abort> {
    let ChildDispatch { on_refusal, lender } = how;
    let admitted = match pipeline::admit_with_cause(core, tx, intent, background, cause, now)? {
        Admission::Existing(operation) => return Ok(Submitted::Existing { operation }),
        Admission::New(admitted) => *admitted,
    };
    let decided = match admitted.decide(core, lender, now) {
        Decide::Allow(decided) => *decided,
        Decide::Ask(asked) => {
            let (recorded, ask) = asked.record_waiting(core, tx, now)?;
            return Ok(Submitted::Asked {
                operation: recorded.operation,
                ask: Box::new(ask),
            });
        }
        Decide::Deny(refusal) => return Err(Abort::Refused(refusal)),
    };
    let recorded = decided
        .pin(core, now)?
        .acquire(core, tx, now)?
        .record(core, tx, now)?;
    let operation = recorded.operation;
    if on_refusal == OnRefusal::Refuse {
        dispatch_children(core, tx, operation, now)?;
        return Ok(Submitted::Accepted {
            operation,
            cursor: recorded.cursor,
        });
    }
    let pending_len = core.pending.len();
    let pending_verified_len = core.pending_verified.len();
    let sp = format!("sp_child_{operation}");
    tx.execute_batch(&format!("SAVEPOINT \"{sp}\""))
        .map_err(sw_store::StoreError::from)?;
    match dispatch_children(core, tx, operation, now) {
        Ok(()) => {
            tx.execute_batch(&format!("RELEASE SAVEPOINT \"{sp}\""))
                .map_err(sw_store::StoreError::from)?;
        }
        Err(Abort::Refused(refusal)) => {
            tx.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT \"{sp}\"; RELEASE SAVEPOINT \"{sp}\""
            ))
            .map_err(sw_store::StoreError::from)?;
            core.pending.truncate(pending_len);
            core.pending_verified.truncate(pending_verified_len);
            core.leases = crate::lease::LeaseTable::load(tx)?;
            core.buckets = crate::bucket::Buckets::load(tx)?;
            settle_refused_recorded_child(core, tx, operation, &refusal, now)?;
        }
        Err(other) => return Err(other),
    }
    Ok(Submitted::Accepted {
        operation,
        cursor: recorded.cursor,
    })
}

/// Releases all Leases held by a newly-recorded child composite whose child dispatch was refused,
/// wakes any abandoned resource owner or resource waiter, and settles that single child Operation
/// as `Failed` in `(core, tx)` without creating a second synthetic child Operation for the same
/// `IntentKey`.
fn settle_refused_recorded_child(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    refusal: &Refusal,
    now: Timestamp,
) -> Result<(), Abort> {
    let held: Vec<(LeaseId, Mode)> = core
        .leases
        .all()
        .filter(|l| l.holder == operation)
        .map(|l| (l.id, l.mode))
        .collect();
    let mut released = Vec::new();
    for (lease, mode) in held {
        core.leases
            .release(tx, lease, operation)?
            .map_err(|e| Abort::Refused(Box::new(e.into())))?;
        if mode != Mode::Busy {
            released.push(lease);
        }
    }
    core.leases.forget(tx, operation)?;
    // Fold uncommitted pending Operations (including `operation` and any newly-created
    // `kernel.resource.own.v1` owner) into `core.records` temporarily so `owner::abandoned`,
    // `owner::release`, and `wake::settled_resource_wakes` see the full transaction state.
    let mut pending_ops: Vec<OperationId> = Vec::new();
    for (_, entry) in &core.pending {
        if !pending_ops.contains(&entry.operation) {
            pending_ops.push(entry.operation);
        }
    }
    let mut saved: Vec<(OperationId, Option<Operation>)> = Vec::with_capacity(pending_ops.len());
    for op_id in pending_ops {
        let mut journal: Vec<crate::entry::Entry> =
            core.journals.get(&op_id).cloned().unwrap_or_default();
        journal.extend(
            core.pending
                .iter()
                .filter(|(_, e)| e.operation == op_id)
                .map(|(_, e)| e.clone()),
        );
        if let Ok(record) = crate::operation::fold(&journal) {
            let prior = core.insert_record(op_id, record);
            saved.push((op_id, prior));
        }
    }
    type SettledTarget = (crate::principal::CapabilityName, crate::context::ContextId);
    let build_res = (|| -> Result<(Vec<NewEntry>, Option<SettledTarget>), Abort> {
        let mut entries = vec![
            NewEntry::new(
                operation,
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
                operation,
                now,
                Body::Published(Published {
                    views: vec!["operation".to_owned()],
                }),
            )?,
            NewEntry::new(
                operation,
                now,
                Body::Settled(Settled {
                    leases_released: released,
                    resource_generation: None,
                }),
            )?,
        ];
        let mut settled_info = None;
        if let Some(record) = core.records.get(&operation) {
            settled_info = Some((record.capability.clone(), record.context.clone()));
            if crate::owner::abandoned(core, record, TerminalKind::Failed)
                && let Some(wake) = crate::owner::release(core, record, now)?
            {
                entries.push(wake);
            }
        }
        entries.extend(crate::wake::settled_resource_wakes(
            core,
            operation,
            TerminalKind::Failed,
            now,
        )?);
        Ok((entries, settled_info))
    })();
    for (op_id, prior) in saved {
        match prior {
            Some(prev) => {
                core.insert_record(op_id, prev);
            }
            None => {
                core.remove_record(op_id);
            }
        }
    }
    let (entries, settled_info) = build_res?;
    core.append(tx, entries)?;
    if let Some((cap, settled_ctx)) = settled_info {
        crate::schedule::fixed_by(core, tx, &cap, &settled_ctx, now)?;
    }
    Ok(())
}

/// Captures a bounded, pre-redacted flight-recorder snapshot (`<= 16 KiB`) as a retained
/// artifact on `Failed`, `Faulted`, or `OutcomeUnknown` Operations when a flight recorder is
/// attached to [`crate::KernelConfig`].
pub(crate) fn attach_flight_recorder(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    state: TerminalKind,
    artifacts: &mut Vec<ArtifactRef>,
    now: Timestamp,
) -> Result<(), Abort> {
    if !matches!(
        state,
        TerminalKind::Failed | TerminalKind::Faulted | TerminalKind::OutcomeUnknown
    ) {
        return Ok(());
    }
    let Some(recorder) = core.config.flight_recorder.as_ref() else {
        return Ok(());
    };
    let mut events = recorder.snapshot(operation, crate::MAX_FLIGHT_EVIDENCE_BYTES);
    // Ensure the whole retained JSON document fits within the 16 KiB cap even if a custom
    // FlightRecorderSource returned extra entries, dropping oldest events first.
    let mut doc = build_flight_doc(operation, state, now, &events);
    while doc.to_string().len() > crate::MAX_FLIGHT_EVIDENCE_BYTES && !events.is_empty() {
        events.remove(0);
        doc = build_flight_doc(operation, state, now, &events);
    }
    let id = core.new_id(now);
    let reference = core.writer.retain(tx, id, operation, now, &doc)?;
    artifacts.push(reference);
    Ok(())
}

fn build_flight_doc(
    operation: OperationId,
    state: TerminalKind,
    captured_at: Timestamp,
    events: &[crate::FlightEvent],
) -> Value {
    json!({
        "kind": "flight_recorder",
        "operation": operation.to_string(),
        "state": state.as_str(),
        "captured_at": crate::entry::print_at(captured_at),
        "events": events,
    })
}

/// Decorates an `operation` View row with `fault_signature`, causal lineage (`cause_cursor`,
/// `hops`), and typed `evidence` references on failed / `outcome_unknown` Operations.
pub(crate) fn decorate_operation_row(record: &Operation, row: &mut Value) {
    let Some(map) = row.as_object_mut() else {
        return;
    };
    if let Some(signature) = record.fault_signature() {
        map.insert("fault_signature".into(), json!(signature));
        if let Some(result) = &record.result
            && !result.artifacts.is_empty()
        {
            let refs: Vec<EvidenceRef> = result
                .artifacts
                .iter()
                .map(|a| EvidenceRef {
                    reference: a.reference,
                    operation: record.id,
                    selector: String::new(),
                    content: a.content,
                })
                .collect();
            if let Ok(value) = serde_json::to_value(refs) {
                map.insert("evidence".into(), value);
            }
        }
    }
    if let Some(cause) = &record.cause {
        map.insert("cause_cursor".into(), json!(cause.cause_cursor.to_string()));
        map.insert("hops".into(), json!(cause.hops));
    }
}

impl crate::Kernel {
    /// Admits an Intent with causal lineage `(cause_cursor, hops)`, enforcing `hops <= 2`.
    pub fn submit_with_cause(
        &mut self,
        intent: crate::Intent,
        cause: crate::CausalLineage,
        now: Timestamp,
    ) -> Result<crate::Submitted, crate::KernelError> {
        self.submit_inner(intent, Some(cause), now)
    }

    /// Live recurring Operations whose consecutive failures reached
    /// [`crate::FAILING_SCHEDULE_THRESHOLD`].
    pub fn failing_schedules(&self) -> Vec<crate::FailingSchedule> {
        crate::schedule::failing(&self.core)
    }

    /// Live recurring Operations for `capability` owned by `principal` across all Contexts.
    pub fn live_schedules_for(
        &self,
        capability: &crate::CapabilityName,
        principal: &crate::Principal,
    ) -> Vec<(crate::OperationId, crate::ContextId)> {
        self.core
            .records
            .values()
            .filter(|r| {
                !r.settled()
                    && r.schedule.is_some()
                    && &r.capability == capability
                    && &r.principal == principal
            })
            .map(|r| (r.id, r.context.clone()))
            .collect()
    }

    /// Configures the in-memory settled Operation record window and enforces it immediately.
    pub fn set_settled_limit(&mut self, limit: usize) {
        self.core.retention.settled_limit = limit;
        self.core.retire_settled();
    }

    /// Evicts unpinned settled Operation caches down to at most `keep` records without touching
    /// live or pinned Operations (Tier 0 soft-RSS shedding). Returns evicted record count.
    pub fn shed_settled_caches(&mut self, keep: usize) -> usize {
        self.core.shed_settled_caches(keep)
    }

    /// Number of settled Operation records currently retained in memory.
    pub fn settled_in_memory(&self) -> usize {
        self.core.settled_in_memory()
    }
}

#[cfg(test)]
#[path = "observability_tests.rs"]
mod tests;
