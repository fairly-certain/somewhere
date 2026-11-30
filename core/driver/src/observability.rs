//! Structured settled-Operation wide events and failing-schedule warnings emitted on the
//! driver thread right after each kernel step commits (Phase 1 observability).

use std::collections::BTreeSet;

use sw_kernel::{
    Attempt, Body, Code, Cursor, EffectDone, EffectError, EffectOutcome, Entry,
    FAILING_SCHEDULE_THRESHOLD, Kernel, OperationId, RequestKind, TerminalKind,
};

/// The answer a panicking effect gives: its Operation ends `SW_EFFECT_PANICKED`.
pub(crate) fn panicked(attempt: Attempt, kind: RequestKind, panic: &str) -> EffectDone {
    let error = EffectError {
        code: Code::Failed,
        reason: crate::error::reason::SW_EFFECT_PANICKED,
        message: format!("the effect panicked: {panic}"),
        chain: Vec::new(),
        retryable: false,
    };
    EffectDone {
        attempt,
        outcome: match kind {
            RequestKind::Run => EffectOutcome::Ran(Err(error)),
            RequestKind::Reconcile => EffectOutcome::Reconciled(Err(error)),
        },
    }
}

/// Per-driver observability state tracking recurring Operations currently in the failing
/// state so recovery logs once when the schedule succeeds again.
#[derive(Debug, Default)]
pub(crate) struct StepObserver {
    failing_schedules: BTreeSet<OperationId>,
}

impl StepObserver {
    /// Emits structured tracing events for settled Operations and recurring schedules that
    /// cross [`FAILING_SCHEDULE_THRESHOLD`] consecutive failures or recover from it.
    pub(crate) fn emit(&mut self, kernel: &Kernel, published: &[(Cursor, Entry)]) {
        for (_, entry) in published {
            match &entry.body {
                Body::Settled(_) => emit_settled(kernel, entry.operation),
                Body::Result(result) => {
                    let Some(record) = kernel.operation(entry.operation) else {
                        continue;
                    };
                    let Some(schedule) = &record.schedule else {
                        continue;
                    };
                    if schedule.consecutive_failures >= FAILING_SCHEDULE_THRESHOLD {
                        self.failing_schedules.insert(entry.operation);
                        let reason = schedule
                            .last_failure_reason
                            .as_ref()
                            .map_or("", |r| r.as_str());
                        tracing::warn!(
                            operation_id = %entry.operation,
                            capability = %record.capability,
                            consecutive_failures = schedule.consecutive_failures,
                            reason = %reason,
                            next_at = ?schedule.next_at,
                            "schedule.failing: recurring read exceeded consecutive failure threshold"
                        );
                    } else if result.state == TerminalKind::Succeeded
                        && self.failing_schedules.remove(&entry.operation)
                    {
                        tracing::info!(
                            operation_id = %entry.operation,
                            capability = %record.capability,
                            "schedule.recovered: recurring read succeeded after consecutive failures"
                        );
                    }
                }
                Body::Accepted(_)
                | Body::Intent(_)
                | Body::Admitted(_)
                | Body::EffectBegun(_)
                | Body::Receipt(_)
                | Body::Published(_)
                | Body::Note(_)
                | Body::Resnapshot(_) => {}
            }
        }
    }
}

fn emit_settled(kernel: &Kernel, op: OperationId) {
    let Some(record) = kernel.operation(op) else {
        return;
    };
    let outcome = record.state.as_str();
    let reason = record
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map_or("", |e| e.reason.as_str());
    let fault_sig = record.fault_signature();
    let cause_cursor = record
        .cause
        .map(|c| c.cause_cursor.to_string())
        .unwrap_or_default();
    let hops = record.cause.map_or(0, |c| c.hops);

    if let Some(signature) = fault_sig {
        tracing::warn!(
            operation_id = %op,
            context = %record.context,
            capability = %record.capability,
            principal = %record.principal,
            outcome = %outcome,
            reason = %reason,
            entry_count = record.entry_count,
            restarts = record.restarts.get(),
            fault_signature = %signature,
            cause_cursor = %cause_cursor,
            hops = hops,
            "operation.settled"
        );
    } else {
        tracing::info!(
            operation_id = %op,
            context = %record.context,
            capability = %record.capability,
            principal = %record.principal,
            outcome = %outcome,
            reason = %reason,
            entry_count = record.entry_count,
            restarts = record.restarts.get(),
            cause_cursor = %cause_cursor,
            hops = hops,
            "operation.settled"
        );
    }
}
