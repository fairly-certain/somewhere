//! Step outcome classification and failure formatting for `plan.apply.v1`.

use serde_json::{Map, Value};
use sw_kernel_types::{ChildOutcome, TerminalKind};

use crate::verbs::WorkFailure;

use super::ir::PlanStep;

pub(super) fn step_holds_false(output: &Map<String, Value>) -> bool {
    output.get("holds").and_then(Value::as_bool) == Some(false)
}

pub(super) fn step_exec_nonzero_status(
    capability: &str,
    output: &Map<String, Value>,
) -> Option<i64> {
    if capability != sw_names::MACHINE_EXEC_V1 {
        return None;
    }
    output
        .get("status")
        .and_then(Value::as_i64)
        .filter(|&code| code != 0)
}

pub(super) fn step_output_failed(capability: &str, output: &Map<String, Value>) -> bool {
    step_holds_false(output) || step_exec_nonzero_status(capability, output).is_some()
}

fn exec_output_tail(output: &Map<String, Value>) -> String {
    const MAX_BYTES: usize = 512;
    let raw = output
        .get("stderr")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            output
                .get("stdout")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("");
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.len() <= MAX_BYTES {
        trimmed.to_owned()
    } else {
        let mut start = trimmed.len() - MAX_BYTES;
        while !trimmed.is_char_boundary(start) {
            start += 1;
        }
        format!("...{}", trimmed[start..].trim_start())
    }
}

/// Checks whether a settled plan step failed (non-succeeded terminal state, readiness
/// `holds=false`, or non-zero `machine.exec.v1` exit status) and returns the formatted
/// [`WorkFailure::PlanStepFailed`] error when it did.
pub(super) fn check_step_failure(
    step: &PlanStep,
    outcome: &ChildOutcome,
    cleanups_ran: usize,
) -> Result<(), WorkFailure> {
    if outcome.state != TerminalKind::Succeeded {
        let detail = outcome
            .error
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("step effect failed");
        return Err(WorkFailure::PlanStepFailed(format!(
            "step {:?} ({}) ended {}: {detail} (executed {cleanups_ran} rollback cleanup(s))",
            step.id,
            outcome.operation,
            outcome.state.as_str()
        )));
    }
    if step_holds_false(&outcome.output) {
        let slot = outcome
            .output
            .get("slot")
            .and_then(Value::as_str)
            .unwrap_or(step.id.as_str());
        let detail = outcome
            .output
            .get("evidence")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("readiness condition reported holds=false");
        return Err(WorkFailure::PlanStepFailed(format!(
            "step {:?} ({}) readiness for slot {:?} reported holds=false: {detail} (executed {cleanups_ran} rollback cleanup(s))",
            step.id, outcome.operation, slot
        )));
    }
    if let Some(status) = step_exec_nonzero_status(&step.capability, &outcome.output) {
        let tail = exec_output_tail(&outcome.output);
        let detail = if tail.is_empty() {
            format!("exited with status {status}")
        } else {
            format!("exited with status {status}: {tail}")
        };
        return Err(WorkFailure::PlanStepFailed(format!(
            "step {:?} ({}) {detail} (executed {cleanups_ran} rollback cleanup(s))",
            step.id, outcome.operation
        )));
    }
    Ok(())
}
