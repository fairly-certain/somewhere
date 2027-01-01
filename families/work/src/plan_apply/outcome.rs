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
    sw_verb::text::exec_diagnostic(output, "stderr")
        .or_else(|| sw_verb::text::exec_diagnostic(output, "stdout"))
        .unwrap_or_default()
}

/// Rollback cleanup outcome accounting across all `cleanup:<idx>` children.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct CleanupSummary {
    pub(super) succeeded: usize,
    pub(super) failed: Vec<String>,
}

impl CleanupSummary {
    /// Classifies one settled `cleanup:<idx>` child and records whether it succeeded or failed.
    pub(super) fn record(&mut self, step_id: Option<&str>, capability: &str, child: &ChildOutcome) {
        let label = match step_id {
            Some(id) => format!("{} for step {:?}", child.key.as_str(), id),
            None => child.key.as_str().to_owned(),
        };
        if child.state != TerminalKind::Succeeded {
            let detail = child
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("cleanup effect failed");
            self.failed.push(format!(
                "{label} ({}) ended {}: {detail}",
                child.operation,
                child.state.as_str()
            ));
            return;
        }
        if step_holds_false(&child.output) {
            let detail = child
                .output
                .get("evidence")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("readiness condition reported holds=false");
            self.failed.push(format!(
                "{label} ({}) reported holds=false: {detail}",
                child.operation
            ));
            return;
        }
        if let Some(status) = step_exec_nonzero_status(capability, &child.output) {
            let tail = exec_output_tail(&child.output);
            let detail = if tail.is_empty() {
                format!("exited with status {status}")
            } else {
                format!("exited with status {status}: {tail}")
            };
            self.failed
                .push(format!("{label} ({}) {detail}", child.operation));
            return;
        }
        self.succeeded += 1;
    }

    pub(super) fn format_clause(&self) -> String {
        if self.failed.is_empty() {
            format!("executed {} rollback cleanup(s)", self.succeeded)
        } else {
            format!(
                "executed {} rollback cleanup(s); {} rollback cleanup(s) failed: {}",
                self.succeeded,
                self.failed.len(),
                self.failed.join("; ")
            )
        }
    }
}

/// Checks whether a settled plan step failed (non-succeeded terminal state, readiness
/// `holds=false`, or non-zero `machine.exec.v1` exit status) and returns the formatted
/// [`WorkFailure::PlanStepFailed`] error when it did.
pub(super) fn check_step_failure(
    step: &PlanStep,
    outcome: &ChildOutcome,
    cleanups: &CleanupSummary,
) -> Result<(), WorkFailure> {
    let cleanup_clause = cleanups.format_clause();
    if outcome.state != TerminalKind::Succeeded {
        let detail = outcome
            .error
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("step effect failed");
        return Err(WorkFailure::PlanStepFailed(format!(
            "step {:?} ({}) ended {}: {detail} ({cleanup_clause})",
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
            "step {:?} ({}) readiness for slot {:?} reported holds=false: {detail} ({cleanup_clause})",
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
            "step {:?} ({}) {detail} ({cleanup_clause})",
            step.id, outcome.operation
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_kernel_types::{CapabilityName, IntentKey, OperationId};

    use super::*;
    use crate::plan_apply::ir::PlanEffectClass;

    fn exec_step(id: &str) -> PlanStep {
        PlanStep {
            id: id.into(),
            capability: sw_names::MACHINE_EXEC_V1.into(),
            effect_class: PlanEffectClass::NonReplayable,
            after: Vec::new(),
            arguments: json!({}),
            bindings: Default::default(),
            cleanup: None,
        }
    }

    fn child_outcome(
        key: &str,
        state: TerminalKind,
        output: Value,
        error: Option<&str>,
    ) -> ChildOutcome {
        let op = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1);
        ChildOutcome {
            key: IntentKey::new(key).expect("key"),
            operation: op,
            capability: CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            state,
            output: output.as_object().cloned().unwrap_or_default(),
            summary: String::new(),
            error: error.map(str::to_owned),
        }
    }

    #[test]
    fn failed_cleanup_exec_exit_3_is_not_counted_as_succeeded_and_is_surfaced() {
        let mut cleanups = CleanupSummary::default();
        let cleanup_child = child_outcome(
            "cleanup:0",
            TerminalKind::Succeeded,
            json!({"status": 3, "stderr": "cleanup failed"}),
            None,
        );
        cleanups.record(Some("prep"), sw_names::MACHINE_EXEC_V1, &cleanup_child);
        assert_eq!(cleanups.succeeded, 0);
        assert_eq!(cleanups.failed.len(), 1);

        let setup = exec_step("setup");
        let setup_outcome = child_outcome(
            "setup",
            TerminalKind::Succeeded,
            json!({"status": 127}),
            None,
        );
        let err = check_step_failure(&setup, &setup_outcome, &cleanups)
            .expect_err("non-zero setup step must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("executed 0 rollback cleanup(s); 1 rollback cleanup(s) failed:"),
            "expected failed rollback summary, got: {msg}"
        );
        assert!(
            msg.contains("cleanup:0 for step \"prep\"") && msg.contains("exited with status 3"),
            "expected cleanup key, step id, and status 3 in message, got: {msg}"
        );
        assert!(
            !msg.contains("executed 1 rollback cleanup(s)"),
            "failed cleanup must never be counted as executed: {msg}"
        );
    }

    #[test]
    fn mixed_succeeded_and_terminal_failed_cleanups_report_both_counts() {
        let mut cleanups = CleanupSummary::default();
        let ok_cleanup = child_outcome(
            "cleanup:1",
            TerminalKind::Succeeded,
            json!({"status": 0}),
            None,
        );
        let failed_cleanup = child_outcome(
            "cleanup:0",
            TerminalKind::Failed,
            json!({}),
            Some("permission denied"),
        );
        cleanups.record(Some("step-b"), sw_names::MACHINE_EXEC_V1, &ok_cleanup);
        cleanups.record(Some("step-a"), sw_names::MACHINE_EXEC_V1, &failed_cleanup);
        assert_eq!(cleanups.succeeded, 1);
        assert_eq!(cleanups.failed.len(), 1);
        let clause = cleanups.format_clause();
        assert!(
            clause.contains("executed 1 rollback cleanup(s); 1 rollback cleanup(s) failed:")
                && clause.contains("cleanup:0 for step \"step-a\"")
                && clause.contains("permission denied"),
            "unexpected clause: {clause}"
        );
    }

    #[test]
    fn spilled_stderr_stub_reports_its_tail_and_artifact_not_an_empty_stream() {
        let setup = exec_step("setup");
        let outcome = child_outcome(
            "setup",
            TerminalKind::Succeeded,
            json!({
                "status": 1,
                "stderr": {
                    "artifact": "ev_01abc",
                    "omitted_bytes": 9_000,
                    "selector": "/stderr",
                    "tail": "tar: dist/a.bin: Cannot open: No such file"
                }
            }),
            None,
        );
        let err = check_step_failure(&setup, &outcome, &CleanupSummary::default())
            .expect_err("non-zero setup step must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("tar: dist/a.bin: Cannot open: No such file"),
            "the stub's tail must reach the failure report: {msg}"
        );
        assert!(
            msg.contains("ev_01abc"),
            "the failure report must name the unhydrated artifact: {msg}"
        );
    }
}
