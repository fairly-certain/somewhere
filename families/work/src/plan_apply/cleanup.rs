//! Reverse-topological cleanup composite (`work.cleanup.v1`) and cancellation cleanup for
//! `plan.apply.v1`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compose::FamilyDaemonSlot;
use sw_kernel_types::{
    CLEANUP_KEY, Cancelled, CapabilityName, ChildOutcome, ChildSpec, Cleanup, Dispatched,
    EffectCall, IntentKey, Planned, SourceRefused, TerminalKind,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use super::ir::{
    PlanEffectClass, PlanMode, SwPlanV1, is_forbidden_capability, resolve_value, validate_plan,
};
use super::verify::{WorkCleanupVerifyInput, verify_cleanup_effect_classes};
use crate::verbs::{WorkFailure, reason};

const PREFLIGHT_KEY: &str = "preflight:verify";

/// One reverse-topological cleanup step executed by internal `work.cleanup.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkCleanupStep {
    pub(crate) id: String,
    pub(crate) capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) effect_class: Option<PlanEffectClass>,
    #[serde(default)]
    pub(crate) arguments: Value,
}

/// Admission check for `work.cleanup.v1`: validates `plan_id` and every step's `id`,
/// `capability`, `effect_class`, and object `arguments` before dispatching any child.
pub(super) fn validate_work_cleanup(arguments: &Value) -> Result<(), SourceRefused> {
    let input: WorkCleanupInput = serde_json::from_value(arguments.clone())
        .map_err(|e| SourceRefused::new(reason::SW_WORK_PLAN_INVALID, e.to_string()))?;
    if input.plan_id.trim().is_empty() {
        return Err(SourceRefused::new(
            reason::SW_WORK_PLAN_INVALID,
            "work.cleanup.v1 plan_id must be non-empty",
        ));
    }
    let mut seen = BTreeSet::new();
    for (idx, step) in input.steps.iter().enumerate() {
        if step.id.trim().is_empty() {
            return Err(SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!("cleanup step[{idx}] has empty id"),
            ));
        }
        if step.id == PREFLIGHT_KEY {
            return Err(SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!("cleanup step id {PREFLIGHT_KEY:?} is reserved for preflight"),
            ));
        }
        IntentKey::new(&step.id).map_err(|e| {
            SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!("cleanup step {:?} id is invalid: {e}", step.id),
            )
        })?;
        if !seen.insert(step.id.clone()) {
            return Err(SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!("duplicate cleanup step id {:?}", step.id),
            ));
        }
        CapabilityName::new(&step.capability).map_err(|e| {
            SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!(
                    "cleanup step {:?} capability {:?} is invalid: {e}",
                    step.id, step.capability
                ),
            )
        })?;
        if is_forbidden_capability(&step.capability) {
            return Err(SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!(
                    "cleanup step {:?} capability {:?} is forbidden in work.cleanup.v1",
                    step.id, step.capability
                ),
            ));
        }
        if !step.arguments.is_object() {
            return Err(SourceRefused::new(
                reason::SW_WORK_PLAN_INVALID,
                format!("cleanup step {:?} arguments must be a JSON object", step.id),
            ));
        }
    }
    Ok(())
}

/// Input arguments for internal `work.cleanup.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkCleanupInput {
    pub(crate) plan_id: String,
    #[serde(default)]
    pub(crate) steps: Vec<WorkCleanupStep>,
}

/// Settled output of internal `work.cleanup.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct WorkCleanupOutput {
    pub(crate) plan_id: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub(crate) steps: Vec<Value>,
}

/// Sequential reverse-topological cleanup planner for `work.cleanup.v1`:
/// runs a dedicated `work.cleanup.verify.v1` preflight child before dispatching any cleanup step,
/// then dispatches each cleanup step as an owned (`background: false`) child and waits on it via
/// kernel `Planned::wait_for` (`WaitSubject::OperationSettled`) so EVERY completed upstream
/// cleanup executes independently even if an earlier cleanup fails.
pub(super) fn build_work_cleanup_plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(input) = serde_json::from_value::<WorkCleanupInput>(arguments.clone()) else {
        return Planned::default();
    };
    let mut by_key: BTreeMap<&str, &Dispatched> = BTreeMap::new();
    for d in dispatched {
        by_key.insert(d.key.as_str(), d);
    }
    let mut handled: Vec<IntentKey> = Vec::new();
    if !input.steps.is_empty() {
        match by_key.get(PREFLIGHT_KEY) {
            None => {
                if let (Ok(key), Ok(capability)) = (
                    IntentKey::new(PREFLIGHT_KEY),
                    CapabilityName::new(super::WORK_CLEANUP_VERIFY),
                ) {
                    let preflight_args = json!(WorkCleanupVerifyInput {
                        plan_id: format!("{}:preflight", input.plan_id),
                        steps: input.steps.clone(),
                    });
                    return Planned {
                        children: vec![ChildSpec {
                            key: Some(key.clone()),
                            capability,
                            arguments: preflight_args,
                            background: false,
                            after: Vec::new(),
                            authority: None,
                        }],
                        stages: None,
                        wait_for: vec![key],
                    };
                }
                return Planned::default();
            }
            Some(d) if d.settled.is_none() => {
                return Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: vec![d.key.clone()],
                };
            }
            Some(d) if d.settled != Some(TerminalKind::Succeeded) => {
                return Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: vec![d.key.clone()],
                };
            }
            Some(d) => handled.push(d.key.clone()),
        }
    }
    for step in &input.steps {
        let Ok(key) = IntentKey::new(&step.id) else {
            continue;
        };
        handled.push(key.clone());
        match by_key.get(step.id.as_str()) {
            None => {
                let Ok(capability) = CapabilityName::new(&step.capability) else {
                    continue;
                };
                return Planned {
                    children: vec![ChildSpec {
                        key: Some(key),
                        capability,
                        arguments: step.arguments.clone(),
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    }],
                    stages: None,
                    wait_for: handled,
                };
            }
            Some(d) if d.settled.is_none() => {
                return Planned {
                    children: Vec::new(),
                    stages: None,
                    wait_for: handled,
                };
            }
            Some(_) => {
                // Already settled (Succeeded, Failed, or Cancelled); continue to next cleanup step!
            }
        }
    }
    Planned {
        children: Vec::new(),
        stages: None,
        wait_for: handled,
    }
}

pub(crate) struct WorkCleanup {
    pub(crate) daemon: FamilyDaemonSlot,
}

impl Verb for WorkCleanup {
    const NAME: &'static str = "work.cleanup.v1";
    type Input = WorkCleanupInput;
    type Output = WorkCleanupOutput;
    type Class = IdempotentWrite;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Execute reverse-topological cleanup steps for a cancelled sw.plan.v1 plan.",
            "Never directly: plan.apply.v1 dispatches multi-step reverse-topological cleanup waves.",
        )
        .prerequisite(
            "cancelled plan.apply.v1 with multiple completed cleanups",
            Some("Dispatched automatically by plan.apply.v1 cancellation cleanup."),
        )
        .example(json!({
            "plan_id": "demo-plan:cleanup",
            "steps": [{
                "id": "rollback-0",
                "capability": crate::PLAN,
                "effect_class": "repeatable_read",
                "arguments": {"subject": "res_1", "requirements": []}
            }]
        }))
        .arguments(&[
            ("plan_id", "Unique cleanup identifier derived from the cancelled plan."),
            ("steps", "Ordered reverse-topological cleanup steps to run independently."),
        ])
    }

    async fn run(
        &self,
        input: WorkCleanupInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<WorkCleanupOutput>, WorkFailure> {
        let by_key: BTreeMap<&str, &ChildOutcome> =
            call.children.iter().map(|c| (c.key.as_str(), c)).collect();
        if let Some(preflight) = by_key.get(PREFLIGHT_KEY)
            && preflight.state != TerminalKind::Succeeded
        {
            let detail = preflight
                .error
                .clone()
                .unwrap_or_else(|| preflight.summary.clone());
            return Err(WorkFailure::PlanInvalid(if detail.is_empty() {
                "work.cleanup.v1 preflight verification failed".into()
            } else {
                detail
            }));
        }
        verify_cleanup_effect_classes(&self.daemon, &input.steps).await?;
        let mut steps = Vec::with_capacity(input.steps.len());
        for step in &input.steps {
            if let Some(outcome) = by_key.get(step.id.as_str()) {
                steps.push(json!({
                    "id": step.id,
                    "capability": step.capability,
                    "state": outcome.state.as_str(),
                    "operation": outcome.operation.to_string(),
                }));
            }
        }
        let summary = format!(
            "Executed {} cleanup step(s) for cancelled plan {:?}.",
            steps.len(),
            input.plan_id
        );
        Ok(Ran::new(
            WorkCleanupOutput {
                plan_id: input.plan_id.clone(),
                steps,
            },
            json!({"plan_id": input.plan_id}),
            summary,
        ))
    }
}

/// Cleanup plan invoked when a `plan.apply.v1` composite is cancelled.
///
/// Runs EVERY completed upstream step's `cleanup` in strict reverse topological order (skipping
/// any `cleanup:<step_id>` that already settled before cancellation). When multiple cleanups are
/// pending, dispatches `work.cleanup.v1` so every cleanup runs independently even if one fails.
pub(super) fn cleanup_plan(cancelled: &Cancelled<'_>) -> Cleanup {
    let Ok(plan) = serde_json::from_value::<SwPlanV1>(cancelled.arguments.clone()) else {
        return Cleanup::Nothing;
    };
    if plan.mode.unwrap_or_default() == PlanMode::Diff {
        return Cleanup::Nothing;
    }
    let Ok(validated) = validate_plan(plan) else {
        return Cleanup::Nothing;
    };

    if let Some(cleanup_done) = cancelled
        .children
        .iter()
        .find(|c| c.key.as_str() == CLEANUP_KEY)
    {
        let mut output = Map::new();
        output.insert("plan_id".into(), json!(validated.plan.plan_id));
        output.insert(
            "cleanup".into(),
            json!({
                "capability": cleanup_done.capability.as_str(),
                "state": cleanup_done.state,
                "operation": cleanup_done.operation.to_string(),
                "steps": cleanup_done.output.get("steps").cloned().unwrap_or(Value::Null),
            }),
        );
        let summary = format!(
            "Cancelled plan {:?}; cleanup {} ended {}.",
            validated.plan.plan_id,
            cleanup_done.capability.as_str(),
            cleanup_done.state.as_str()
        );
        return Cleanup::Done { output, summary };
    }

    let mut settled_outputs: BTreeMap<String, Value> = BTreeMap::new();
    let mut succeeded_steps: BTreeSet<String> = BTreeSet::new();
    let mut already_cleaned_indices: BTreeSet<usize> = BTreeSet::new();
    let mut already_cleaned_ids: BTreeSet<String> = BTreeSet::new();
    for child in cancelled.children {
        let k = child.key.as_str();
        if let Some(rest) = k.strip_prefix("cleanup:") {
            if child.state == TerminalKind::Succeeded {
                if let Ok(idx) = rest.parse::<usize>() {
                    already_cleaned_indices.insert(idx);
                } else {
                    already_cleaned_ids.insert(rest.to_owned());
                }
            }
        } else if child.state == TerminalKind::Succeeded {
            succeeded_steps.insert(k.to_owned());
            settled_outputs.insert(k.to_owned(), Value::Object(child.output.clone()));
        }
    }

    let mut pending: Vec<(CapabilityName, Option<PlanEffectClass>, Value)> = Vec::new();
    for &idx in validated.topo_indices.iter().rev() {
        let step = &validated.plan.steps[idx];
        let Some(cleanup) = &step.cleanup else {
            continue;
        };
        if !succeeded_steps.contains(&step.id)
            || already_cleaned_indices.contains(&idx)
            || already_cleaned_ids.contains(&step.id)
        {
            continue;
        }
        let Ok(capability) = CapabilityName::new(&cleanup.capability) else {
            continue;
        };
        let Ok(arguments) = resolve_value(&step.id, &cleanup.arguments, &settled_outputs) else {
            continue;
        };
        pending.push((capability, cleanup.effect_class, arguments));
    }

    match pending.len() {
        0 => Cleanup::Nothing,
        1 => {
            let Ok(cleanup_key) = IntentKey::new(CLEANUP_KEY) else {
                return Cleanup::Nothing;
            };
            let (capability, _, arguments) = pending.remove(0);
            Cleanup::Child(ChildSpec {
                key: Some(cleanup_key),
                capability,
                arguments,
                background: false,
                after: Vec::new(),
                authority: None,
            })
        }
        _ => {
            let Ok(cleanup_key) = IntentKey::new(CLEANUP_KEY) else {
                return Cleanup::Nothing;
            };
            let Ok(cleanup_cap) = CapabilityName::new(super::WORK_CLEANUP) else {
                return Cleanup::Nothing;
            };
            let steps: Vec<WorkCleanupStep> = pending
                .into_iter()
                .enumerate()
                .map(
                    |(idx, (capability, effect_class, arguments))| WorkCleanupStep {
                        id: format!("rollback-{idx}"),
                        capability: capability.to_string(),
                        effect_class,
                        arguments,
                    },
                )
                .collect();
            Cleanup::Child(ChildSpec {
                key: Some(cleanup_key),
                capability: cleanup_cap,
                arguments: json!(WorkCleanupInput {
                    plan_id: format!("{}:cleanup:{}", validated.plan.plan_id, cancelled.operation),
                    steps,
                }),
                background: false,
                after: Vec::new(),
                authority: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;
    use sw_kernel_types::OperationId;

    #[test]
    fn cancelled_cleanup_child_is_still_cleaned_on_plan_cancellation() {
        let args = json!({
            "version": super::super::PLAN_SCHEMA_VERSION,
            "plan_id": "plan-cancel-queued-cleanup",
            "steps": [
                {
                    "id": "s1",
                    "capability": "test.step.v1",
                    "effect_class": "idempotent_write",
                    "after": [],
                    "arguments": {},
                    "cleanup": {"capability": "test.cleanup.v1", "arguments": {"tag": "c1"}}
                }
            ]
        });
        let children = vec![
            ChildOutcome {
                key: IntentKey::new("s1").expect("k"),
                capability: CapabilityName::new("test.step.v1").expect("cap"),
                operation: OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
                state: TerminalKind::Succeeded,
                summary: String::new(),
                output: Map::new(),
                error: None,
            },
            ChildOutcome {
                key: IntentKey::new("cleanup:0").expect("k"),
                capability: CapabilityName::new("test.cleanup.v1").expect("cap"),
                operation: OperationId::from_parts(Timestamp::UNIX_EPOCH, 2),
                state: TerminalKind::Cancelled,
                summary: String::new(),
                output: Map::new(),
                error: None,
            },
        ];
        let cancelled = Cancelled {
            operation: OperationId::from_parts(Timestamp::UNIX_EPOCH, 9),
            arguments: &args,
            children: &children,
        };
        match cleanup_plan(&cancelled) {
            Cleanup::Child(spec) => {
                assert_eq!(spec.capability.as_str(), "test.cleanup.v1");
                assert_eq!(spec.arguments, json!({"tag": "c1"}));
            }
            other => panic!("cancelled cleanup:0 must still be cleaned up, got {other:?}"),
        }
    }
}
