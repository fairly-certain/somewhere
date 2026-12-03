//! Canonical `plan.apply.v1` (`sw.plan.v1` `Composite` DAG executor).
//!
//! Compiles and executes a versioned `sw.plan.v1` static DAG directly through `core/kernel`'s
//! `Composite` state machine (`ChildSpec` waves + settled `ChildOutcome.output` JSON Pointer
//! bindings), acquiring a context-scoped `ExclusiveWrite` `WhenBusy::Reject` Lease on `plan_id`.
//! On BOTH step failure AND cancellation, runs reverse-topological cleanup for EVERY completed
//! upstream step that declared `cleanup`.
//! Zero compute, network, code-host, ticket or registry kind names appear here (Rule 14).

mod cleanup;
mod compile;
mod ir;
mod trust;
mod verify;

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compose::{FamilyDaemonSlot, FamilyRegistrar as Composer};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{
    ArgumentsCheck, CapabilityName, ChildOnly, ChildOutcome, ChildSpec, CleanupPlan, Composite,
    Dispatched, EffectCall, IntentKey, LeaseDecl, Mode, Planned, ResourceKind, SourceRefused,
    TerminalKind, WaitPolicy, WhenBusy,
};
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb, complete, declare};

use crate::verbs::{WorkFailure, reason};
use crate::{ADAPTER, RegisterError};

use cleanup::{WorkCleanup, build_work_cleanup_plan, cleanup_plan, validate_work_cleanup};
pub use compile::{compile_project_manifest_to_plan, compile_project_manifest_to_plan_at};
use ir::resolve_value;
pub use ir::{
    OutputRef, PLAN_SCHEMA_VERSION, PlanApplyOutput, PlanEffectClass, PlanMode, PlanStep,
    PlanTrust, PlanVpnRequirement, StepCleanup, StepOutcomeSummary, SwPlanV1, ValidatedPlan,
    requires_trust_approval, resolve_step_arguments, validate_plan,
};
pub use trust::{PROJECT_APPROVE, ProjectApproveOutput, TRUST_APPROVE_KEY, format_trust_resource};
use verify::{WorkCleanupVerify, verify_effect_classes};

/// The canonical `plan.apply.v1` capability name.
pub const PLAN_APPLY: &str = PlanApply::NAME;
/// Internal multi-step reverse-topological cleanup composite dispatched by `plan.apply.v1`.
pub const WORK_CLEANUP: &str = WorkCleanup::NAME;
/// Internal preflight verifier dispatched by `work.cleanup.v1` before running any cleanup step.
pub const WORK_CLEANUP_VERIFY: &str = WorkCleanupVerify::NAME;

const PLAN_LEASE_TTL: SignedDuration = SignedDuration::from_hours(1);
const PLAN_COMPOSE_TIMEOUT: SignedDuration = SignedDuration::from_mins(2);

fn validate_arguments(arguments: &Value) -> Result<(), SourceRefused> {
    let plan: SwPlanV1 = serde_json::from_value(arguments.clone())
        .map_err(|e| SourceRefused::new(reason::SW_WORK_PLAN_INVALID, e.to_string()))?;
    validate_plan(plan)
        .map(|_| ())
        .map_err(|e| SourceRefused::new(reason::SW_WORK_PLAN_INVALID, e))
}

const PREFLIGHT_KEY: &str = "preflight:verify";

fn cleanup_key_for(idx: usize) -> String {
    format!("cleanup:{idx}")
}

fn step_holds_false(output: &serde_json::Map<String, Value>) -> bool {
    output.get("holds").and_then(Value::as_bool) == Some(false)
}

fn step_exec_nonzero_status(
    capability: &str,
    output: &serde_json::Map<String, Value>,
) -> Option<i64> {
    if capability != sw_names::MACHINE_EXEC_V1 {
        return None;
    }
    output
        .get("status")
        .and_then(Value::as_i64)
        .filter(|&code| code != 0)
}

fn step_output_failed(capability: &str, output: &serde_json::Map<String, Value>) -> bool {
    step_holds_false(output) || step_exec_nonzero_status(capability, output).is_some()
}

fn exec_output_tail(output: &serde_json::Map<String, Value>) -> String {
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

fn plan_rollback_children(
    validated: &ValidatedPlan,
    dispatched_by_key: &BTreeMap<&str, &Dispatched>,
    settled_outputs: &BTreeMap<String, Value>,
    children: &mut Vec<ChildSpec>,
    wait_for: &mut Vec<IntentKey>,
) -> bool {
    for &idx in validated.topo_indices.iter().rev() {
        let step = &validated.plan.steps[idx];
        let Some(cleanup) = &step.cleanup else {
            continue;
        };
        if !dispatched_by_key.get(step.id.as_str()).is_some_and(|d| {
            d.settled == Some(TerminalKind::Succeeded)
                && !step_output_failed(&step.capability, &d.output)
        }) {
            continue;
        }
        let ckey = cleanup_key_for(idx);
        match dispatched_by_key.get(ckey.as_str()) {
            None => {
                let Ok(capability) = CapabilityName::new(&cleanup.capability) else {
                    continue;
                };
                let Ok(arguments) = resolve_value(&step.id, &cleanup.arguments, settled_outputs)
                else {
                    continue;
                };
                let Ok(key) = IntentKey::new(&ckey) else {
                    continue;
                };
                children.push(ChildSpec {
                    key: Some(key.clone()),
                    capability,
                    arguments,
                    background: false,
                    after: Vec::new(),
                    authority: None,
                });
                wait_for.push(key);
                return true;
            }
            Some(d) if d.settled.is_none() => {
                wait_for.push(d.key.clone());
                return true;
            }
            Some(d) => {
                wait_for.push(d.key.clone());
            }
        }
    }
    false
}

/// Pure `Composite` `ChildPlan`: executes ready waves in topological order as owned
/// (`background: false`) children monitored via kernel `Planned::wait_for`, and on step
/// failure or binding error runs reverse-topological `cleanup:<idx>` children for every
/// completed upstream step before `PlanApply::run` concludes `Failed`.
fn build_child_plan(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(plan) = serde_json::from_value::<SwPlanV1>(arguments.clone()) else {
        return Planned::default();
    };
    if plan.mode.unwrap_or_default() == PlanMode::Diff {
        return Planned::default();
    }
    let Ok(validated) = validate_plan(plan) else {
        return Planned::default();
    };

    let step_cap_by_id: BTreeMap<&str, &str> = validated
        .plan
        .steps
        .iter()
        .map(|s| (s.id.as_str(), s.capability.as_str()))
        .collect();
    let mut dispatched_by_key: BTreeMap<&str, &Dispatched> = BTreeMap::new();
    let mut settled_outputs: BTreeMap<String, Value> = BTreeMap::new();
    let mut live_user_keys: Vec<IntentKey> = Vec::new();
    let mut all_dispatched_user_keys: Vec<IntentKey> = Vec::new();
    let mut any_user_failed = false;

    for child in dispatched {
        let key = child.key.as_str();
        dispatched_by_key.insert(key, child);
        if let Some(&cap) = step_cap_by_id.get(key) {
            all_dispatched_user_keys.push(child.key.clone());
            match child.settled {
                Some(TerminalKind::Succeeded) if step_output_failed(cap, &child.output) => {
                    any_user_failed = true;
                }
                Some(TerminalKind::Succeeded) => {
                    settled_outputs.insert(key.to_owned(), Value::Object(child.output.clone()));
                }
                Some(_) => {
                    any_user_failed = true;
                }
                None => {
                    live_user_keys.push(child.key.clone());
                }
            }
        }
    }

    // Gate untrusted repository `[requires]` / `.env.ts` plans behind digest-keyed approval
    // before dispatching any setup or service step.
    let trust_gate = validated
        .plan
        .trust
        .as_ref()
        .filter(|t| t.requires_approval());
    let extra_stage = usize::from(trust_gate.is_some());

    let mut children = Vec::new();
    let mut wait_for = Vec::new();
    let stages = u32::try_from(validated.plan.steps.len() + extra_stage).ok();

    // Always run diff preflight first to verify effect_class AND trust.context == call.context
    // before dispatching TRUST_APPROVE_KEY or ANY user step.
    if !validated.plan.steps.is_empty() || trust_gate.is_some() {
        match dispatched_by_key.get(PREFLIGHT_KEY) {
            None => {
                if let (Ok(key), Ok(capability)) = (
                    IntentKey::new(PREFLIGHT_KEY),
                    CapabilityName::new(PLAN_APPLY),
                ) {
                    let mut diff_args = arguments.clone();
                    if let Some(obj) = diff_args.as_object_mut() {
                        obj.insert("mode".into(), json!("diff"));
                        obj.insert(
                            "plan_id".into(),
                            json!(format!("{}:preflight", validated.plan.plan_id)),
                        );
                    }
                    children.push(ChildSpec {
                        key: Some(key.clone()),
                        capability,
                        arguments: diff_args,
                        background: false,
                        after: Vec::new(),
                        authority: None,
                    });
                    wait_for.push(key);
                }
                return Planned {
                    children,
                    stages,
                    wait_for,
                };
            }
            Some(d) if d.settled.is_none() => {
                return Planned {
                    children,
                    stages,
                    wait_for: vec![d.key.clone()],
                };
            }
            Some(d) if d.settled != Some(TerminalKind::Succeeded) => {
                // Keep preflight in `wait_for` so `PlanApply::run` surfaces SW_WORK_PLAN_INVALID.
                return Planned {
                    children,
                    stages,
                    wait_for: vec![d.key.clone()],
                };
            }
            Some(d) => wait_for.push(d.key.clone()),
        }
    }

    if let Some(trust) = trust_gate
        && let Some(planned) = trust::plan_trust_gate(
            trust,
            &dispatched_by_key,
            stages,
            &mut children,
            &mut wait_for,
        )
    {
        return planned;
    }

    wait_for.extend(all_dispatched_user_keys);

    // If any active wave user step is still running, wait on it via kernel OperationSettled.
    if !live_user_keys.is_empty() {
        return Planned {
            children,
            stages,
            wait_for,
        };
    }

    // If any user step failed, enter deterministic reverse-topological rollback phase!
    if any_user_failed {
        let _ = plan_rollback_children(
            &validated,
            &dispatched_by_key,
            &settled_outputs,
            &mut children,
            &mut wait_for,
        );
        return Planned {
            children,
            stages,
            wait_for,
        };
    }

    // Otherwise find all ready next-wave steps whose `after` dependencies succeeded.
    let mut binding_failed = false;
    let mut next_wave = Vec::new();
    let mut wave_keys: Vec<IntentKey> = Vec::new();
    for &idx in &validated.topo_indices {
        let step = &validated.plan.steps[idx];
        if dispatched_by_key.contains_key(step.id.as_str()) {
            continue;
        }
        let all_deps_succeeded = step.after.iter().all(|dep| {
            let dep_cap = step_cap_by_id.get(dep.as_str()).copied().unwrap_or("");
            dispatched_by_key.get(dep.as_str()).is_some_and(|d| {
                d.settled == Some(TerminalKind::Succeeded)
                    && !step_output_failed(dep_cap, &d.output)
            })
        });
        if !all_deps_succeeded {
            continue;
        }
        let resolved_args = match resolve_step_arguments(step, &settled_outputs) {
            Ok(args) => args,
            Err(_) => {
                binding_failed = true;
                break;
            }
        };
        let Ok(key) = IntentKey::new(&step.id) else {
            return Planned::default();
        };
        let Ok(capability) = CapabilityName::new(&step.capability) else {
            return Planned::default();
        };
        wave_keys.push(key.clone());
        next_wave.push(ChildSpec {
            key: Some(key),
            capability,
            arguments: resolved_args,
            background: false,
            after: Vec::new(),
            authority: None,
        });
    }

    if binding_failed {
        let _ = plan_rollback_children(
            &validated,
            &dispatched_by_key,
            &settled_outputs,
            &mut children,
            &mut wait_for,
        );
        return Planned {
            children,
            stages,
            wait_for,
        };
    }

    if !next_wave.is_empty() {
        children.extend(next_wave);
        wait_for.extend(wave_keys);
    }
    Planned {
        children,
        stages,
        wait_for,
    }
}

pub(crate) struct PlanApply {
    pub(crate) daemon: FamilyDaemonSlot,
}

impl Verb for PlanApply {
    const NAME: &'static str = "plan.apply.v1";
    type Input = SwPlanV1;
    type Output = PlanApplyOutput;
    type Class = IdempotentWrite;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Validate and run an sw.plan.v1 DAG with reverse-topological cleanup.",
            "Run a declarative workload plan with typed output bindings.",
        )
        .prerequisite(
            "valid sw.plan.v1 DAG",
            Some("Match step effect_class to sw://views/registry."),
        )
        .arguments(&[
            ("version", "Must be \"sw.plan.v1\"."),
            ("plan_id", "Plan ID for context-scoped serialization."),
            ("mode", "\"apply\" (default) or \"diff\"."),
            (
                "trust",
                "Optional digest-keyed trust gate metadata for repository [requires] or .env.ts blueprints.",
            ),
            (
                "steps",
                "DAG steps with id, capability, effect_class, after, arguments, cleanup.",
            ),
        ])
        .example(json!({
            "version": PLAN_SCHEMA_VERSION,
            "plan_id": "demo-plan",
            "mode": "diff",
            "steps": [{
                "id": "step-1",
                "capability": crate::PLAN,
                "effect_class": "repeatable_read",
                "after": [],
                "arguments": {"subject": "res_1", "requirements": []}
            }]
        }))
        .cli(CliHint {
            path: Some(vec!["plan".into(), "apply".into()]),
            positional: Vec::new(),
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: SwPlanV1,
        call: EffectCall<'_>,
    ) -> Result<Ran<PlanApplyOutput>, WorkFailure> {
        let validated = validate_plan(input).map_err(WorkFailure::PlanInvalid)?;
        if let Some(trust) = &validated.plan.trust
            && trust.context != call.context.as_str()
        {
            return Err(WorkFailure::PlanInvalid(format!(
                "plan trust.context {:?} does not match operation context {:?}",
                trust.context,
                call.context.as_str()
            )));
        }
        let mode = validated.plan.mode.unwrap_or_default();

        let order: Vec<String> = validated
            .topo_indices
            .iter()
            .map(|&i| validated.plan.steps[i].id.clone())
            .collect();

        let trust_digest = validated
            .plan
            .trust
            .as_ref()
            .filter(|t| t.requires_approval())
            .map(|t| t.digest.clone());

        if mode == PlanMode::Diff {
            verify_effect_classes(&self.daemon, &validated).await?;
            let steps: Vec<StepOutcomeSummary> = validated
                .topo_indices
                .iter()
                .map(|&i| {
                    let s = &validated.plan.steps[i];
                    StepOutcomeSummary {
                        id: s.id.clone(),
                        capability: s.capability.clone(),
                        effect_class: s.effect_class,
                        after: s.after.clone(),
                        state: "planned".into(),
                        operation: None,
                        output: None,
                    }
                })
                .collect();
            let summary = format!(
                "Validated plan {:?} in diff mode ({} step(s): {}).",
                validated.plan.plan_id,
                steps.len(),
                order.join(" -> ")
            );
            return Ok(Ran::new(
                PlanApplyOutput {
                    version: validated.plan.version,
                    plan_id: validated.plan.plan_id.clone(),
                    mode,
                    applied: false,
                    trust_digest,
                    order,
                    steps,
                },
                json!({
                    "plan_id": validated.plan.plan_id,
                    "mode": "diff",
                    "applied": false,
                }),
                summary,
            ));
        }

        let children_by_key: BTreeMap<&str, &ChildOutcome> =
            call.children.iter().map(|c| (c.key.as_str(), c)).collect();
        if let Some(pre) = children_by_key.get(PREFLIGHT_KEY)
            && pre.state != TerminalKind::Succeeded
        {
            let detail = pre
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("plan preflight validation failed");
            return Err(WorkFailure::PlanInvalid(detail.to_owned()));
        }
        if trust_digest.is_some() {
            trust::verify_trust_outcome(&children_by_key)?;
        }
        let step_cap_by_id: BTreeMap<&str, &str> = validated
            .plan
            .steps
            .iter()
            .map(|s| (s.id.as_str(), s.capability.as_str()))
            .collect();
        let mut settled_outputs: BTreeMap<String, Value> = BTreeMap::new();
        let mut cleanups_ran = 0usize;
        for child in call.children {
            if child.key.as_str().starts_with("cleanup:") {
                cleanups_ran += 1;
            } else {
                let cap = step_cap_by_id
                    .get(child.key.as_str())
                    .copied()
                    .unwrap_or("");
                if child.state == TerminalKind::Succeeded && !step_output_failed(cap, &child.output)
                {
                    settled_outputs.insert(
                        child.key.as_str().to_owned(),
                        Value::Object(child.output.clone()),
                    );
                }
            }
        }

        // Propagate any step failure (or readiness holds=false) ONLY AFTER all reverse-topological
        // cleanups have settled.
        for &idx in &validated.topo_indices {
            let step = &validated.plan.steps[idx];
            if let Some(outcome) = children_by_key.get(step.id.as_str()) {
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
            }
        }

        let mut steps = Vec::with_capacity(validated.plan.steps.len());
        for &idx in &validated.topo_indices {
            let step = &validated.plan.steps[idx];
            match children_by_key.get(step.id.as_str()) {
                Some(outcome) => {
                    steps.push(StepOutcomeSummary {
                        id: step.id.clone(),
                        capability: step.capability.clone(),
                        effect_class: step.effect_class,
                        after: step.after.clone(),
                        state: outcome.state.as_str().to_owned(),
                        operation: Some(outcome.operation.to_string()),
                        output: Some(Value::Object(outcome.output.clone())),
                    });
                }
                None => {
                    // Surface the exact binding resolution failure that halted dispatch.
                    if let Err(err) = resolve_step_arguments(step, &settled_outputs) {
                        return Err(WorkFailure::PlanBinding(err));
                    }
                    return Err(WorkFailure::PlanBinding(format!(
                        "step {:?} was not dispatched before plan composition",
                        step.id
                    )));
                }
            }
        }

        let summary = format!(
            "Applied plan {:?} ({} step(s) succeeded in context {}).",
            validated.plan.plan_id,
            steps.len(),
            call.context
        );
        Ok(Ran::new(
            PlanApplyOutput {
                version: validated.plan.version,
                plan_id: validated.plan.plan_id.clone(),
                mode,
                applied: true,
                trust_digest,
                order,
                steps,
            },
            json!({
                "plan_id": validated.plan.plan_id,
                "mode": "apply",
                "applied": true,
                "context": call.context.as_str(),
            }),
            summary,
        ))
    }
}

/// Registers `plan.apply.v1`, `work.cleanup.v1`, `work.cleanup.verify.v1`, and `work.project.approve.v1` on the work family's composer.
pub(crate) fn register(composer: &mut Composer) -> Result<(), RegisterError> {
    let daemon = composer.daemon();
    composer.capability(complete(
        declare(
            PlanApply {
                daemon: daemon.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.admits = Some(ArgumentsCheck(Arc::new(validate_arguments)));
            o.leases = vec![
                LeaseDecl::member(
                    ResourceKind::Workflow,
                    Mode::ExclusiveWrite,
                    "/plan_id",
                    PLAN_LEASE_TTL,
                )
                .naming("the plan's one execution")
                .context_scoped(),
            ];
            o.when_busy = WhenBusy::Reject;
            o.interruptible = true;
            o.resource = Some("/plan_id".into());
            o.timeout = PLAN_COMPOSE_TIMEOUT;
            o.publishes = vec!["operation".into()];
            o.composite = Some(Composite {
                plan: Arc::new(build_child_plan),
                policy: WaitPolicy::AllSettled,
                cleanup: Some(Arc::new(cleanup_plan) as CleanupPlan),
            });
        }),
    )?);
    let plan_parent = CapabilityName::new(PLAN_APPLY)?;
    composer.capability(complete(
        declare(
            WorkCleanup {
                daemon: daemon.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.admits = Some(ArgumentsCheck(Arc::new(validate_work_cleanup)));
            o.child_of = Some(ChildOnly {
                parent: plan_parent,
                reason: reason::SW_WORK_PLAN_INVALID,
            });
            o.timeout = PLAN_COMPOSE_TIMEOUT;
            o.publishes = vec!["operation".into()];
            o.composite = Some(Composite {
                plan: Arc::new(build_work_cleanup_plan),
                policy: WaitPolicy::AllSettled,
                cleanup: None,
            });
        }),
    )?);
    let cleanup_parent = CapabilityName::new(WORK_CLEANUP)?;
    composer.capability(complete(
        declare(WorkCleanupVerify { daemon }, ADAPTER).options(|o| {
            o.admits = Some(ArgumentsCheck(Arc::new(validate_work_cleanup)));
            o.child_of = Some(ChildOnly {
                parent: cleanup_parent,
                reason: reason::SW_WORK_PLAN_INVALID,
            });
            o.timeout = PLAN_COMPOSE_TIMEOUT;
            o.publishes = vec!["operation".into()];
        }),
    )?);
    trust::register(composer)?;
    Ok(())
}
