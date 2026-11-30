//! Live-registry `effect_class` verification helpers and internal `work.cleanup.verify.v1`
//! read verb dispatched by `work.cleanup.v1` before running any cleanup step.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyDaemonSlot;
use sw_kernel_types::{EffectCall, ViewRequest};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::cleanup::WorkCleanupStep;
use super::ir::{PlanEffectClass, ValidatedPlan};
use crate::verbs::WorkFailure;

async fn registry_effect_class(
    daemon: &sw_compose::FamilyDaemon,
    checked: &mut BTreeMap<String, String>,
    capability: &str,
) -> Result<String, WorkFailure> {
    if let Some(cached) = checked.get(capability) {
        return Ok(cached.clone());
    }
    let mut offset = 0usize;
    loop {
        let page = daemon
            .view(ViewRequest {
                view: "registry".into(),
                budget: sw_kernel_types::Budget {
                    rows: Some(256),
                    bytes: None,
                },
                offset,
                arguments: BTreeMap::from([("capability".into(), capability.to_owned())]),
                ..ViewRequest::default()
            })
            .await
            .map_err(|e| {
                WorkFailure::PlanInvalid(format!(
                    "failed to read registry View while verifying capability {capability:?} (offset {offset}): {e}"
                ))
            })?;
        let batch_len = page.rows.len();
        if let Some(effect) = page.rows.into_iter().find_map(|row| {
            let cur = row.get("current").unwrap_or(&row);
            (cur.get("capability").and_then(Value::as_str) == Some(capability))
                .then(|| cur.get("effect").and_then(Value::as_str).map(str::to_owned))
                .flatten()
        }) {
            checked.insert(capability.to_owned(), effect.clone());
            return Ok(effect);
        }
        if page.omissions.continuation.is_none() || batch_len == 0 {
            break;
        }
        offset = offset.saturating_add(batch_len);
    }
    Err(WorkFailure::PlanInvalid(format!(
        "capability {capability:?} is not declared in the live registry"
    )))
}

/// Verifies every step's (and cleanup step's) declared `effect_class` against the live registry.
/// Fails closed if the daemon handle is unavailable, the registry View read fails, or any
/// referenced capability is absent from the registry.
pub(super) async fn verify_effect_classes(
    daemon_slot: &FamilyDaemonSlot,
    validated: &ValidatedPlan,
) -> Result<(), WorkFailure> {
    let daemon = daemon_slot.get().ok_or_else(|| {
        WorkFailure::PlanInvalid(
            "daemon registry handle unavailable while verifying plan effect_class declarations"
                .into(),
        )
    })?;
    let mut checked: BTreeMap<String, String> = BTreeMap::new();
    for step in &validated.plan.steps {
        let actual = registry_effect_class(daemon, &mut checked, &step.capability).await?;
        if actual != step.effect_class.as_str() {
            return Err(WorkFailure::PlanInvalid(format!(
                "step {:?} declares effect_class {:?} for {}, but registry declares {:?}",
                step.id,
                step.effect_class.as_str(),
                step.capability,
                actual
            )));
        }
        if let Some(cleanup) = &step.cleanup {
            let actual = registry_effect_class(daemon, &mut checked, &cleanup.capability).await?;
            match cleanup.effect_class {
                Some(declared) if actual != declared.as_str() => {
                    return Err(WorkFailure::PlanInvalid(format!(
                        "step {:?} cleanup declares effect_class {:?} for {}, but registry declares {:?}",
                        step.id,
                        declared.as_str(),
                        cleanup.capability,
                        actual
                    )));
                }
                None if actual == PlanEffectClass::NonReplayable.as_str() => {
                    return Err(WorkFailure::PlanInvalid(format!(
                        "step {:?} cleanup capability {} is non_replayable and must declare effect_class explicitly",
                        step.id, cleanup.capability
                    )));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Verifies every `work.cleanup.v1` step's declared `effect_class` against the live registry,
/// failing closed on unavailable daemon handle, View error, or missing capability.
pub(super) async fn verify_cleanup_effect_classes(
    daemon_slot: &FamilyDaemonSlot,
    steps: &[WorkCleanupStep],
) -> Result<(), WorkFailure> {
    let daemon = daemon_slot.get().ok_or_else(|| {
        WorkFailure::PlanInvalid(
            "daemon registry handle unavailable while verifying work.cleanup.v1 effect_class declarations"
                .into(),
        )
    })?;
    let mut checked: BTreeMap<String, String> = BTreeMap::new();
    for step in steps {
        let actual = registry_effect_class(daemon, &mut checked, &step.capability).await?;
        match step.effect_class {
            Some(declared) if actual != declared.as_str() => {
                return Err(WorkFailure::PlanInvalid(format!(
                    "cleanup step {:?} declares effect_class {:?} for {}, but registry declares {:?}",
                    step.id,
                    declared.as_str(),
                    step.capability,
                    actual
                )));
            }
            None if actual == PlanEffectClass::NonReplayable.as_str() => {
                return Err(WorkFailure::PlanInvalid(format!(
                    "cleanup step {:?} capability {} is non_replayable and must declare effect_class explicitly",
                    step.id, step.capability
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Input arguments for internal `work.cleanup.verify.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkCleanupVerifyInput {
    pub(crate) plan_id: String,
    #[serde(default)]
    pub(crate) steps: Vec<WorkCleanupStep>,
}

/// Settled output of internal `work.cleanup.verify.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct WorkCleanupVerifyOutput {
    pub(crate) plan_id: String,
    pub(crate) verified: usize,
}

pub(crate) struct WorkCleanupVerify {
    pub(crate) daemon: FamilyDaemonSlot,
}

impl Verb for WorkCleanupVerify {
    const NAME: &'static str = "work.cleanup.verify.v1";
    type Input = WorkCleanupVerifyInput;
    type Output = WorkCleanupVerifyOutput;
    type Class = RepeatableRead;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify work.cleanup.v1 step effect_class declarations against the live registry.",
            "Never directly: work.cleanup.v1 dispatches this preflight read before running any cleanup step.",
        )
        .prerequisite(
            "active work.cleanup.v1 parent",
            Some("Dispatched automatically by work.cleanup.v1 before any cleanup step."),
        )
        .example(json!({
            "plan_id": "demo-plan:cleanup:preflight",
            "steps": [{
                "id": "rollback-0",
                "capability": crate::PLAN,
                "effect_class": "repeatable_read",
                "arguments": {"subject": "res_1", "requirements": []}
            }]
        }))
        .arguments(&[
            ("plan_id", "Unique preflight identifier derived from the cleanup plan."),
            ("steps", "Ordered cleanup steps whose effect_class declarations are verified."),
        ])
    }

    async fn run(
        &self,
        input: WorkCleanupVerifyInput,
        _call: EffectCall<'_>,
    ) -> Result<Ran<WorkCleanupVerifyOutput>, WorkFailure> {
        verify_cleanup_effect_classes(&self.daemon, &input.steps).await?;
        let verified = input.steps.len();
        let summary = format!(
            "Verified {verified} cleanup step(s) for cancelled plan {:?}.",
            input.plan_id
        );
        Ok(Ran::new(
            WorkCleanupVerifyOutput {
                plan_id: input.plan_id.clone(),
                verified,
            },
            json!({"plan_id": input.plan_id, "verified": verified}),
            summary,
        ))
    }
}
