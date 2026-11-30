//! `work.plan.v1`: pure bounded planning over conditions and offers, folding its grounded
//! explanation into the `plans` View (facts-and-offers.md, F3).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyDaemonSlot;
use sw_conditions::{
    Condition, ConditionRow, DEFAULT_SCOPE, PlanInput, PlanRequest, PlanResult, plan,
};
use sw_kernel_types::describe::CliHint;
use sw_kernel_types::{Code, EffectCall, EffectError};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Unreadable, Verb};

use crate::{OfferSource, WorkAccessChecker, read_condition_rows};

pub mod reason {
    sw_verb::reasons! {
        /// The work input did not match the capability schema.
        SW_WORK_INPUT_INVALID: permanent =>
            "Check the arguments against sw://views/registry?capability=work.plan.v1 and retry.",
        /// One of the requested conditions is invalid or missing canonical fields.
        SW_WORK_CONDITION_INVALID: permanent =>
            "Pass valid typed condition requirements and retry work.plan.v1.",
        /// No recipe rule matched the ticket and no `--recipe` override was given.
        SW_WORK_RECIPE_REQUIRED: permanent =>
            "Pass `recipe` explicitly or configure a recipe rule for the ticket's project, then retry work.start.v1.",
        /// No active workspace exists for the requested ticket.
        SW_WORK_UNKNOWN_TICKET: permanent =>
            "Read the workspaces View or start work first with work.start.v1.",
        /// Automatic re-planning reached its bound and requires person intervention.
        SW_WORK_REPLAN_BOUND: permanent =>
            "Read the plans View to inspect the unmet condition or approval ask, resolve it, then call work.start.v1.",
        /// Establishing, applying, or releasing workspace resources failed.
        SW_WORK_LIFECYCLE_FAILED: transient =>
            "Read the operation evidence and workspaces View, then retry or call work.continue.v1.",
        /// The submitted sw.plan.v1 document failed schema, DAG, or reference validation.
        SW_WORK_PLAN_INVALID: permanent =>
            "Fix the plan document version, plan_id, DAG dependencies, or output references and retry plan.apply.v1.",
        /// A plan step's producer output reference did not resolve against the settled upstream output.
        SW_WORK_PLAN_BINDING_FAILED: permanent =>
            "Inspect the upstream step output and correct the JSON pointer binding before retrying plan.apply.v1.",
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum WorkFailure {
    #[error("invalid work input: {0}")]
    Invalid(String),
    #[error("invalid condition requirement: {0}")]
    InvalidCondition(String),
    #[error("{0}")]
    RecipeRequired(String),
    #[error("no workspace tracked for ticket {0:?}")]
    UnknownWork(String),
    #[error("re-plan bound reached for ticket {0:?}; inspect plans View")]
    ReplanBoundExceeded(String),
    #[error("workspace lifecycle failed: {0}")]
    Lifecycle(String),
    #[error("invalid sw.plan.v1 plan: {0}")]
    PlanInvalid(String),
    #[error("plan output binding failed: {0}")]
    PlanBinding(String),
    #[error("plan step failed: {0}")]
    PlanStepFailed(String),
}

impl From<Unreadable> for WorkFailure {
    fn from(error: Unreadable) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<WorkFailure> for EffectError {
    fn from(err: WorkFailure) -> Self {
        let (reason_code, retryable) = match &err {
            WorkFailure::Invalid(_) => (reason::SW_WORK_INPUT_INVALID, false),
            WorkFailure::InvalidCondition(_) => (reason::SW_WORK_CONDITION_INVALID, false),
            WorkFailure::RecipeRequired(_) => (reason::SW_WORK_RECIPE_REQUIRED, false),
            WorkFailure::UnknownWork(_) => (reason::SW_WORK_UNKNOWN_TICKET, false),
            WorkFailure::ReplanBoundExceeded(_) => (reason::SW_WORK_REPLAN_BOUND, false),
            WorkFailure::Lifecycle(_) => (reason::SW_WORK_LIFECYCLE_FAILED, true),
            WorkFailure::PlanInvalid(_) => (reason::SW_WORK_PLAN_INVALID, false),
            WorkFailure::PlanBinding(_) => (reason::SW_WORK_PLAN_BINDING_FAILED, false),
            WorkFailure::PlanStepFailed(_) => (sw_kernel_types::reason::SW_CHILD_FAILED, false),
        };
        EffectError {
            code: Code::Failed,
            reason: reason_code,
            message: err.to_string(),
            chain: Vec::new(),
            retryable,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct RequirementArg {
    #[serde(rename = "type")]
    condition_type: String,
    #[serde(default)]
    arguments: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct PlanWorkInput {
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub requirements: Vec<Value>,
    #[serde(default)]
    pub without: Vec<String>,
    #[serde(default)]
    pub allowed_instances: Vec<String>,
    #[serde(default)]
    pub preferences: Vec<String>,
    #[serde(default)]
    pub conditions: Vec<Value>,
    #[serde(default)]
    pub subject_generations: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct PlanWorkOutput {
    pub subject: String,
    pub status: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<String>,
    pub plans: Vec<Value>,
}

pub(crate) struct Plan {
    pub daemon: FamilyDaemonSlot,
    pub offers: Arc<dyn OfferSource>,
    pub access: Arc<dyn WorkAccessChecker>,
}

impl Verb for Plan {
    const NAME: &'static str = "work.plan.v1";
    type Input = PlanWorkInput;
    type Output = PlanWorkOutput;
    type Class = RepeatableRead;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Plan conditions against offers in the plans View.",
            "Inspect selected offer, exclusions, and approvals.",
        )
        .prerequisite("registered offers", None)
        .arguments(&[
            ("subject", "Subject ID."),
            ("scope", "Scope."),
            ("requirements", "Conditions."),
            ("without", "Excluded tags."),
            ("allowed_instances", "Instances."),
            ("preferences", "Preferred offers."),
            ("conditions", "Inline rows."),
            ("subject_generations", "Generations."),
        ])
        .example(json!({"subject": "res_1", "requirements": [{"type": "reach.v1"}]}))
        .cli(CliHint {
            path: Some(vec!["work".into(), "plan".into()]),
            positional: vec!["subject".into()],
            columns: Vec::new(),
        })
    }

    async fn run(
        &self,
        input: PlanWorkInput,
        call: EffectCall<'_>,
    ) -> Result<Ran<PlanWorkOutput>, WorkFailure> {
        let scope = input
            .scope
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_SCOPE)
            .to_owned();

        let mut requirements = Vec::with_capacity(input.requirements.len());
        for raw in &input.requirements {
            let req: RequirementArg = serde_json::from_value(raw.clone())
                .map_err(|e| WorkFailure::InvalidCondition(e.to_string()))?;
            let cond = Condition::new(&req.condition_type, req.arguments, &scope)
                .map_err(|e| WorkFailure::InvalidCondition(e.to_string()))?;
            requirements.push(cond);
        }

        let mut condition_rows = read_condition_rows(&self.daemon).await;
        for raw in &input.conditions {
            let row: ConditionRow = serde_json::from_value(raw.clone())
                .map_err(|e| WorkFailure::InvalidCondition(format!("inline condition row: {e}")))?;
            condition_rows.push(row);
        }

        let offers = self.offers.offers();
        let request = PlanRequest {
            subject: input.subject.clone(),
            scope: scope.clone(),
            requirements,
            without: input.without,
            allowed_instances: input.allowed_instances,
            preferences: input.preferences,
        };
        let subject_generations: BTreeMap<String, u64> = if input.subject_generations.is_null() {
            BTreeMap::new()
        } else {
            serde_json::from_value(input.subject_generations)
                .map_err(|e| WorkFailure::Invalid(format!("subject_generations: {e}")))?
        };
        let result: PlanResult = plan(&PlanInput {
            request: &request,
            offers: &offers,
            conditions: &condition_rows,
            subject_generations: &subject_generations,
            now: call.accepted,
            access: self.access.as_ref(),
        });

        let status = serde_json::to_value(result.status)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "unknown".into());
        let explain_row = json!({
            "subject": input.subject,
            "scope": result.scope,
            "status": status,
            "digest": result.digest,
            "selected": result.selected,
            "steps": result.steps,
            "choices": result.choices,
            "candidates": result.candidates,
            "actions": result.actions,
            "satisfied": result.satisfied,
            "unmet": result.unmet,
            "incomplete_reason": result.incomplete_reason,
            "at": call.accepted.to_string(),
        });

        let summary = match &result.selected {
            Some(sel) => format!(
                "Planned {} for {} (status={status}, selected={sel}, digest={}).",
                result.steps.len(),
                input.subject,
                result.digest
            ),
            None => format!(
                "Planned for {} (status={status}, digest={}).",
                input.subject, result.digest
            ),
        };

        Ok(Ran::new(
            PlanWorkOutput {
                subject: input.subject.clone(),
                status: status.clone(),
                digest: result.digest.clone(),
                selected: result.selected.clone(),
                plans: vec![explain_row],
            },
            json!({
                "subject": input.subject,
                "status": status,
                "selected": result.selected,
                "digest": result.digest,
            }),
            summary,
        ))
    }
}
