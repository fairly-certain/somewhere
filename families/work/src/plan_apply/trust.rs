//! Digest-keyed `[requires]` / `.env.ts` trust approval gate (`work.project.approve.v1`).
//!
//! A committed `<repo>/somewhere.toml` or `.env.ts` blueprint is untrusted repository input:
//! whenever a `sw.plan.v1` carries non-empty `[requires]` (broker destinations, secrets, VPN,
//! network, bundles, or non-local providers) or a `blueprint_digest`, `plan.apply.v1` dispatches
//! `work.project.approve.v1` before any setup or service step. The shipped default policy asks
//! on `work.project.approve.v1` with a resource derived from `(context, digest, requested items)`,
//! so an `always` reply saves an exact `(context, digest)` approval that avoids re-prompting until
//! `[requires]` or the blueprint changes its digest.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compose::FamilyRegistrar as Composer;
use sw_kernel_types::{
    ArgumentsCheck, CapabilityName, ChildOnly, ChildOutcome, ChildSpec, DeriveLease, Dispatched,
    EffectCall, IntentKey, MachineNames, Planned, ResourceAt, SourceRefused, TerminalKind,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb, complete, declare};

use crate::verbs::{WorkFailure, reason};
use crate::{ADAPTER, RegisterError};

use super::ir::PlanTrust;

/// Reserved composite child key for the trust approval step dispatched by `plan.apply.v1`.
pub const TRUST_APPROVE_KEY: &str = "project-trust-approve";

/// The `work.project.approve.v1` capability name.
pub const PROJECT_APPROVE: &str = ProjectApprove::NAME;

/// Settled output of `work.project.approve.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct ProjectApproveOutput {
    pub approved: bool,
    pub context: String,
    pub project_root: String,
    pub digest: String,
    pub resource: String,
}

/// Formats the deterministic resource identifier used by the kernel's Decision & `SavedPattern`
/// approval matcher: `project-trust:<context>:<digest>(<sorted-requested-summary>)`.
pub fn format_trust_resource(trust: &PlanTrust) -> String {
    let mut parts = Vec::new();
    let req = trust.to_project_requires();
    if !req.destinations.is_empty() {
        parts.push(format!("destinations={}", req.destinations.join(",")));
    }
    if !req.secrets.is_empty() {
        parts.push(format!("secrets={}", req.secrets.join(",")));
    }
    if let Some(vpn) = &req.vpn {
        parts.push(format!("vpn={}", vpn.label()));
    }
    if !req.network.is_empty() {
        parts.push(format!("network={}", req.network.join(",")));
    }
    if !req.providers.is_empty() {
        parts.push(format!("providers={}", req.providers.join(",")));
    }
    if !req.bundles.is_empty() {
        parts.push(format!("bundles={}", req.bundles.join(",")));
    }
    if let Some(bp) = trust
        .blueprint_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push(format!("blueprint={bp}"));
    }
    let summary = parts.join(";");
    if summary.is_empty() {
        format!("project-trust:{}:{}", trust.context, trust.digest)
    } else {
        format!(
            "project-trust:{}:{}({summary})",
            trust.context, trust.digest
        )
    }
}

fn derive_trust_resource(arguments: &Value, _machines: &dyn MachineNames) -> Option<String> {
    let trust: PlanTrust = serde_json::from_value(arguments.clone()).ok()?;
    Some(format_trust_resource(&trust))
}

fn validate_approve_arguments(arguments: &Value) -> Result<(), SourceRefused> {
    let trust: PlanTrust = serde_json::from_value(arguments.clone())
        .map_err(|e| SourceRefused::new(reason::SW_WORK_PLAN_INVALID, e.to_string()))?;
    trust
        .validate()
        .map_err(|e| SourceRefused::new(reason::SW_WORK_PLAN_INVALID, e))
}

pub(crate) struct ProjectApprove;

impl Verb for ProjectApprove {
    const NAME: &'static str = "work.project.approve.v1";
    type Input = PlanTrust;
    type Output = ProjectApproveOutput;
    type Class = IdempotentWrite;
    type Failure = WorkFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify digest-keyed trust approval for a project's [requires] or blueprint.",
            "Never directly: plan.apply.v1 dispatches this step to gate untrusted [requires] or .env.ts blueprints behind a digest-keyed Decision.",
        )
        .prerequisite(
            "project manifest or blueprint",
            Some("Compiled by plan.apply.v1 when a project declares [requires] or a .env.ts blueprint."),
        )
        .arguments(&[
            ("project_root", "Canonical project root path."),
            ("context", "Target ContextId."),
            ("digest", "Canonical RFC 8785 trust digest."),
            ("destinations", "Requested broker destinations."),
            ("secrets", "Requested logical secret names."),
            ("vpn", "Requested VPN flag or profile."),
            ("network", "Requested network names."),
            ("providers", "Requested compute providers."),
            ("bundles", "Requested extension bundles."),
            ("blueprint_digest", "Optional .env.ts blueprint digest."),
        ])
        .example(json!({
            "project_root": "/repo/demo",
            "context": "default",
            "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
        }))
    }

    async fn run(
        &self,
        input: PlanTrust,
        call: EffectCall<'_>,
    ) -> Result<Ran<ProjectApproveOutput>, WorkFailure> {
        input.validate().map_err(WorkFailure::PlanInvalid)?;
        if input.context != call.context.as_str() {
            return Err(WorkFailure::PlanInvalid(format!(
                "trust approval context {:?} does not match operation context {:?}",
                input.context,
                call.context.as_str()
            )));
        }
        let resource = format_trust_resource(&input);
        let summary = format!(
            "Approved project trust boundary for {} in context {} ({}).",
            input.project_root, input.context, input.digest
        );
        let out = ProjectApproveOutput {
            approved: true,
            context: input.context.clone(),
            project_root: input.project_root.clone(),
            digest: input.digest.clone(),
            resource: resource.clone(),
        };
        Ok(Ran::new(
            out,
            json!({
                "approved": true,
                "context": input.context,
                "digest": input.digest,
                "resource": resource,
            }),
            summary,
        ))
    }
}

/// Advances or blocks the `plan.apply.v1` composite on `work.project.approve.v1`.
/// Returns `Some(Planned)` while waiting on or failing the trust gate; returns `None` once
/// `TRUST_APPROVE_KEY` has settled `Succeeded` (and pushes its key into `wait_for`).
pub(super) fn plan_trust_gate(
    trust: &PlanTrust,
    dispatched_by_key: &BTreeMap<&str, &Dispatched>,
    stages: Option<u32>,
    children: &mut Vec<ChildSpec>,
    wait_for: &mut Vec<IntentKey>,
) -> Option<Planned> {
    match dispatched_by_key.get(TRUST_APPROVE_KEY) {
        None => {
            let (Ok(trust_key), Ok(capability), Ok(trust_args)) = (
                IntentKey::new(TRUST_APPROVE_KEY),
                CapabilityName::new(PROJECT_APPROVE),
                serde_json::to_value(trust),
            ) else {
                return Some(Planned::default());
            };
            children.push(ChildSpec {
                key: Some(trust_key.clone()),
                capability,
                arguments: trust_args,
                background: false,
                after: Vec::new(),
                authority: None,
            });
            wait_for.push(trust_key);
            Some(Planned {
                children: std::mem::take(children),
                stages,
                wait_for: std::mem::take(wait_for),
            })
        }
        Some(d) if d.settled != Some(TerminalKind::Succeeded) => {
            wait_for.push(d.key.clone());
            Some(Planned {
                children: std::mem::take(children),
                stages,
                wait_for: std::mem::take(wait_for),
            })
        }
        Some(d) => {
            wait_for.push(d.key.clone());
            None
        }
    }
}

/// Verifies in `PlanApply::run` that `TRUST_APPROVE_KEY` settled `Succeeded` when required.
pub(super) fn verify_trust_outcome(
    children_by_key: &BTreeMap<&str, &ChildOutcome>,
) -> Result<(), WorkFailure> {
    match children_by_key.get(TRUST_APPROVE_KEY) {
        Some(outcome) if outcome.state == TerminalKind::Succeeded => Ok(()),
        Some(outcome) => {
            let detail = outcome
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("project trust approval was rejected or denied");
            Err(WorkFailure::PlanStepFailed(format!(
                "project trust approval ({}) ended {}: {detail}",
                outcome.operation,
                outcome.state.as_str()
            )))
        }
        None => Err(WorkFailure::PlanInvalid(
            "project trust approval did not run before plan composition".into(),
        )),
    }
}

/// Registers `work.project.approve.v1` on the work family's composer.
pub(crate) fn register(composer: &mut Composer) -> Result<(), RegisterError> {
    let plan_parent = CapabilityName::new(super::PLAN_APPLY)?;
    composer.capability(complete(declare(ProjectApprove, ADAPTER).options(|o| {
        o.admits = Some(ArgumentsCheck(Arc::new(validate_approve_arguments)));
        o.child_of = Some(ChildOnly {
            parent: plan_parent,
            reason: reason::SW_WORK_PLAN_INVALID,
        });
        o.resource = Some(ResourceAt::Derived(DeriveLease(Arc::new(
            derive_trust_resource,
        ))));
        o.timeout = SignedDuration::from_secs(30);
        o.publishes = vec!["operation".into()];
    }))?);
    Ok(())
}
