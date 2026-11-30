//! Canonical `sw.plan.v1` IR types, DAG validator, trust metadata, and JSON Pointer
//! output-reference resolver. Zero compute, network, code-host, ticket or registry kind names
//! appear here (Rule 14).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sw_config::{ProjectRequires, ProjectVpnRequirement, compute_project_trust_digest};
use sw_kernel_types::{CLEANUP_KEY, CapabilityName, ContextId, IntentKey};
use sw_verb::schemars::JsonSchema;

use super::trust::TRUST_APPROVE_KEY;

/// Supported `sw.plan.v1` schema version string.
pub const PLAN_SCHEMA_VERSION: &str = concat!("sw.plan", ".v1");

/// Internal or recursive capabilities forbidden inside user `sw.plan.v1` steps and cleanups.
const FORBIDDEN_CAPABILITIES: &[&str] = &[
    super::PLAN_APPLY,
    super::WORK_CLEANUP,
    super::WORK_CLEANUP_VERIFY,
    concat!("offload.cleanup", ".v1"),
    super::PROJECT_APPROVE,
];

pub(super) fn is_forbidden_capability(capability: &str) -> bool {
    FORBIDDEN_CAPABILITIES.contains(&capability)
}

/// Execution mode for `plan.apply.v1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum PlanMode {
    /// Execute every step in topological order via durable `Composite` children.
    #[default]
    Apply,
    /// Validate the DAG and report the planned waves without dispatching any child.
    Diff,
}

/// Explicit per-step effect class declared in `sw.plan.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(rename_all = "snake_case")]
pub enum PlanEffectClass {
    RepeatableRead,
    IdempotentWrite,
    ReconcilableWrite,
    NonReplayable,
}

impl PlanEffectClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RepeatableRead => "repeatable_read",
            Self::IdempotentWrite => "idempotent_write",
            Self::ReconcilableWrite => "reconcilable_write",
            Self::NonReplayable => "non_replayable",
        }
    }
}

/// VPN requirement carried in [`PlanTrust`]: `true` (default VPN) or a named profile string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(untagged)]
pub enum PlanVpnRequirement {
    Enabled(bool),
    Profile(String),
}

impl PlanVpnRequirement {
    pub fn label(&self) -> &str {
        match self {
            Self::Enabled(_) => "default",
            Self::Profile(p) => p.as_str(),
        }
    }

    pub fn from_config(req: &ProjectVpnRequirement) -> Self {
        match req {
            ProjectVpnRequirement::Enabled(b) => Self::Enabled(*b),
            ProjectVpnRequirement::Profile(p) => Self::Profile(p.clone()),
        }
    }

    pub fn to_config(&self) -> Option<ProjectVpnRequirement> {
        match self {
            Self::Enabled(true) => Some(ProjectVpnRequirement::Enabled(true)),
            Self::Enabled(false) => None,
            Self::Profile(p) => Some(ProjectVpnRequirement::Profile(p.clone())),
        }
    }
}

/// Digest-keyed trust gate metadata carried on `sw.plan.v1` when a repository manifest declares
/// `[requires]` or executes a `.env.ts` blueprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct PlanTrust {
    pub project_root: String,
    pub context: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<PlanVpnRequirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundles: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blueprint_digest: Option<String>,
}

impl PlanTrust {
    /// Converts this trust block's requested capabilities into a normalized [`ProjectRequires`].
    pub fn to_project_requires(&self) -> ProjectRequires {
        ProjectRequires {
            destinations: self.destinations.clone(),
            secrets: self.secrets.clone(),
            vpn: self.vpn.as_ref().and_then(PlanVpnRequirement::to_config),
            network: self.network.clone(),
            providers: self.providers.clone(),
            bundles: self.bundles.clone(),
        }
        .normalized()
    }

    /// Returns `true` when this trust block requests any privileged capability (`destinations`,
    /// `secrets`, `vpn`, `network`, `bundles`, non-local `providers`, or `.env.ts` blueprint).
    pub fn requires_approval(&self) -> bool {
        requires_trust_approval(
            &self.to_project_requires(),
            self.blueprint_digest.as_deref(),
        )
    }

    /// Recomputes the canonical RFC 8785 digest expected for this trust block.
    pub fn expected_digest(&self) -> Result<String, String> {
        compute_project_trust_digest(
            &self.project_root,
            &self.context,
            &self.to_project_requires(),
            self.blueprint_digest.as_deref(),
        )
        .map_err(|e| e.to_string())
    }

    /// Validates that context, project_root, and digest match the canonical RFC 8785 digest.
    pub fn validate(&self) -> Result<(), String> {
        if self.project_root.trim().is_empty() {
            return Err("trust.project_root must be non-empty".into());
        }
        ContextId::new(self.context.as_str())
            .map_err(|e| format!("trust.context {:?} is invalid: {e}", self.context))?;
        let expected = self.expected_digest()?;
        if self.digest != expected {
            return Err(format!(
                "trust.digest {:?} does not match canonical requires digest {:?}",
                self.digest, expected
            ));
        }
        Ok(())
    }
}

/// Returns `true` when `[requires]` or a `.env.ts` blueprint requires a digest-keyed `Decision`.
/// Plain local manifests (empty `[requires]` or only exact lowercase local-free providers) return
/// `false`.
pub fn requires_trust_approval(requires: &ProjectRequires, blueprint_digest: Option<&str>) -> bool {
    requires.requires_trust_approval(blueprint_digest)
}

/// Typed reference to an upstream producer step's settled JSON output via RFC 6901 JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct OutputRef {
    #[serde(alias = "$from")]
    pub from: String,
    pub path: String,
}

/// Optional cleanup child specification for a step on cancellation/failure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct StepCleanup {
    pub capability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect_class: Option<PlanEffectClass>,
    #[serde(default = "empty_object")]
    pub arguments: Value,
}

/// One step in a `sw.plan.v1` execution DAG.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct PlanStep {
    pub id: String,
    pub capability: String,
    pub effect_class: PlanEffectClass,
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default = "empty_object")]
    pub arguments: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bindings: Option<BTreeMap<String, OutputRef>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<StepCleanup>,
}

/// Canonical `sw.plan.v1` IR document accepted by `plan.apply.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub struct SwPlanV1 {
    pub version: String,
    pub plan_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<PlanMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<PlanTrust>,
    pub steps: Vec<PlanStep>,
}

impl SwPlanV1 {
    /// Validates this `sw.plan.v1` document (version, plan_id, trust digest, DAG acyclicity, and
    /// producer output references).
    pub fn validate(&self) -> Result<ValidatedPlan, String> {
        validate_plan(self.clone())
    }
}

/// Per-step summary reported in `plan.apply.v1`'s settled output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct StepOutcomeSummary {
    pub id: String,
    pub capability: String,
    pub effect_class: PlanEffectClass,
    pub after: Vec<String>,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Settled output of `plan.apply.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct PlanApplyOutput {
    pub version: String,
    pub plan_id: String,
    pub mode: PlanMode,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_digest: Option<String>,
    pub order: Vec<String>,
    pub steps: Vec<StepOutcomeSummary>,
}

fn empty_object() -> Value {
    Value::Object(Map::new())
}

/// Validated plan with topological order and per-step transitive ancestor sets.
#[derive(Debug, Clone)]
pub struct ValidatedPlan {
    pub plan: SwPlanV1,
    /// Indices into `plan.steps` in deterministic topological order.
    pub topo_indices: Vec<usize>,
    /// Transitive upstream step IDs for each step ID.
    pub ancestors: BTreeMap<String, BTreeSet<String>>,
}

fn parse_output_ref(value: &Value) -> Result<Option<OutputRef>, String> {
    let Some(map) = value.as_object() else {
        return Ok(None);
    };
    if map.contains_key("$from") {
        if map.len() != 2 || !map.contains_key("path") {
            return Err(
                "output reference with \"$from\" must contain exactly \"$from\" and \"path\""
                    .into(),
            );
        }
        let from = map
            .get("$from")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "output reference \"$from\" must be a non-empty string".to_owned())?;
        let path = map
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "output reference \"path\" must be a string".to_owned())?;
        validate_pointer(path)?;
        return Ok(Some(OutputRef {
            from: from.to_owned(),
            path: path.to_owned(),
        }));
    }
    if map.len() == 2
        && let (Some(Value::String(from)), Some(Value::String(path))) =
            (map.get("from"), map.get("path"))
        && !from.is_empty()
        && (path.is_empty() || path.starts_with('/'))
    {
        return Ok(Some(OutputRef {
            from: from.clone(),
            path: path.clone(),
        }));
    }
    Ok(None)
}

fn validate_pointer(path: &str) -> Result<(), String> {
    if !path.is_empty() && !path.starts_with('/') {
        return Err(format!(
            "output reference path {path:?} must be empty or start with '/'"
        ));
    }
    Ok(())
}

fn collect_refs(value: &Value, out: &mut Vec<OutputRef>) -> Result<(), String> {
    if let Some(oref) = parse_output_ref(value)? {
        out.push(oref);
        return Ok(());
    }
    match value {
        Value::Array(items) => {
            for item in items {
                collect_refs(item, out)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_refs(v, out)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

/// Validates a `sw.plan.v1` document: version, non-empty `plan_id`, optional `trust` digest,
/// unique valid step IDs and capabilities, DAG acyclicity via Kahn's algorithm, and producer
/// reference scoping.
pub fn validate_plan(plan: SwPlanV1) -> Result<ValidatedPlan, String> {
    if plan.version != PLAN_SCHEMA_VERSION {
        return Err(format!(
            "unsupported plan version {:?}; expected {:?}",
            plan.version, PLAN_SCHEMA_VERSION
        ));
    }
    if plan.plan_id.trim().is_empty() {
        return Err("plan_id must be non-empty".into());
    }
    if let Some(trust) = &plan.trust {
        trust.validate()?;
    }

    let mut id_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, step) in plan.steps.iter().enumerate() {
        if step.id.trim().is_empty() {
            return Err(format!("step[{idx}] has empty id"));
        }
        if step.id == CLEANUP_KEY
            || step.id.starts_with("cleanup:")
            || step.id.starts_with("await:")
            || step.id.starts_with("preflight:")
        {
            return Err(format!(
                "step id {:?} uses a prefix reserved for composite cleanup/await/preflight",
                step.id
            ));
        }
        if step.id == TRUST_APPROVE_KEY {
            return Err(format!(
                "step id {TRUST_APPROVE_KEY:?} is reserved for project trust approval"
            ));
        }
        IntentKey::new(&step.id)
            .map_err(|e| format!("step {:?} id is not a valid intent key: {e}", step.id))?;
        if id_to_idx.insert(step.id.clone(), idx).is_some() {
            return Err(format!("duplicate step id {:?}", step.id));
        }
        CapabilityName::new(&step.capability).map_err(|e| {
            format!(
                "step {:?} capability {:?} is invalid: {e}",
                step.id, step.capability
            )
        })?;
        if is_forbidden_capability(&step.capability) {
            return Err(format!(
                "step {:?} capability {:?} is forbidden in sw.plan.v1 plans",
                step.id, step.capability
            ));
        }
        if !step.arguments.is_object() {
            return Err(format!(
                "step {:?} arguments must be a JSON object",
                step.id
            ));
        }
        if let Some(cleanup) = &step.cleanup {
            CapabilityName::new(&cleanup.capability).map_err(|e| {
                format!(
                    "step {:?} cleanup capability {:?} is invalid: {e}",
                    step.id, cleanup.capability
                )
            })?;
            if is_forbidden_capability(&cleanup.capability) {
                return Err(format!(
                    "step {:?} cleanup capability {:?} is forbidden in sw.plan.v1 plans",
                    step.id, cleanup.capability
                ));
            }
            if !cleanup.arguments.is_object() {
                return Err(format!(
                    "step {:?} cleanup arguments must be a JSON object",
                    step.id
                ));
            }
        }
    }

    let n = plan.steps.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, step) in plan.steps.iter().enumerate() {
        let mut seen_deps = BTreeSet::new();
        for dep in &step.after {
            if dep == &step.id {
                return Err(format!("step {:?} cannot depend on itself", step.id));
            }
            let &dep_idx = id_to_idx.get(dep).ok_or_else(|| {
                format!(
                    "step {:?} references unknown upstream step {:?} in after",
                    step.id, dep
                )
            })?;
            if seen_deps.insert(dep_idx) {
                dependents[dep_idx].push(idx);
                indegree[idx] += 1;
            }
        }
    }

    let mut queue: VecDeque<usize> = indegree
        .iter()
        .enumerate()
        .filter_map(|(idx, &deg)| (deg == 0).then_some(idx))
        .collect();
    let mut topo_indices = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        topo_indices.push(u);
        for &v in &dependents[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    if topo_indices.len() != n {
        let cycle_steps: Vec<&str> = indegree
            .iter()
            .enumerate()
            .filter_map(|(i, &deg)| (deg > 0).then_some(plan.steps[i].id.as_str()))
            .collect();
        return Err(format!(
            "plan DAG contains a dependency cycle involving steps: {}",
            cycle_steps.join(", ")
        ));
    }

    let mut ancestors: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for &idx in &topo_indices {
        let step = &plan.steps[idx];
        let mut set = BTreeSet::new();
        for dep in &step.after {
            set.insert(dep.clone());
            if let Some(dep_ancestors) = ancestors.get(dep) {
                set.extend(dep_ancestors.iter().cloned());
            }
        }
        ancestors.insert(step.id.clone(), set);
    }

    for &idx in &topo_indices {
        let step = &plan.steps[idx];
        let allowed = &ancestors[&step.id];
        let mut refs = Vec::new();
        collect_refs(&step.arguments, &mut refs)
            .map_err(|e| format!("step {:?} arguments: {e}", step.id))?;
        if let Some(bindings) = &step.bindings {
            for (target_key, oref) in bindings {
                if target_key.is_empty() {
                    return Err(format!("step {:?} binding key cannot be empty", step.id));
                }
                validate_pointer(&oref.path)
                    .map_err(|e| format!("step {:?} binding {target_key:?}: {e}", step.id))?;
                refs.push(oref.clone());
            }
        }
        for oref in refs {
            if !id_to_idx.contains_key(&oref.from) {
                return Err(format!(
                    "step {:?} references unknown producer step {:?}",
                    step.id, oref.from
                ));
            }
            if !allowed.contains(&oref.from) {
                return Err(format!(
                    "step {:?} references step {:?}, which is not declared in its upstream after dependencies",
                    step.id, oref.from
                ));
            }
        }
        if let Some(cleanup) = &step.cleanup {
            let mut c_refs = Vec::new();
            collect_refs(&cleanup.arguments, &mut c_refs)
                .map_err(|e| format!("step {:?} cleanup arguments: {e}", step.id))?;
            for oref in c_refs {
                if oref.from != step.id && !allowed.contains(&oref.from) {
                    return Err(format!(
                        "step {:?} cleanup references step {:?}, which is neither itself nor an upstream dependency",
                        step.id, oref.from
                    ));
                }
            }
        }
    }

    Ok(ValidatedPlan {
        plan,
        topo_indices,
        ancestors,
    })
}

pub(super) fn resolve_value(
    step_id: &str,
    value: &Value,
    outputs: &BTreeMap<String, Value>,
) -> Result<Value, String> {
    if let Some(oref) = parse_output_ref(value)? {
        return resolve_ref(step_id, &oref, outputs);
    }
    match value {
        Value::Array(items) => {
            let mut resolved = Vec::with_capacity(items.len());
            for item in items {
                resolved.push(resolve_value(step_id, item, outputs)?);
            }
            Ok(Value::Array(resolved))
        }
        Value::Object(map) => {
            let mut resolved = Map::with_capacity(map.len());
            for (k, v) in map {
                resolved.insert(k.clone(), resolve_value(step_id, v, outputs)?);
            }
            Ok(Value::Object(resolved))
        }
        other => Ok(other.clone()),
    }
}

fn resolve_ref(
    step_id: &str,
    oref: &OutputRef,
    outputs: &BTreeMap<String, Value>,
) -> Result<Value, String> {
    let producer_out = outputs.get(&oref.from).ok_or_else(|| {
        format!(
            "step {:?} references unsettled producer step {:?}",
            step_id, oref.from
        )
    })?;
    let resolved = if oref.path.is_empty() {
        Some(producer_out)
    } else {
        producer_out.pointer(&oref.path)
    };
    resolved.cloned().ok_or_else(|| {
        format!(
            "step {:?} reference to producer {:?} at JSON pointer {:?} did not match any value",
            step_id, oref.from, oref.path
        )
    })
}

/// Resolves a step's `arguments` and optional `bindings` against settled producer outputs.
pub fn resolve_step_arguments(
    step: &PlanStep,
    outputs: &BTreeMap<String, Value>,
) -> Result<Value, String> {
    let mut resolved = resolve_value(&step.id, &step.arguments, outputs)?;
    if let Some(bindings) = &step.bindings {
        let obj = resolved.as_object_mut().ok_or_else(|| {
            format!(
                "step {:?} resolved arguments must be a JSON object",
                step.id
            )
        })?;
        for (target_key, oref) in bindings {
            let val = resolve_ref(&step.id, oref, outputs)?;
            let key = target_key.strip_prefix('/').unwrap_or(target_key.as_str());
            obj.insert(key.to_owned(), val);
        }
    }
    Ok(resolved)
}
