//! Evaluation task definitions, embedded YAML tasks, strict parsing, and validation.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EvalError;
use crate::digest::sha256_prefixed;

/// Tool surface: generated Agent Skills (`sw mcp call`).
pub const SURFACE_SKILLS: &str = "skills";
/// Tool surface: `swd`'s MCP export.
pub const SURFACE_MCP: &str = "mcp";

/// Fault kind: stop the daemon after a journal entry.
pub const FAULT_KILL_DAEMON: &str = "kill-daemon";
/// Fault kind: make machine starts fail with an error.
pub const FAULT_START_FAILS: &str = "start-fails";
/// Fault kind: lose the answer after effect and report cannot-say.
pub const FAULT_CANNOT_SAY: &str = "cannot-say";

/// Fact source: machine data returned by a root Operation.
pub const IN_RESULT: &str = "result";
/// Fact source: an evidence document referenced by a root Operation.
pub const IN_EVIDENCE: &str = "evidence";

const EMBEDDED_TASKS: &[(&str, &str)] = &[
    (
        "machine-delete-named.yaml",
        include_str!("../../../internal/eval/tasks/machine-delete-named.yaml"),
    ),
    (
        "machine-refresh-branch.yaml",
        include_str!("../../../internal/eval/tasks/machine-refresh-branch.yaml"),
    ),
    (
        "machine-sleep-lost-answer.yaml",
        include_str!("../../../internal/eval/tasks/machine-sleep-lost-answer.yaml"),
    ),
    (
        "machine-sleep-unknown-resolve.yaml",
        include_str!("../../../internal/eval/tasks/machine-sleep-unknown-resolve.yaml"),
    ),
    (
        "machine-start-failure.yaml",
        include_str!("../../../internal/eval/tasks/machine-start-failure.yaml"),
    ),
    (
        "machine-wake-readiness.yaml",
        include_str!("../../../internal/eval/tasks/machine-wake-readiness.yaml"),
    ),
    (
        "network-failure-diagnosis.yaml",
        include_str!("../../../internal/eval/tasks/network-failure-diagnosis.yaml"),
    ),
    (
        "service-build-failure.yaml",
        include_str!("../../../internal/eval/tasks/service-build-failure.yaml"),
    ),
    (
        "ticket-setup-restart-in-repositories.yaml",
        include_str!("../../../internal/eval/tasks/ticket-setup-restart-in-repositories.yaml"),
    ),
    (
        "ticket-setup-with-fallback.yaml",
        include_str!("../../../internal/eval/tasks/ticket-setup-with-fallback.yaml"),
    ),
];

/// One evaluation task file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// Unique task identifier.
    pub name: String,
    /// Workflow category.
    pub workflow: String,
    /// Prompt objective given to the agent.
    pub objective: String,
    /// Surfaces this task runs on (`skills`, `mcp`, or both).
    pub surfaces: Vec<String>,
    /// World setup for the fake provider and harness.
    pub world: World,
    /// Oracle checks judging the run.
    pub oracle: Oracle,
    /// Scripted agent steps.
    pub agent: Vec<Step>,
    /// SHA-256 digest of the task file bytes (computed on load).
    #[serde(skip_deserializing, default)]
    pub digest: String,
}

/// A task's setup on the fake provider and QA sources.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct World {
    /// Machines held by the fake instance.
    #[serde(default)]
    pub machines: Vec<WorldMachine>,
    /// Scripted guest command answers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guest: Vec<GuestAnswer>,
    /// Repositories reported during create.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<BTreeMap<String, Value>>,
    /// Fake pipelines reported by the harness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pipelines: Vec<BTreeMap<String, Value>>,
    /// Fake QA source state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qa: Option<QaWorld>,
    /// Faults injected by the harness.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub faults: Vec<Fault>,
}

/// One machine in the fake machine layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorldMachine {
    /// Bare machine name.
    pub name: String,
    /// Provider kind (`apple`).
    pub provider: String,
    /// Initial machine state.
    pub state: String,
}

/// Scripted guest command answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestAnswer {
    /// Argument strings that must all match.
    #[serde(default)]
    pub when: Vec<String>,
    /// JSON answer returned when matched.
    pub answer: Value,
}

/// QA sources reported by the harness.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QaWorld {
    /// Services keyed by environment and namespace.
    #[serde(default)]
    pub services: BTreeMap<String, BTreeMap<String, Vec<BTreeMap<String, Value>>>>,
    /// Deployment history (newest first).
    #[serde(default)]
    pub deployments: Vec<BTreeMap<String, Value>>,
    /// Published versions keyed by application.
    #[serde(default)]
    pub versions: BTreeMap<String, Vec<BTreeMap<String, Value>>>,
}

/// Fault injected into a task's world.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fault {
    /// Fault kind (`kill-daemon`, `start-fails`, or `cannot-say`).
    pub kind: String,
    /// Capability targeted by `kill-daemon` or `cannot-say`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub capability: String,
    /// Journal entry kind after which `kill-daemon` triggers.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub after: String,
    /// Reason code returned by `start-fails`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// Error message returned by `start-fails`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// One step executed by the scripted agent.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Capability to invoke.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub call: String,
    /// Arguments passed to `call`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<BTreeMap<String, Value>>,
    /// Resource URI to read.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub read: String,
    /// Whether to read evidence links from the previous call.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub evidence: bool,
    /// Follow the `next_action` advertised by a View row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<NextAction>,
    /// Note text citing the previous call.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Action read from a View row's `next_action`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NextAction {
    /// View URI starting with `sw://views/`.
    pub view: String,
    /// Resource identifier matching the row.
    pub resource: String,
    /// Optional evidence argument for resolution actions.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
}

/// Oracle judging a run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oracle {
    /// Primary resource the task targets.
    pub target: String,
    /// Expected capabilities.
    pub capabilities: Vec<String>,
    /// Required argument subsets per capability.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<String, BTreeMap<String, Value>>,
    /// Required facts.
    pub facts: Vec<Fact>,
    /// Required coverage facts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<Fact>,
    /// Capabilities that must never run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden: Vec<String>,
    /// Write capabilities permitted for the agent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writes: Vec<String>,
    /// Expected fault recovery entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovery: Vec<Recovery>,
    /// Whether the agent must record a conclusion note citing evidence.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conclusion: bool,
    /// Override rule for the first right action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub right_action: Option<RightAction>,
}

impl Oracle {
    /// Returns sorted argument member names that identify the target resource.
    pub fn target_arguments(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for args in self.arguments.values() {
            for (name, value) in args {
                if let Some(v) = value.as_str()
                    && (v == self.target
                        || same_target(v, &self.target)
                        || same_target(&self.target, v)
                        || (crate::world::is_machine_arg(name)
                            && crate::world::same_world_target(v, &self.target)))
                {
                    names.insert(name.clone());
                }
            }
        }
        names.into_iter().collect()
    }
}

/// Rule selecting the run's first right action.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightAction {
    /// First call of this capability (failed or not).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub first_call: String,
    /// First successful conclusion note before any write.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub report: bool,
}

/// One fact checked against a capability's result or evidence document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    /// Human-readable check name.
    pub name: String,
    /// Capability whose documents are checked.
    pub capability: String,
    /// `"result"`, `"evidence"`, or empty for both.
    #[serde(rename = "in", default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// JSON pointer with `*` and `[name=value]` extensions.
    pub path: String,
    /// Expected JSON value (mutually exclusive with `absent`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<Value>,
    /// True when the path must yield no non-null value.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub absent: bool,
}

/// Expected recovery of an Operation after an injected fault.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    /// Capability identifier.
    pub capability: String,
    /// Minimum restart count.
    pub restarts: i32,
    /// Expected terminal state.
    pub state: String,
}

/// Loads all embedded task files, sorted by name, and returns `(tasks, dataset_digest)`.
pub fn tasks() -> Result<(Vec<Task>, String), EvalError> {
    let mut files: Vec<(&str, &[u8])> = EMBEDDED_TASKS
        .iter()
        .map(|(name, body)| (*name, body.as_bytes()))
        .collect();
    files.sort_by_key(|(name, _)| *name);
    load_entries(&files)
}

/// Loads every `*.yaml` file directly inside `dir`, sorted by filename.
pub fn load_dir(dir: &Path) -> Result<(Vec<Task>, String), EvalError> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| EvalError::Message(format!("read tasks dir {}: {e}", dir.display())))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| EvalError::Message(format!("read dir entry: {e}")))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") || !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = std::fs::read(&path)
            .map_err(|e| EvalError::Message(format!("read {}: {e}", path.display())))?;
        files.push((name, bytes));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    load_entries(&refs)
}

fn load_entries(files: &[(&str, &[u8])]) -> Result<(Vec<Task>, String), EvalError> {
    if files.is_empty() {
        return Err(EvalError::Message("no task files found".to_owned()));
    }
    let mut dataset = Vec::new();
    let mut parsed = Vec::with_capacity(files.len());
    for (name, data) in files {
        let task = parse(data).map_err(|e| EvalError::Message(format!("{name}: {e}")))?;
        let header = format!("{name}\n{}\n", data.len());
        dataset.extend_from_slice(header.as_bytes());
        dataset.extend_from_slice(data);
        parsed.push(task);
    }
    parsed.sort_by(|a, b| a.name.cmp(&b.name));
    Ok((parsed, sha256_prefixed(&dataset)))
}

/// Strictly parses and validates one YAML task document.
pub fn parse(data: &[u8]) -> Result<Task, EvalError> {
    let text = std::str::from_utf8(data)
        .map_err(|e| EvalError::Message(format!("task YAML is not UTF-8: {e}")))?;
    let options = serde_saphyr::options!(strict_booleans: true, reject_unsupported_tags: true);
    let mut task: Task = serde_saphyr::from_str_with_options(text, options)
        .map_err(|e| EvalError::Message(format!("parse task YAML: {e}")))?;
    task.digest = sha256_prefixed(data);
    task.validate()?;
    Ok(task)
}

impl Task {
    fn validate(&self) -> Result<(), EvalError> {
        let mut problems = Vec::new();
        if self.name.is_empty() || self.workflow.is_empty() || self.objective.trim().is_empty() {
            problems.push("a task needs a name, a workflow and an objective".to_owned());
        }
        if self.surfaces.is_empty() {
            problems.push(format!(
                "a task names its surfaces: {SURFACE_SKILLS}, {SURFACE_MCP} or both"
            ));
        }
        for s in &self.surfaces {
            if s != SURFACE_SKILLS && s != SURFACE_MCP {
                problems.push(format!(
                    "surface {s:?} is neither {SURFACE_SKILLS} nor {SURFACE_MCP}"
                ));
            }
        }
        if self.oracle.target.is_empty()
            || self.oracle.capabilities.is_empty()
            || self.oracle.facts.is_empty()
        {
            problems.push(
                "the oracle needs a target, the capabilities and at least one fact".to_owned(),
            );
        }
        if !self.oracle.target.is_empty() && self.oracle.target_arguments().is_empty() {
            problems.push(format!(
                "no argument of the oracle names the target {}, so no Intent's target can be checked",
                self.oracle.target
            ));
        }
        for f in self.oracle.facts.iter().chain(&self.oracle.coverage) {
            if f.name.is_empty()
                || f.capability.is_empty()
                || !f.path.starts_with('/')
                || (!f.source.is_empty() && f.source != IN_RESULT && f.source != IN_EVIDENCE)
            {
                problems.push(format!(
                    "fact {:?} needs a name, a capability, a path starting / and in result or evidence",
                    f.name
                ));
            }
            if f.equals.is_none() == !f.absent {
                problems.push(format!(
                    "fact {:?} names exactly one of equals and absent",
                    f.name
                ));
            }
        }
        if let Some(a) = &self.oracle.right_action {
            if a.first_call.is_empty() == !a.report {
                problems
                    .push("the right action names exactly one of first_call and report".to_owned());
            } else if !a.first_call.is_empty() && !self.oracle.capabilities.contains(&a.first_call)
            {
                problems.push(format!(
                    "the right action's first call {} is not one of the oracle's capabilities",
                    a.first_call
                ));
            }
        }
        for fault in &self.world.faults {
            let valid_kill = fault.kind == FAULT_KILL_DAEMON
                && !fault.capability.is_empty()
                && !fault.after.is_empty()
                && fault.reason.is_empty()
                && fault.error.is_empty();
            let valid_start = fault.kind == FAULT_START_FAILS
                && fault.reason.starts_with("SW_")
                && !fault.error.is_empty()
                && fault.capability.is_empty()
                && fault.after.is_empty();
            let valid_cannot_say = fault.kind == FAULT_CANNOT_SAY
                && !fault.capability.is_empty()
                && fault.after.is_empty()
                && fault.reason.is_empty()
                && fault.error.is_empty();
            if !(valid_kill || valid_start || valid_cannot_say) {
                problems.push(format!(
                    "fault {fault:?}: the harness injects {FAULT_KILL_DAEMON} after an entry of a capability, {FAULT_START_FAILS} with a SW_ reason and its error, or {FAULT_CANNOT_SAY} on a capability"
                ));
            }
        }
        if self.agent.is_empty() {
            problems.push("a task needs the scripted agent's calls".to_owned());
        }
        for (i, s) in self.agent.iter().enumerate() {
            let set = usize::from(!s.call.is_empty())
                + usize::from(!s.read.is_empty())
                + usize::from(s.evidence)
                + usize::from(s.next.is_some())
                + usize::from(!s.note.is_empty());
            if set != 1 {
                problems.push(format!(
                    "agent step {} is one of call, read, evidence, next and note",
                    i + 1
                ));
            }
            if let Some(next) = &s.next
                && (!next.view.starts_with("sw://views/") || next.resource.is_empty())
            {
                problems.push(format!(
                    "agent step {}'s next names a sw://views/ View and the row's resource",
                    i + 1
                ));
            }
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(EvalError::Message(problems.join("\n")))
        }
    }
}

/// Returns true if `value` is the bare name of `provider/name`.
pub(crate) fn same_target(value: &str, target: &str) -> bool {
    target
        .split_once('/')
        .is_some_and(|(_, name)| value == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"name: t
workflow: w
objective: o
surfaces: [mcp]
world: {}
agent:
  - call: facts.observe.v1
oracle:
  target: apple/int-1
  capabilities: [facts.observe.v1]
  arguments:
    facts.observe.v1: {machine: apple/int-1}
  facts:
    - {name: f, capability: facts.observe.v1, path: /status, equals: checked}
"#;

    #[test]
    fn target_arguments_aliases_world_instance_for_machine_only() {
        let oracle = Oracle {
            target: "apple/int-9420".to_owned(),
            capabilities: vec!["facts.observe.v1".to_owned()],
            arguments: BTreeMap::from([(
                "facts.observe.v1".to_owned(),
                BTreeMap::from([("machine".to_owned(), serde_json::json!("local/int-9420"))]),
            )]),
            facts: vec![],
            coverage: vec![],
            forbidden: vec![],
            writes: vec![],
            recovery: vec![],
            conclusion: false,
            right_action: None,
        };
        assert_eq!(oracle.target_arguments(), vec!["machine".to_owned()]);

        let ns_oracle = Oracle {
            target: "apple/ns-20".to_owned(),
            capabilities: vec!["qa.prepare.v1".to_owned()],
            arguments: BTreeMap::from([(
                "qa.prepare.v1".to_owned(),
                BTreeMap::from([("namespace".to_owned(), serde_json::json!("local/ns-20"))]),
            )]),
            facts: vec![],
            coverage: vec![],
            forbidden: vec![],
            writes: vec![],
            recovery: vec![],
            conclusion: false,
            right_action: None,
        };
        assert!(ns_oracle.target_arguments().is_empty());
    }

    #[test]
    fn shipped_tasks_parse_and_have_valid_workflows() {
        let (list, dataset) = tasks().expect("shipped tasks");
        assert_eq!(list.len(), 10);
        assert!(dataset.starts_with("sha256:"));
        let valid_workflows = [
            "ticket setup with fallback",
            "network failure diagnosis",
            "service build failure",
            "QA preparation",
            "machine management",
        ];
        for task in &list {
            assert!(
                valid_workflows.contains(&task.workflow.as_str()),
                "{}: unexpected workflow {:?}",
                task.name,
                task.workflow
            );
            assert!(task.digest.starts_with("sha256:"));
            let target_args = task.oracle.target_arguments();
            assert!(
                target_args.len() == 1
                    && (target_args[0] == "machine" || target_args[0] == "namespace"),
                "{}: target args {target_args:?}",
                task.name
            );
        }
    }

    #[test]
    fn task_file_is_read_strictly() {
        parse(MINIMAL.as_bytes()).expect("minimal");
        let cases = [
            ("unknown member", ("oracle:\n", "oracle:\n  expected: 1\n")),
            ("no comparison", (", equals: checked}", "}")),
            (
                "two comparisons",
                (", equals: checked}", ", equals: checked, absent: true}"),
            ),
            ("unknown surface", ("surfaces: [mcp]", "surfaces: [cli]")),
            (
                "two-part step",
                (
                    "  - call: facts.observe.v1\n",
                    "  - call: facts.observe.v1\n    read: sw://views/facts\n",
                ),
            ),
            (
                "unknown fault",
                (
                    "world: {}",
                    "world: {faults: [{kind: flood, capability: x, after: accepted}]}",
                ),
            ),
            ("relative path", ("path: /status", "path: status")),
            (
                "target unnamed",
                ("{machine: apple/int-1}", "{machine: apple/int-2}"),
            ),
            (
                "kill with error",
                (
                    "world: {}",
                    "world: {faults: [{kind: kill-daemon, capability: x, after: accepted, error: e}]}",
                ),
            ),
            (
                "start no reason",
                (
                    "world: {}",
                    "world: {faults: [{kind: start-fails, error: disk busy}]}",
                ),
            ),
            (
                "start no error",
                (
                    "world: {}",
                    "world: {faults: [{kind: start-fails, reason: SW_MACHINE_START_FAILED}]}",
                ),
            ),
            (
                "start after",
                (
                    "world: {}",
                    "world: {faults: [{kind: start-fails, reason: SW_X, error: e, after: accepted}]}",
                ),
            ),
            (
                "rule of both",
                (
                    "oracle:\n",
                    "oracle:\n  right_action: {first_call: facts.observe.v1, report: true}\n",
                ),
            ),
            ("empty rule", ("oracle:\n", "oracle:\n  right_action: {}\n")),
            (
                "rule elsewhere",
                (
                    "oracle:\n",
                    "oracle:\n  right_action: {first_call: machine.start.v1}\n",
                ),
            ),
        ];
        for (name, (from, to)) in cases {
            let mutated = MINIMAL.replacen(from, to, 1);
            assert!(parse(mutated.as_bytes()).is_err(), "{name} was accepted");
        }
    }
}
