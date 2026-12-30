//! Input/output schema shapes and receipt typestate for `machine.stage.<stage>.v1`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{InstanceId, MachineState, Resource};
use sw_kernel_types::Receipt;
use sw_verb::schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};

use super::Resolved;
use crate::handlers::Instances;
use crate::stages::{LifecycleKind, LifecycleRequest, Stage, StageReport};

/// A stage's arguments: its parent's, with the operation it runs.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct StageArguments {
    pub(super) machine: crate::row::MachineRef,
    #[serde(default)]
    pub(super) instance: Option<crate::row::WireInstanceId>,
    pub(super) operation: LifecycleKind,
    #[serde(flatten)]
    pub(super) options: Map<String, Value>,
}

/// A stage's input: its arguments, with the members its schema names.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct StageInput(#[schemars(with = "StageShape")] pub(super) StageArguments);

/// The members a stage's schema names: the lifecycle request and the operation.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(super) struct StageShape {
    #[schemars(with = "String")]
    pub(super) machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(super) instance: Option<crate::row::WireInstanceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(super) branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(super) from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(super) seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(super) resource_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(super) memory_mib: Option<u64>,
    #[serde(default)]
    pub(super) offline: bool,
    #[serde(default)]
    pub(super) no_credentials: bool,
    #[serde(default)]
    pub(super) no_agent_credentials: bool,
    #[serde(default)]
    pub(super) refresh_db: bool,
    #[serde(default)]
    pub(super) resume: bool,
    #[serde(default)]
    pub(super) repair: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(super) lease_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(super) ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "ttl_mode_schema")]
    pub(super) ttl_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "reap_action_schema")]
    pub(super) reap_action: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) metadata: BTreeMap<String, String>,
    #[schemars(schema_with = "operation")]
    pub(super) operation: String,
}

pub(super) fn reap_action_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "enum": ["stop", "delete"]})
}

pub(super) fn ttl_mode_schema(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "enum": ["sliding", "fixed"]})
}

/// The lifecycle a stage runs for.
fn operation(_: &mut SchemaGenerator) -> Schema {
    json_schema!({"type": "string", "enum": ["create", "provision", "refresh"]})
}

/// A stage's output: its report.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Staged {
    stage: StagedReport,
}

/// A stage's report as its output's schema names it.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct StagedReport {
    #[schemars(schema_with = "sw_verb::schema::string")]
    stage: Value,
    #[schemars(schema_with = "crate::verb::boolean")]
    ran: Value,
    #[schemars(schema_with = "sw_verb::schema::object")]
    result: Value,
}

/// The machine stage's semantic revision. 1 since K1 phase 3: on an instance's verbs the stage
/// makes the machine, and a `machine.start.v1` child starts it unless the provider made it
/// running. Before, it made and started the machine in one effect.
pub(super) const MACHINE_STAGE_SEMANTIC: u32 = 1;

/// The machine stage's report of the machine it made on an instance's verbs.
pub(super) fn made_report(request: &LifecycleRequest, resource: &Resource) -> StageReport {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    result.insert("state".into(), json!(resource.state.word()));
    if let Some(from) = &request.from {
        result.insert("restored_from".into(), json!(from));
    }
    StageReport {
        stage: Stage::Machine,
        ran: true,
        result,
    }
}

/// The machine a create made, when the provider made it running: its row reaches the
/// `machines` View and its Generation the resource fold as a start's would, so the create
/// needs no start.
pub(super) fn made_running(
    instances: &Instances,
    resolved: &Resolved,
    made: &Resource,
) -> Option<Receipt> {
    if made.state != MachineState::Running {
        return None;
    }
    let served = instances.by_id.get(&resolved.instance)?;
    Some(crate::handlers::machine_receipt(
        instances,
        &resolved.instance,
        &served.kind,
        made,
        true,
        &Value::Null,
        |_| String::new(),
    ))
}

/// A stage that ran or was found in place: the typestate a stage's handler reaches only
/// from a [`Resolved`] lifecycle and a report, so a receipt is never written for a stage
/// that neither ran nor was found.
pub(super) struct Ran {
    instance: InstanceId,
    report: StageReport,
    /// The running machine a create's machine stage made, as a start would have answered it.
    running: Option<Receipt>,
}

impl Resolved {
    /// `Resolved → Ran`: the provisioner answered the stage's report.
    pub(super) fn ran(self, report: StageReport) -> Ran {
        Ran {
            instance: self.instance,
            report,
            running: None,
        }
    }
}

impl Ran {
    /// Adds the machine a create left running, which no start follows to report.
    pub(super) fn running(mut self, machine: Option<Receipt>) -> Ran {
        self.running = machine;
        self
    }

    /// `Ran → receipt`: the kernel's receipt for the stage.
    pub(super) fn receipt(self) -> Receipt {
        let Ran {
            instance,
            report,
            running,
        } = self;
        let machine = report
            .result
            .get("machine")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let summary = if report.ran {
            format!("The {} stage of {machine} is done.", report.stage)
        } else {
            format!(
                "The {} stage is not part of {machine}'s flow; nothing ran.",
                report.stage
            )
        };
        let native = json!({"stage": report.stage, "machine": machine, "ran": report.ran});
        let mut output = Map::new();
        output.insert("stage".into(), json!(report));
        let mut resource_generation = None;
        if let Some(mut running) = running {
            resource_generation = running.resource_generation;
            output.append(&mut running.output);
        }
        Receipt {
            provider: instance.to_string(),
            native,
            output,
            summary,
            resource_generation,
        }
    }
}
