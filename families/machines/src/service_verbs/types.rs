//! Wire types for `machine.service.{ensure,inspect,stop,ready}.v1` (GWR-1).
//!
//! Every `Option<T>` on wire outputs carries `#[serde(skip_serializing_if = "Option::is_none")]`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_conditions::ConditionRow;
use sw_verb::schemars::JsonSchema;

/// Capabilities advertised by the guest's demonstrated supervision backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct SupervisionCapabilities {
    pub offline_boot: bool,
    pub memory_ceiling: bool,
    pub auto_restart: bool,
}

impl SupervisionCapabilities {
    pub fn for_backend(backend: &str) -> Self {
        match backend {
            "systemd" => Self {
                offline_boot: true,
                memory_ceiling: true,
                auto_restart: true,
            },
            _ => Self::default(),
        }
    }
}

/// Optional exit receipt reported by `inspect` when a supervised invocation is no longer alive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub struct ExitReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Input arguments for `machine.service.ensure.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ServiceEnsureInput {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
    pub slot: String,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub launch_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub fence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub memory_max_bytes: Option<u64>,
    #[serde(default)]
    pub memory_max_mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub force_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_argv: Option<Vec<String>>,
}

/// Settled output of `machine.service.ensure.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ServiceEnsureOutput {
    pub machine: String,
    pub slot: String,
    pub action: String,
    pub invocation_id: String,
    pub launch_key: String,
    pub request_id: String,
    pub boot_id: String,
    pub fence: u64,
    pub alive: bool,
    pub supervision_backend: String,
    pub capabilities: SupervisionCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_invocation_id: Option<String>,
    #[serde(default)]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub claims: Vec<Value>,
}

/// Input arguments for `machine.service.inspect.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ServiceInspectInput {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
    pub slot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub force_backend: Option<String>,
}

/// Settled output of `machine.service.inspect.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ServiceInspectOutput {
    pub machine: String,
    pub slot: String,
    pub state: String,
    pub alive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgid: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    pub supervision_backend: String,
    pub capabilities: SupervisionCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_receipt: Option<ExitReceipt>,
}

/// Input arguments for `machine.service.stop.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ServiceStopInput {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
    pub slot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub expected_invocation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub fence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub grace_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub force_backend: Option<String>,
}

/// Settled output of `machine.service.stop.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ServiceStopOutput {
    pub machine: String,
    pub slot: String,
    pub stopped: bool,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_invocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_invocation_id: Option<String>,
    pub fence: u64,
    pub supervision_backend: String,
    pub capabilities: SupervisionCapabilities,
    pub boot_disabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub claims: Vec<Value>,
}

/// Input arguments for `machine.service.ready.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ServiceReadyInput {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
    pub slot: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub scope: Option<String>,
}

/// Settled output of `machine.service.ready.v1`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ServiceReadyOutput {
    pub machine: String,
    pub slot: String,
    pub holds: bool,
    pub status: String,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::object")]
    pub parsed: Option<Value>,
    pub evidence: String,
    #[schemars(schema_with = "sw_verb::schema::array")]
    pub conditions: Vec<ConditionRow>,
}

/// Raw JSON payload emitted by the portable POSIX `sh` guest actuator script.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ActuatorPayload {
    #[serde(default)]
    pub(crate) ok: Option<bool>,
    #[serde(default)]
    pub(crate) error: Option<String>,
    #[serde(default)]
    pub(crate) detail: Option<String>,
    #[serde(default)]
    pub(crate) action: Option<String>,
    #[serde(default)]
    pub(crate) outcome: Option<String>,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) alive: Option<bool>,
    #[serde(default)]
    pub(crate) stopped: Option<bool>,
    #[serde(default)]
    pub(crate) boot_disabled: Option<bool>,
    #[serde(default)]
    pub(crate) boot_enabled: Option<bool>,
    #[serde(default)]
    pub(crate) invocation_id: Option<String>,
    #[serde(default)]
    pub(crate) replaced_invocation_id: Option<String>,
    #[serde(default)]
    pub(crate) stopped_invocation_id: Option<String>,
    #[serde(default)]
    pub(crate) current_invocation_id: Option<String>,
    #[serde(default)]
    pub(crate) launch_key: Option<String>,
    #[serde(default)]
    pub(crate) request_id: Option<String>,
    #[serde(default)]
    pub(crate) boot_id: Option<String>,
    #[serde(default)]
    pub(crate) fence: Option<u64>,
    #[serde(default)]
    pub(crate) recorded_fence: Option<u64>,
    #[serde(default)]
    pub(crate) pid: Option<u64>,
    #[serde(default)]
    pub(crate) pgid: Option<u64>,
    #[serde(default)]
    pub(crate) start_time: Option<String>,
    #[serde(default)]
    pub(crate) port: Option<u16>,
    #[serde(default)]
    pub(crate) foreign_pid: Option<u64>,
    #[serde(default)]
    pub(crate) supervision_backend: Option<String>,
    #[serde(default)]
    pub(crate) capabilities: Option<SupervisionCapabilities>,
    #[serde(default)]
    pub(crate) exit_receipt: Option<ExitReceipt>,
}
