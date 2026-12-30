//! Shared typed Intent argument structs for `machine.*` capabilities.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::TypedIntent;

/// `machine.start.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(crate = "schemars1"))]
#[serde(deny_unknown_fields)]
pub struct MachineStart {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub resource_generation: Option<u64>,
}

impl TypedIntent for MachineStart {
    const CAPABILITY: &'static str = "machine.start.v1";
}

/// `machine.stop.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(crate = "schemars1"))]
#[serde(deny_unknown_fields)]
pub struct MachineStop {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub resource_generation: Option<u64>,
}

impl TypedIntent for MachineStop {
    const CAPABILITY: &'static str = "machine.stop.v1";
}

/// `machine.delete.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineDelete {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "crate::is_false")]
    pub force: bool,
    /// Stop a running machine cleanly before deleting it without setting `force`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "bool"))]
    pub stop_first: Option<bool>,
    /// The create this delete reverses, when an undo made it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub compensates: Option<String>,
    /// The machine's Generation precondition checked by the kernel at Pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub resource_generation: Option<u64>,
}

impl TypedIntent for MachineDelete {
    const CAPABILITY: &'static str = "machine.delete.v1";
}

/// Interactive terminal settings for `machine.exec.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct ExecTerminal {
    pub cols: u16,
    pub rows: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub term: Option<String>,
}

/// `machine.exec.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineExec {
    /// Machine name (`provider/name` or bare name on the host's instance).
    pub machine: String,
    /// Exact argument vector to execute (no host shell expansion).
    pub argv: Vec<String>,
    /// Optional working directory relative to the guest user's home.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub dir: Option<String>,
    /// Optional UTF-8 standard input passed to non-interactive commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub stdin: Option<String>,
    /// Optional timeout in seconds (1..=86400; default 300 batch, 28800 interactive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "u64"))]
    pub timeout_seconds: Option<u64>,
    /// Optional interactive terminal window; attaches live I/O on `/v1/terminal/{operation}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "ExecTerminal"))]
    pub terminal: Option<ExecTerminal>,
    /// Stream stdout/stderr and stdin live on `/v1/terminal/{operation}` without a PTY.
    #[serde(default, skip_serializing_if = "crate::is_false")]
    pub stream: bool,
    /// Optional explicit provider instance ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
}

impl TypedIntent for MachineExec {
    const CAPABILITY: &'static str = "machine.exec.v1";
}

/// `machine.transfer.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineTransfer {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    pub direction: String,
    pub local_path: String,
    pub remote_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub network_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub publish_mode: Option<String>,
}

impl TypedIntent for MachineTransfer {
    const CAPABILITY: &'static str = "machine.transfer.v1";
}

/// Input arguments for `machine.service.ensure.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineServiceEnsure {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    pub slot: String,
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub launch_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub fence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub memory_max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "crate::is_false")]
    pub memory_max_mandatory: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub force_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_argv: Option<Vec<String>>,
}

impl TypedIntent for MachineServiceEnsure {
    const CAPABILITY: &'static str = "machine.service.ensure.v1";
}

/// Input arguments for `machine.service.inspect.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineServiceInspect {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    pub slot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub force_backend: Option<String>,
}

impl TypedIntent for MachineServiceInspect {
    const CAPABILITY: &'static str = "machine.service.inspect.v1";
}

/// Input arguments for `machine.service.stop.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineServiceStop {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    pub slot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub expected_invocation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub fence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub grace_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub state_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub force_backend: Option<String>,
}

impl TypedIntent for MachineServiceStop {
    const CAPABILITY: &'static str = "machine.service.stop.v1";
}

/// Input arguments for `machine.service.ready.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct MachineServiceReady {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    pub slot: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub scope: Option<String>,
}

impl TypedIntent for MachineServiceReady {
    const CAPABILITY: &'static str = "machine.service.ready.v1";
}
