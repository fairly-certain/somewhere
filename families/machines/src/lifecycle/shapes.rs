//! Input and output schema shapes for `machine.create.v1`, `machine.provision.v1`, and
//! `machine.refresh.v1`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sw_verb::schemars::JsonSchema;

use super::staging;

/// A parent's arguments: the request without its operation, the instance, and whether it
/// only validates. Admission checked them against the input schema, which names every
/// member, and the request the provisioner reads refuses any other.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ParentArguments {
    pub(crate) machine: crate::row::MachineRef,
    #[serde(default)]
    pub(crate) instance: Option<crate::row::WireInstanceId>,
    #[serde(default)]
    pub(crate) dry_run: bool,
    #[serde(flatten)]
    pub(crate) options: Map<String, Value>,
}

/// A parent's input for `machine.provision.v1` and `machine.refresh.v1`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct ParentInput(#[schemars(with = "ParentShape")] pub(crate) ParentArguments);

/// `machine.create.v1`'s input: its arguments plus `ttl_seconds` and `ttl_mode`.
#[derive(Debug, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(transparent)]
pub(crate) struct CreateParentInput(
    #[schemars(with = "CreateParentShape")] pub(crate) ParentArguments,
);

impl From<ParentInput> for ParentArguments {
    fn from(input: ParentInput) -> Self {
        input.0
    }
}

impl From<CreateParentInput> for ParentArguments {
    fn from(input: CreateParentInput) -> Self {
        input.0
    }
}

/// The members `machine.provision.v1` and `machine.refresh.v1` advertise.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct ParentShape {
    #[schemars(with = "String")]
    pub(crate) machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<crate::row::WireInstanceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) resource_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) memory_mib: Option<u64>,
    #[serde(default)]
    pub(crate) offline: bool,
    #[serde(default)]
    pub(crate) no_credentials: bool,
    #[serde(default)]
    pub(crate) no_agent_credentials: bool,
    #[serde(default)]
    pub(crate) refresh_db: bool,
    #[serde(default)]
    pub(crate) resume: bool,
    #[serde(default)]
    pub(crate) repair: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) lease_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "staging::reap_action_schema")]
    pub(crate) reap_action: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) dry_run: bool,
}

/// The members `machine.create.v1` advertises (adds `ttl_seconds` and `ttl_mode`).
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateParentShape {
    #[schemars(with = "String")]
    pub(crate) machine: crate::row::MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) instance: Option<crate::row::WireInstanceId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) seed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) resource_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) memory_mib: Option<u64>,
    #[serde(default)]
    pub(crate) offline: bool,
    #[serde(default)]
    pub(crate) no_credentials: bool,
    #[serde(default)]
    pub(crate) no_agent_credentials: bool,
    #[serde(default)]
    pub(crate) refresh_db: bool,
    #[serde(default)]
    pub(crate) resume: bool,
    #[serde(default)]
    pub(crate) repair: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) lease_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub(crate) ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "staging::ttl_mode_schema")]
    pub(crate) ttl_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "staging::reap_action_schema")]
    pub(crate) reap_action: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) dry_run: bool,
}

/// A parent's output: the lifecycle's result and its stages.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Composed {
    machine: ComposedMachine,
}

/// A parent's result as its output's schema names it.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
struct ComposedMachine {
    #[schemars(schema_with = "sw_verb::schema::object")]
    result: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    stages: Value,
}
