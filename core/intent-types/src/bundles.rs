//! Shared typed Intent argument structs for bundle and module lifecycle capabilities.

use serde::{Deserialize, Serialize};

use crate::TypedIntent;

/// `bundle.sync.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(crate = "schemars1"))]
#[serde(deny_unknown_fields)]
pub struct BundleSync {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub target_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub trust: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "bool"))]
    pub dry_run: Option<bool>,
}

impl TypedIntent for BundleSync {
    const CAPABILITY: &'static str = "bundle.sync.v1";
}

/// Action requested for `kernel.module.upgrade.v1`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(crate = "schemars1"))]
#[serde(rename_all = "snake_case")]
pub enum ModuleUpgradeAction {
    #[default]
    Upgrade,
    Rollback,
}

/// `kernel.module.upgrade.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(crate = "schemars1"))]
#[serde(deny_unknown_fields)]
pub struct ModuleUpgrade {
    pub bundle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ModuleUpgradeAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub registry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub trust: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "bool"))]
    pub promote_authoritative: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub drain_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub expected_generation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub target_generation: Option<String>,
}

impl TypedIntent for ModuleUpgrade {
    const CAPABILITY: &'static str = "kernel.module.upgrade.v1";
}
