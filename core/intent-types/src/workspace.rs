//! Shared typed Intent argument structs for `workspace.*` capabilities.

use serde::{Deserialize, Serialize};

use crate::TypedIntent;

/// One file item requested by `workspace.read.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceReadItem {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub start_line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub end_line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub byte_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub max_bytes: Option<u64>,
}

/// `workspace.read.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRead {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub root: Option<String>,
    pub items: Vec<WorkspaceReadItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub max_total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "crate::is_false")]
    pub include_line_numbers: bool,
}

impl TypedIntent for WorkspaceRead {
    const CAPABILITY: &'static str = "workspace.read.v1";
}

/// `workspace.list.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceList {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub root: Option<String>,
    #[serde(default)]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub depth: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub max_entries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "bool"))]
    pub include_hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
    pub skip: Option<Vec<String>>,
}

impl TypedIntent for WorkspaceList {
    const CAPABILITY: &'static str = "workspace.list.v1";
}

/// `workspace.search.v1`'s input arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars1::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(crate = "schemars1", transform = crate::schema_helpers::undefaulted)
)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSearch {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub root: Option<String>,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "crate::is_false")]
    pub literal: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "bool"))]
    pub case_sensitive: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub max_matches: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub context_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema_helpers::integer")
    )]
    pub max_bytes: Option<u64>,
}

impl TypedIntent for WorkspaceSearch {
    const CAPABILITY: &'static str = "workspace.search.v1";
}
