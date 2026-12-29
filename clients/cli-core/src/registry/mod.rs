//! Dynamic capability registry cache, skip detection, `clap::Command` building, and dispatch.

mod cache;
mod dynamic;
mod dynamic_mount;
mod skip;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sw_contract::CapabilityDescriptor;

pub use self::cache::{
    RegistryCache, load_cache, refresh_cache, registry_cache_path, save_cache, verify_schema_digest,
};
pub use self::dynamic::{
    RESERVED_FLAG_NAMES, build_dynamic_commands, collect_dynamic_arguments, run_dynamic_capability,
};
pub use self::dynamic_mount::mount_dynamic_commands;
pub use self::skip::should_skip_registry_mount;

/// Normalized capability entry cached from `swd`'s `registry` View and used to mount
/// dynamic `clap::Command` subcommands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryEntry {
    /// Full capability name (e.g. from `swd`'s registry View).
    pub capability: String,
    /// Human-readable one-line summary.
    #[serde(default)]
    pub summary: String,
    /// Effect class (`read`, `write`, `destructive`, etc.).
    #[serde(default)]
    pub effect: String,
    /// Optional `selection.use_when` guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_when: Option<String>,
    /// Optional `selection.avoid_when` guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avoid_when: Option<String>,
    /// Content-addressed SHA-256 digest of the input JSON Schema.
    #[serde(default)]
    pub schema_in: String,
    /// Explicit CLI subcommand path from `cli.path`, if provided.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cli_path: Vec<String>,
    /// Positional argument names from `cli.positional`, if provided.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub positional: Vec<String>,
    /// Default table column names from `cli.columns`, if provided.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<String>,
    /// Optional resolved and SHA-256-verified input JSON Schema document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<Value>,
}

impl RegistryEntry {
    /// Converts a contract [`CapabilityDescriptor`] into a [`RegistryEntry`].
    pub fn from_descriptor(desc: &CapabilityDescriptor, schema: Option<Value>) -> Self {
        let (cli_path, positional, columns) = match &desc.cli {
            Some(cli) => (
                cli.path.clone(),
                cli.positional.clone(),
                cli.columns.clone(),
            ),
            None => (Vec::new(), Vec::new(), Vec::new()),
        };
        Self {
            capability: desc.capability.to_string(),
            summary: desc.summary.clone(),
            effect: serde_json::to_value(desc.effect)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            use_when: desc.selection.use_when.clone(),
            avoid_when: desc.selection.avoid_when.clone(),
            schema_in: desc.schema_in.to_string(),
            cli_path,
            positional,
            columns,
            schema,
        }
    }

    /// Parses a raw registry View row JSON object into a [`RegistryEntry`].
    pub fn from_view_row(row: &Value) -> Option<Self> {
        let capability = row.get("capability")?.as_str()?.trim();
        if capability.is_empty() {
            return None;
        }
        let summary = row
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let effect = row
            .get("effect")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let selection = row.get("selection");
        let use_when = selection
            .and_then(|s| s.get("use_when"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let avoid_when = selection
            .and_then(|s| s.get("avoid_when"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let schema_in = row
            .get("schema_in")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let cli = row.get("cli");
        let read_str_vec = |key: &str| -> Vec<String> {
            cli.and_then(|c| c.get(key))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Self {
            capability: capability.to_owned(),
            summary,
            effect,
            use_when,
            avoid_when,
            schema_in,
            cli_path: read_str_vec("path"),
            positional: read_str_vec("positional"),
            columns: read_str_vec("columns"),
            schema: None,
        })
    }
}

/// Keeps only the highest `.vN` version for each capability base name.
pub fn select_highest_versions(entries: &[RegistryEntry]) -> Vec<RegistryEntry> {
    let mut best: BTreeMap<String, (i64, &RegistryEntry)> = BTreeMap::new();
    for entry in entries {
        if entry.capability.is_empty() {
            continue;
        }
        let (base, ver) = split_capability_version(&entry.capability);
        match best.get(base) {
            Some((prev_ver, prev))
                if ver < *prev_ver || (ver == *prev_ver && entry.capability <= prev.capability) => {
            }
            _ => {
                best.insert(base.to_owned(), (ver, entry));
            }
        }
    }
    best.into_values().map(|(_, e)| e.clone()).collect()
}

/// Splits `<base>.v<N>` into `(<base>, N)`. Returns `(<name>, 0)` when no version suffix exists.
pub fn split_capability_version(name: &str) -> (&str, i64) {
    if let Some((base, ver_str)) = name.rsplit_once(".v")
        && !base.is_empty()
        && let Ok(ver) = ver_str.parse::<i64>()
        && ver >= 0
    {
        return (base, ver);
    }
    (name, 0)
}

/// Computes the CLI subcommand path from `cli_path` when present, otherwise strips
/// trailing `.vN`, drops a leading `kernel.`, splits on `.`, and replaces `_` with `-`.
pub fn derive_command_path(entry: &RegistryEntry) -> Vec<String> {
    if !entry.cli_path.is_empty() {
        let cleaned: Vec<String> = entry
            .cli_path
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let (base, _) = split_capability_version(&entry.capability);
    let base = base.strip_prefix("kernel.").unwrap_or(base);
    base.split('.')
        .map(|seg| seg.trim().replace('_', "-"))
        .filter(|seg| !seg.is_empty())
        .collect()
}

/// Excludes internal "Never directly" capabilities and claims capabilities that have
/// dedicated static commands under `admin claim`.
pub fn is_suppressed_dynamic_capability(entry: &RegistryEntry) -> bool {
    let mentions_never = |s: &str| s.to_ascii_lowercase().contains("never directly");
    if mentions_never(&entry.summary)
        || entry.use_when.as_deref().is_some_and(mentions_never)
        || entry.avoid_when.as_deref().is_some_and(mentions_never)
    {
        return true;
    }
    matches!(
        entry.capability.as_str(),
        sw_names::CLAIMS_ASSERT_V1 | sw_names::CLAIMS_RETRACT_V1
    )
}
