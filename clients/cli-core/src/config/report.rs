//! Configuration discovery, explanation, Levenshtein suggestions, JSON Schema, and
//! `docs/cli/config.md` reference table matching `clients/cli/pkg/config/report.go`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::fields::{Field, Scope, default_config, field_table, format_json_value, lookup};
use super::resolve::{Resolved, Source};
use super::types::Config;
use crate::error::{CliError, CliResult};

/// One resolved configuration setting formatted for discovery output (redacting sensitive values).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    /// Dotted setting key.
    pub key: String,
    /// Value type (`string`, `integer`, `number`, `boolean`, `list`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Resolved value (omitted for sensitive fields).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    /// Whether a sensitive value is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<bool>,
    /// Whether the setting is sensitive.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sensitive: bool,
    /// Provenance source.
    pub source: Source,
    /// Default value formatted as text (`"(hidden)"` for sensitive fields).
    pub default: String,
    /// Overriding environment variable name, if any.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub environment: String,
    /// Host/guest scope.
    pub scope: Scope,
    /// When a change takes effect.
    pub applies: String,
    /// Description (included by [`explain`], omitted by [`describe`]).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Setting {
    /// Renders the setting value for tables, hiding sensitive values.
    pub fn display(&self) -> String {
        if self.sensitive {
            return if self.set == Some(true) {
                "(set, hidden)".to_owned()
            } else {
                "(unset)".to_owned()
            };
        }
        match &self.value {
            Some(v) => format_json_value(v),
            None => String::new(),
        }
    }
}

/// Reports every field of a resolved configuration (without descriptions).
pub fn describe(resolved: &Resolved) -> Vec<Setting> {
    let defaults = default_config().unwrap_or_default();
    field_table()
        .iter()
        .map(|f| build_setting(f, resolved, &defaults, false))
        .collect()
}

/// Reports one field with its description, or returns `SW_CONFIG_KEY_UNKNOWN` with suggestions.
pub fn explain(resolved: &Resolved, key: &str) -> CliResult<Setting> {
    let field = lookup(key).ok_or_else(|| unknown_key(key))?;
    let defaults = default_config().unwrap_or_default();
    Ok(build_setting(field, resolved, &defaults, true))
}

/// Builds the typed unknown-key error with nearest-key hints.
pub fn unknown_key(key: &str) -> CliError {
    let mut err = CliError::new(
        "SW_CONFIG_KEY_UNKNOWN",
        format!("unknown configuration key {key:?}"),
    );
    let suggestions = nearest(key, 3);
    if !suggestions.is_empty() {
        err = err
            .with_hint(format!("Did you mean: {}", suggestions.join(", ")))
            .with_suggestions(["sw config show"]);
    }
    err
}

fn build_setting(
    field: &Field,
    resolved: &Resolved,
    defaults: &Config,
    with_description: bool,
) -> Setting {
    let source = resolved
        .sources
        .get(field.key)
        .cloned()
        .unwrap_or_else(Source::default_source);
    let mut setting = Setting {
        key: field.key.to_owned(),
        kind: field.kind.as_str().to_owned(),
        value: None,
        set: None,
        sensitive: field.sensitive,
        source,
        default: field.format(defaults),
        environment: field.env.to_owned(),
        scope: field.scope,
        applies: field.applies.to_owned(),
        description: String::new(),
    };
    if field.sensitive {
        setting.set = Some(field.is_set(&resolved.config));
        setting.default = "(hidden)".to_owned();
    } else {
        setting.value = Some(field.value(&resolved.config));
    }
    if with_description {
        setting.description = field.description.to_owned();
    }
    setting
}

/// Returns up to `limit` keys closest to `key` by Levenshtein edit distance.
pub fn nearest(key: &str, limit: usize) -> Vec<String> {
    let query = key.to_ascii_lowercase();
    let mut candidates: Vec<(&'static str, usize)> = Vec::new();
    for field in field_table() {
        let distance = edit_distance(&query, field.key);
        let last_seg = field
            .key
            .rsplit_once('.')
            .map_or(field.key, |(_, tail)| tail);
        if distance <= field.key.len() / 2 || field.key.contains(&query) || query.contains(last_seg)
        {
            candidates.push((field.key, distance));
        }
    }
    candidates.sort_by_key(|(_, d)| *d);
    candidates
        .into_iter()
        .take(limit)
        .map(|(k, _)| k.to_owned())
        .collect()
}

fn edit_distance(a: &str, b: &str) -> usize {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut prev: Vec<usize> = (0..=bb.len()).collect();
    let mut curr = vec![0usize; bb.len() + 1];
    for (i, &ca) in ab.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in bb.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bb.len()]
}

/// Generates the Draft 2020-12 JSON Schema of the configuration file.
pub fn schema() -> CliResult<Vec<u8>> {
    let defaults = default_config()?;
    let mut root_props = Map::new();
    for field in field_table() {
        let segments: Vec<&str> = field.key.split('.').collect();
        let mut parent = &mut root_props;
        for &seg in &segments[..segments.len() - 1] {
            let entry = parent.entry(seg.to_owned()).or_insert_with(|| {
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                })
            });
            parent = entry
                .get_mut("properties")
                .and_then(Value::as_object_mut)
                .unwrap_or_else(|| unreachable!());
        }
        let mut prop = Map::new();
        prop.insert("description".to_owned(), json!(field.description));
        match field.kind.as_str() {
            "list" => {
                prop.insert("type".to_owned(), json!("array"));
                prop.insert("items".to_owned(), json!({"type": "string"}));
            }
            other => {
                prop.insert("type".to_owned(), json!(other));
            }
        }
        if field.sensitive {
            prop.insert("writeOnly".to_owned(), json!(true));
        } else {
            prop.insert("default".to_owned(), field.value(&defaults));
        }
        if !field.env.is_empty() {
            prop.insert("x-sw-environment".to_owned(), json!(field.env));
        }
        prop.insert("x-sw-scope".to_owned(), json!(field.scope.as_str()));
        prop.insert("x-sw-applies".to_owned(), json!(field.applies));
        parent.insert(segments[segments.len() - 1].to_owned(), Value::Object(prop));
    }

    let bundles_schema = json!({
        "description": "Desired extension bundles and their source registry, reference, version, and trust tier.",
        "type": "object",
        "additionalProperties": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "registry": {"type": "string"},
                "reference": {"type": "string"},
                "version": {"type": "string"},
                "trust": {"type": "string", "enum": ["trusted", "untrusted"], "default": "untrusted"},
                "auto_update": {"type": "boolean", "default": false}
            }
        }
    });
    root_props.insert(
        "bundle_registries".to_owned(),
        json!({
            "description": "Named bundle registries (OCI Distribution v2, HTTPS mirror, ProGet, or local file://).",
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "additionalProperties": false,
                "required": ["url"],
                "properties": {
                    "kind": {"type": "string", "enum": ["oci", "https", "proget", "local"], "default": "oci"},
                    "url": {"type": "string"},
                    "broker_destination": {"type": "string"},
                    "trusted_signers": {"type": "array", "items": {"type": "string"}}
                }
            }
        }),
    );
    root_props.insert("bundles".to_owned(), bundles_schema.clone());
    root_props.insert(
        "destinations".to_owned(),
        json!({
            "description": "Named broker destination HTTPS base URL overrides.",
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "additionalProperties": false,
                "required": ["base"],
                "properties": {
                    "base": {"type": "string"}
                }
            }
        }),
    );
    root_props.insert(
        "default_context".to_owned(),
        json!({
            "description": "Default workspace context name when no flag, environment variable, directory match, or active-context file selects one.",
            "type": "string"
        }),
    );
    root_props.insert(
        "contexts".to_owned(),
        json!({
            "description": "Named multi-context workspace configurations.",
            "type": "object",
            "additionalProperties": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "blueprint": {"type": "string"},
                    "directory": {"type": "string"},
                    "vpn": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "mode": {"type": "string", "enum": ["none", "external", "managed"], "default": "none"},
                            "profile": {"type": "string"}
                        }
                    },
                    "providers": {"type": "array", "items": {"type": "string"}},
                    "bundles_lock": {"type": "string"},
                    "bundles": bundles_schema,
                    "accounts_namespace": {"type": "string"},
                    "destinations": {"type": "array", "items": {"type": "string"}},
                    "integrations": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "gitlab_ssh_base_url": {"type": "string"},
                            "gitlab_url": {"type": "string"},
                            "youtrack_base_url": {"type": "string"},
                            "youtrack_server": {"type": "string"},
                            "jenkins_url": {"type": "string"},
                            "registry_url": {"type": "string"},
                            "aws_profile": {"type": "string"},
                            "aws_source_profile": {"type": "string"},
                            "aws_region": {"type": "string"},
                            "gcp_account": {"type": "string"},
                            "gcp_config_dir": {"type": "string"}
                        }
                    },
                    "workspace_dir": {"type": "string"},
                    "idle_probe_ports": {"type": "array", "items": {"type": "integer"}}
                }
            }
        }),
    );

    let root = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://fairlycertain.dev/schemas/somewhere-config.json",
        "title": "Somewhere configuration",
        "description": "Settings Somewhere reads from ~/.config/somewhere/config.toml, an explicit --config file and SOMEWHERE_* variables, in that order of precedence. Only keys listed here are accepted.",
        "type": "object",
        "additionalProperties": false,
        "properties": Value::Object(root_props)
    });
    serde_json::to_vec_pretty(&root)
        .map_err(|e| CliError::new("SW_CONFIG_SCHEMA_FAILED", e.to_string()))
}

/// Renders the exact settings Markdown table between `<!-- settings:begin -->` and
/// `<!-- settings:end -->` in `docs/cli/config.md`.
pub fn reference_markdown() -> String {
    let defaults = default_config().unwrap_or_default();
    let mut out = String::new();
    out.push_str("| Key | Type | Default | Override | Scope | Change applies | Description |\n");
    out.push_str("|---|---|---|---|---|---|---|\n");
    for field in field_table() {
        let value = if field.sensitive {
            "(hidden)".to_owned()
        } else {
            field.format(&defaults)
        };
        let env = if field.env.is_empty() {
            "none".to_owned()
        } else {
            format!("`{}`", field.env.replace(", ", "`, `"))
        };
        use std::fmt::Write as _;
        let _ = writeln!(
            &mut out,
            "| `{}` | {} | `{value}` | {env} | {} | {} | {} |",
            field.key,
            field.kind.as_str(),
            field.scope,
            field.applies,
            field.description
        );
    }
    out
}
