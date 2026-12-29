//! Configuration resolution and provenance tracking matching
//! `clients/cli/pkg/config/{config,environment,toml}.go`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::{env, fmt, fs};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::fields::{Scope, default_config, field_table, is_section, lookup};
use super::report::nearest;
use super::types::Config;
use super::types_ext::{
    BundleDesiredConfig, BundleRegistryConfig, ContextConfig, DestinationOverride,
};
use super::validate::validate;
use super::validate_dynamic::valid_context_name;
use super::write::global_path;
use super::writer::{SkippedKey, WriterRecord, read_writer, retired_key_reason, this_build};
use crate::error::{CliError, CliResult};
use crate::role::Role;

/// Source precedence constants matching Go's `Source*`.
pub const SOURCE_DEFAULT: &str = "default";
/// Supplied by a configuration file.
pub const SOURCE_FILE: &str = "file";
/// Supplied by a `SOMEWHERE_*` environment variable.
pub const SOURCE_ENVIRONMENT: &str = "environment";
/// Filled in because the configured value was empty.
pub const SOURCE_DERIVED: &str = "derived";

/// Injectable environment variable lookup callback.
pub type EnvLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Provenance of a resolved configuration value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    /// One of `default`, `file`, `environment`, or `derived`.
    pub kind: String,
    /// File path, env var name, or derivation source; empty for embedded defaults.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
}

impl Source {
    /// Embedded default source.
    pub fn default_source() -> Self {
        Self {
            kind: SOURCE_DEFAULT.to_owned(),
            location: String::new(),
        }
    }

    /// File source.
    pub fn file(path: impl Into<String>) -> Self {
        Self {
            kind: SOURCE_FILE.to_owned(),
            location: path.into(),
        }
    }

    /// Environment variable source.
    pub fn environment(var: impl Into<String>) -> Self {
        Self {
            kind: SOURCE_ENVIRONMENT.to_owned(),
            location: var.into(),
        }
    }

    /// Derived source.
    pub fn derived(reason: impl Into<String>) -> Self {
        Self {
            kind: SOURCE_DERIVED.to_owned(),
            location: reason.into(),
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind.as_str() {
            SOURCE_FILE | SOURCE_ENVIRONMENT => f.write_str(&self.location),
            SOURCE_DERIVED => write!(f, "derived from {}", self.location),
            _ => f.write_str("embedded default"),
        }
    }
}

/// Options controlling configuration resolution.
#[derive(Default)]
pub struct Options<'a> {
    /// Explicit `--config` file path (must exist when non-empty).
    pub explicit_path: Option<&'a Path>,
    /// Global config file override (defaults to `global_path(home)`).
    pub global_path: Option<&'a Path>,
    /// Home directory override (defaults to `$HOME`).
    pub home_dir: Option<&'a Path>,
    /// Role controlling host-only env overrides (`Role::Guest` skips `Scope::Host` env vars).
    pub role: Option<Role>,
    /// Injectable environment lookup for hermetic tests.
    pub lookup_env: Option<EnvLookup<'a>>,
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Options")
            .field("explicit_path", &self.explicit_path)
            .field("global_path", &self.global_path)
            .field("home_dir", &self.home_dir)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Validated configuration alongside per-key provenance and skipped keys.
#[derive(Debug, Clone)]
pub struct Resolved {
    /// Effective validated configuration.
    pub config: Config,
    /// Dotted key -> provenance source.
    pub sources: BTreeMap<String, Source>,
    /// Config files read, lowest precedence first.
    pub files: Vec<String>,
    /// Retired or foreign-writer keys skipped with warnings.
    pub unknown: Vec<SkippedKey>,
}

/// Loads and validates the effective [`Config`].
pub fn load(options: &Options<'_>) -> CliResult<Config> {
    Ok(resolve(options)?.config)
}

/// Resolves defaults, global file, explicit file, and environment overrides with provenance.
pub fn resolve(options: &Options<'_>) -> CliResult<Resolved> {
    let mut cfg = default_config()?;
    let mut sources = BTreeMap::new();
    for field in field_table() {
        sources.insert(field.key.to_owned(), Source::default_source());
    }
    let env_fallback = |k: &str| env::var(k).ok();
    let lookup_env = options.lookup_env.unwrap_or(&env_fallback);
    let home = match options.home_dir {
        Some(h) => h.to_path_buf(),
        None => lookup_env("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| CliError::new("SW_HOME_UNAVAILABLE", "cannot determine user home"))?,
    };
    let global = options
        .global_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| global_path(&home));
    let mut layers: Vec<(PathBuf, bool)> = vec![(global, false)];
    if let Some(explicit) = options.explicit_path
        && !explicit.as_os_str().is_empty()
    {
        let expanded = expand_path(&explicit.to_string_lossy(), &home, lookup_env);
        layers.push((PathBuf::from(expanded), true));
    }

    let mut files = Vec::new();
    let mut unknown = Vec::new();
    let mut merged = serde_json::to_value(&cfg)
        .map_err(|e| CliError::new("SW_CONFIG_DEFAULT_INVALID", e.to_string()))?;
    for (layer_path, required) in layers {
        if let Some(doc_keys) = merge_file(&mut merged, &layer_path, required, &mut unknown)? {
            let loc = layer_path.to_string_lossy().into_owned();
            for key in doc_keys {
                sources.insert(key, Source::file(loc.clone()));
            }
            files.push(loc);
        }
    }
    cfg = serde_json::from_value(merged).map_err(|e| {
        CliError::new(
            "SW_CONFIG_INVALID",
            format!("invalid merged configuration: {e}"),
        )
    })?;

    let is_guest = options.role == Some(Role::Guest);
    apply_environment(&mut cfg, lookup_env, &mut sources, is_guest)?;

    cfg.paths.stack_dir = expand_path(&cfg.paths.stack_dir, &home, lookup_env);
    if cfg.paths.env_file.is_empty() {
        cfg.paths.env_file = "~/Development/somewhere/.env".to_owned();
        sources.insert(
            "paths.env_file".to_owned(),
            Source::derived("the built-in location"),
        );
    }
    cfg.paths.env_file = expand_path(&cfg.paths.env_file, &home, lookup_env);
    validate(&cfg)?;

    Ok(Resolved {
        config: cfg,
        sources,
        files,
        unknown,
    })
}

fn apply_environment(
    cfg: &mut Config,
    lookup_env: EnvLookup<'_>,
    sources: &mut BTreeMap<String, Source>,
    guest: bool,
) -> CliResult<()> {
    for field in field_table() {
        if field.env.is_empty() || (guest && field.scope == Scope::Host) {
            continue;
        }
        if let Some(value) = lookup_env(field.env) {
            field.set_from_env(cfg, &value, field.env)?;
            sources.insert(field.key.to_owned(), Source::environment(field.env));
        }
    }
    Ok(())
}

/// Parses a TOML or YAML configuration file into a JSON object mapping.
pub fn parse_document_value(path: &Path, text: &str) -> CliResult<Value> {
    if text.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let is_toml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
    if is_toml {
        let val: Value = toml::from_str(text).map_err(|e| {
            CliError::new(
                "SW_CONFIG_INVALID",
                format!("cannot parse TOML configuration {}: {e}", path.display()),
            )
        })?;
        if !val.is_object() {
            return Err(CliError::new(
                "SW_CONFIG_INVALID",
                format!(
                    "configuration {} must be a mapping of settings",
                    path.display()
                ),
            ));
        }
        return Ok(val);
    }
    let opts = serde_saphyr::options!(
        strict_booleans: true,
        reject_unsupported_tags: true,
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error
    );
    let val: Value = serde_saphyr::from_str_with_options(text, opts).map_err(|e| {
        CliError::new(
            "SW_CONFIG_INVALID",
            format!("cannot parse configuration {}: {e}", path.display()),
        )
    })?;
    if val.is_null() {
        return Ok(Value::Object(Map::new()));
    }
    if !val.is_object() {
        return Err(CliError::new(
            "SW_CONFIG_INVALID",
            format!(
                "configuration {} must be a mapping of settings",
                path.display()
            ),
        ));
    }
    Ok(val)
}

fn daemon_section_expected(key: &str) -> Option<&'static str> {
    match key {
        "instances" => Some("array"),
        "vpns" | "bundle_registries" | "bundles" | "destinations" | "contexts" => Some("object"),
        "default_context" => Some("string"),
        _ => None,
    }
}

fn merge_file(
    merged: &mut Value,
    path: &Path,
    required: bool,
    unknown: &mut Vec<SkippedKey>,
) -> CliResult<Option<Vec<String>>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CliError::new(
                "SW_CONFIG_READ_FAILED",
                format!("cannot read configuration {}: {e}", path.display()),
            ));
        }
    };
    let mut doc = parse_document_value(path, &text)?;
    let writer = read_writer(path);
    let build = this_build();
    let loc = path.to_string_lossy().into_owned();
    let mut touched = BTreeSet::new();

    if let Value::Object(ref mut root) = doc {
        check_and_filter_object(root, "", &loc, &writer, &build, unknown, &mut touched)?;
    }
    decode_dynamic_sections(&doc, path)?;
    deep_merge(merged, doc);
    Ok(Some(touched.into_iter().collect()))
}

fn check_and_filter_object(
    map: &mut Map<String, Value>,
    prefix: &str,
    file: &str,
    writer: &WriterRecord,
    build: &str,
    unknown: &mut Vec<SkippedKey>,
    touched: &mut BTreeSet<String>,
) -> CliResult<()> {
    let keys: Vec<String> = map.keys().cloned().collect();
    for name in keys {
        let key = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        let val = map.get(&name).cloned().unwrap_or(Value::Null);
        if val.is_null() {
            return Err(CliError::new(
                "SW_CONFIG_INVALID",
                format!(
                    "configuration {file}: {key} is null; remove the key to keep the lower layer's value or set one"
                ),
            ));
        }
        if prefix.is_empty()
            && let Some(expected) = daemon_section_expected(&key)
        {
            let shape_ok = match expected {
                "array" => val.is_array(),
                "object" => val.is_object(),
                "string" => val.is_string(),
                _ => false,
            };
            if !shape_ok {
                return Err(CliError::new(
                    "SW_CONFIG_INVALID",
                    format!("configuration {file}: {key} has the wrong YAML shape"),
                ));
            }
            continue;
        }
        if let Some(reason) = retired_key_reason(&key) {
            unknown.push(SkippedKey {
                key,
                file: file.to_owned(),
                line: 0,
                written_by: "an earlier build".to_owned(),
                needed: String::new(),
                retired: reason.to_owned(),
            });
            map.remove(&name);
            continue;
        }
        if lookup(&key).is_none() && !is_section(&key) {
            let (by, needed) = writer.writer_of(&key);
            if !by.is_empty() && by != build {
                unknown.push(SkippedKey {
                    key,
                    file: file.to_owned(),
                    line: 0,
                    written_by: by.to_owned(),
                    needed: needed.to_owned(),
                    retired: String::new(),
                });
                map.remove(&name);
                continue;
            }
            let mut err = CliError::new(
                "SW_CONFIG_KEY_UNKNOWN",
                format!("configuration {file}: unknown key {key}"),
            )
            .with_suggestions(["sw config schema"]);
            let suggestions = nearest(&key, 3);
            if !suggestions.is_empty() {
                err = err.with_hint(format!("Did you mean: {}", suggestions.join(", ")));
            }
            return Err(err);
        }
        if let Some(Value::Object(child)) = map.get_mut(&name) {
            check_and_filter_object(child, &key, file, writer, build, unknown, touched)?;
        } else {
            touched.insert(key);
        }
    }
    Ok(())
}

fn decode_dynamic_sections(doc: &Value, path: &Path) -> CliResult<()> {
    let Value::Object(root) = doc else {
        return Ok(());
    };
    let check_map = |section: &str,
                     decode: fn(Value) -> Result<(), serde_json::Error>|
     -> CliResult<()> {
        let Some(Value::Object(entries)) = root.get(section) else {
            return Ok(());
        };
        for (name, entry) in entries {
            if section == "contexts" && !valid_context_name(name) {
                return Err(CliError::new(
                    "SW_CONFIG_VALIDATION_FAILED",
                    format!(
                        "{}: contexts.{name}: invalid context name (must match ^[a-z][a-z0-9-]{{0,62}}$)",
                        path.display()
                    ),
                ));
            }
            check_no_nulls(entry, &format!("{section}.{name}"), path)?;
            if section == "bundles"
                && let Some(Value::String(reg)) = entry.get("registry")
                && reg.trim().is_empty()
            {
                return Err(CliError::new(
                    "SW_CONFIG_VALIDATION_FAILED",
                    format!("bundles.{name}.registry must not be empty"),
                ));
            }
            decode(entry.clone()).map_err(|e| {
                CliError::new(
                    "SW_CONFIG_INVALID",
                    format!(
                        "cannot parse configuration {} ({section}.{name}): {e}",
                        path.display()
                    ),
                )
            })?;
        }
        Ok(())
    };
    check_map("bundle_registries", |v| {
        serde_json::from_value::<BundleRegistryConfig>(v).map(|_| ())
    })?;
    check_map("bundles", |v| {
        serde_json::from_value::<BundleDesiredConfig>(v).map(|_| ())
    })?;
    check_map("destinations", |v| {
        serde_json::from_value::<DestinationOverride>(v).map(|_| ())
    })?;
    check_map("contexts", |v| {
        serde_json::from_value::<ContextConfig>(v).map(|_| ())
    })?;
    Ok(())
}

fn check_no_nulls(value: &Value, prefix: &str, path: &Path) -> CliResult<()> {
    match value {
        Value::Null => Err(CliError::new(
            "SW_CONFIG_INVALID",
            format!("configuration {}: {prefix} is null", path.display()),
        )),
        Value::Object(map) => {
            for (k, v) in map {
                check_no_nulls(v, &format!("{prefix}.{k}"), path)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn deep_merge(target: &mut Value, overlay: Value) {
    match (target, overlay) {
        (Value::Object(dst), Value::Object(src)) => {
            for (k, v) in src {
                match dst.get_mut(&k) {
                    Some(existing) if existing.is_object() && v.is_object() => {
                        deep_merge(existing, v);
                    }
                    _ => {
                        dst.insert(k, v);
                    }
                }
            }
        }
        (dst, src) => *dst = src,
    }
}

/// Expands `$VAR` / `${VAR}` and leading `~` or `~/` using `lookup_env` and `home`.
pub fn expand_path(raw: &str, home: &Path, lookup_env: EnvLookup<'_>) -> String {
    let expanded = expand_env_vars(raw, lookup_env);
    if expanded == "~" {
        return home.to_string_lossy().into_owned();
    }
    if let Some(rest) = expanded.strip_prefix("~/") {
        return home.join(rest).to_string_lossy().into_owned();
    }
    clean_path(&expanded)
}

fn expand_env_vars(input: &str, lookup_env: EnvLookup<'_>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'{'
                && let Some(end) = input[i + 2..].find('}')
            {
                let name = &input[i + 2..i + 2 + end];
                if let Some(val) = lookup_env(name) {
                    out.push_str(&val);
                }
                i += 3 + end;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                let name = &input[start..end];
                if let Some(val) = lookup_env(name) {
                    out.push_str(&val);
                }
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn clean_path(raw: &str) -> String {
    if raw.is_empty() {
        return ".".to_owned();
    }
    let abs = raw.starts_with('/');
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last()
                    && *last != ".."
                {
                    parts.pop();
                } else if !abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if abs {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".to_owned()
    } else {
        joined
    }
}
