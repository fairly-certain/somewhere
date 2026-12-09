//! First-class multi-context workspace schema, validation, deterministic context
//! resolution, `active-context` persistence, and pure cross-context boundary evaluation
//! (Stage 4 Contract #1–#3).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{BundleDesiredConfig, Config, ConfigError};

/// Reason code returned when an operation crosses a context boundary.
pub const REASON_CONTEXT_BOUNDARY_VIOLATION: &str = "SW_CONTEXT_BOUNDARY_VIOLATION";

/// File name under `<config_dir>` holding the persisted active context name.
pub const ACTIVE_CONTEXT_FILE: &str = "active-context";

/// VPN mode configured on a context (`none`, `external`, or `managed`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ContextVpnMode {
    #[default]
    None,
    External,
    Managed,
}

impl ContextVpnMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::External => "external",
            Self::Managed => "managed",
        }
    }
}

fn deserialize_vpn_mode<'de, D>(deserializer: D) -> Result<ContextVpnMode, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    match raw.as_deref().map(str::trim) {
        None | Some("") | Some("none") => Ok(ContextVpnMode::None),
        Some("external") => Ok(ContextVpnMode::External),
        Some("managed") => Ok(ContextVpnMode::Managed),
        Some(other) => Err(serde::de::Error::custom(format!(
            "unknown vpn.mode {other:?} (use none, external, or managed)"
        ))),
    }
}

/// Per-context VPN settings (`contexts.<name>.vpn`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextVpnConfig {
    #[serde(default, deserialize_with = "deserialize_vpn_mode")]
    pub mode: ContextVpnMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// Per-context external integration overrides (`contexts.<name>.integrations`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextIntegrationsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitlab_ssh_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gitlab_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub youtrack_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub youtrack_server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jenkins_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_source_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp_config_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_user: Option<String>,
    /// Explicit per-Context bare ticket prefix -> canonical source mappings (e.g. `INT` -> `youtrack`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ticket_prefixes: BTreeMap<String, String>,
    /// Explicit per-Context URL host -> canonical source mappings (e.g. `issues.example.test` -> `youtrack`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ticket_hosts: BTreeMap<String, String>,
}

/// One named workspace context in `config.toml`'s `contexts` mapping.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blueprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    #[serde(default)]
    pub vpn: ContextVpnConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundles_lock: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bundles: BTreeMap<String, BundleDesiredConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounts_namespace: Option<String>,
    /// Explicitly opt a non-default context into reading unscoped host secrets when no
    /// context-namespaced secret is found. Defaults to `false` (fail closed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inherit_host_secrets: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrations: Option<ContextIntegrationsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub idle_probe_ports: Vec<u16>,
    /// Context-scoped secret providers and named bindings (`contexts.<name>.secrets`).
    #[serde(default, skip_serializing_if = "crate::SecretsConfig::is_empty")]
    pub secrets: crate::SecretsConfig,
}

fn non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

impl ContextConfig {
    /// Effective accounts/secrets namespace (`accounts_namespace`, defaulting to `<context>`).
    pub fn effective_accounts_namespace<'a>(&'a self, context_name: &'a str) -> &'a str {
        non_empty(self.accounts_namespace.as_deref()).unwrap_or(context_name)
    }

    /// Effective `bundles.lock` path: explicit `bundles_lock`, else beside `blueprint` or
    /// `directory`, else `<config_dir>/contexts/<name>/bundles.lock`.
    pub fn effective_bundles_lock(&self, context_name: &str, config_dir: &Path) -> PathBuf {
        if let Some(explicit) = non_empty(self.bundles_lock.as_deref()) {
            return PathBuf::from(explicit);
        }
        if let Some(bp) = non_empty(self.blueprint.as_deref())
            && let Some(parent) = Path::new(bp).parent()
            && !parent.as_os_str().is_empty()
        {
            return parent.join("bundles.lock");
        }
        if let Some(dir) = non_empty(self.directory.as_deref()) {
            return Path::new(dir).join("bundles.lock");
        }
        config_dir
            .join("contexts")
            .join(context_name)
            .join("bundles.lock")
    }
}

/// Validates a context name against `^[a-z][a-z0-9-]{0,62}$`.
pub fn valid_context_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates a Google Cloud account identifier (single `@` email without flags, whitespace, or control chars).
pub fn valid_gcp_account(account: &str) -> bool {
    if account.is_empty() || account.starts_with('-') {
        return false;
    }
    let Some((local, domain)) = account.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return false;
    }
    account
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-' | b'_' | b'+'))
}

/// Validates an isolated Google Cloud SDK config directory path (absolute or `~/<relative>` without control chars).
pub fn valid_gcp_config_dir(dir: &str) -> bool {
    if dir.is_empty() || dir.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    if let Some(rest) = dir.strip_prefix("~/") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    dir.starts_with('/')
}

/// Parses `default_context` from host configuration if present.
pub(crate) fn parse_default_context(
    path: &Path,
    document: &Value,
) -> Result<Option<String>, ConfigError> {
    let Some(raw) = document.get("default_context").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let Some(text) = raw.as_str() else {
        return Err(ConfigError::validation(format!(
            "{}: default_context must be a string",
            path.display()
        )));
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_owned()))
}

/// Parses `contexts` from host configuration if present.
pub(crate) fn parse_contexts(
    path: &Path,
    document: &Value,
) -> Result<BTreeMap<String, ContextConfig>, ConfigError> {
    let Some(section) = document.get("contexts").filter(|v| !v.is_null()) else {
        return Ok(BTreeMap::new());
    };
    let Some(members) = section.as_object() else {
        return Err(ConfigError::validation(format!(
            "{}: contexts must be a mapping of context name to settings",
            path.display()
        )));
    };
    let mut out = BTreeMap::new();
    for (name, value) in members {
        if !valid_context_name(name) {
            return Err(ConfigError::validation(format!(
                "{}: contexts.{name}: invalid context name (must match ^[a-z][a-z0-9-]{{0,62}}$)",
                path.display()
            )));
        }
        let cfg: ContextConfig = serde_json::from_value(value.clone()).map_err(|e| {
            ConfigError::validation(format!("{}: contexts.{name}: {e}", path.display()))
        })?;
        out.insert(name.clone(), cfg);
    }
    Ok(out)
}

/// Parses and validates `default_context` and `contexts`, inserting non-empty entries into `owned`.
pub(crate) fn load_section(
    path: &Path,
    document: &Value,
    owned: &mut serde_json::Map<String, Value>,
) -> Result<(Option<String>, BTreeMap<String, ContextConfig>), ConfigError> {
    let default_context = parse_default_context(path, document)?;
    let contexts = parse_contexts(path, document)?;
    validate_contexts(default_context.as_deref(), &contexts)?;
    if let Some(name) = &default_context {
        owned.insert("default_context".to_owned(), Value::String(name.clone()));
    }
    if !contexts.is_empty()
        && let Some(raw) = document.get("contexts").filter(|v| !v.is_null())
    {
        owned.insert("contexts".to_owned(), raw.clone());
    }
    Ok((default_context, contexts))
}

/// Case-insensitive uppercase environment encoding for a context's accounts namespace:
/// ASCII letters are uppercased, ASCII digits are kept verbatim, `-` maps to `_H_`, `_` maps to
/// `_U_`, and any other byte maps to `_X<HEX>_`. Adjacent punctuation (such as `--`) can emit
/// `__` and ASCII case differences fold together; [`validate_contexts`] rejects distinct
/// configured namespaces whose encoded forms collide.
pub fn encode_namespace_env(namespace: &str) -> String {
    let mut out = String::with_capacity(namespace.len());
    for b in namespace.bytes() {
        match b {
            b'a'..=b'z' => out.push((b - b'a' + b'A') as char),
            b'A'..=b'Z' | b'0'..=b'9' => out.push(b as char),
            b'-' => out.push_str("_H_"),
            b'_' => out.push_str("_U_"),
            other => {
                use std::fmt::Write as _;
                let _ = write!(out, "_X{other:02X}_");
            }
        }
    }
    out
}

/// Validates `default_context` and `contexts` semantic rules.
pub(crate) fn validate_contexts(
    default_context: Option<&str>,
    contexts: &BTreeMap<String, ContextConfig>,
) -> Result<(), ConfigError> {
    let mut seen_namespaces: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for (name, ctx) in contexts {
        if !valid_context_name(name) {
            return Err(ConfigError::validation(format!(
                "contexts.{name}: invalid context name (must match ^[a-z][a-z0-9-]{{0,62}}$)"
            )));
        }
        if let Some(raw_ns) = ctx.accounts_namespace.as_deref() {
            let ns = raw_ns.trim();
            if ns.is_empty()
                || ns.contains('/')
                || ns.contains('\\')
                || ns
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(ConfigError::validation(format!(
                    "contexts.{name}.accounts_namespace {raw_ns:?} must be a non-empty single path segment without slashes or whitespace"
                )));
            }
        }
        let effective_ns = ctx.effective_accounts_namespace(name);
        let encoded_ns = encode_namespace_env(effective_ns);
        if let Some((prev_ctx, prev_ns)) = seen_namespaces.get(&encoded_ns)
            && *prev_ns != effective_ns
        {
            return Err(ConfigError::validation(format!(
                "contexts.{name} accounts_namespace {effective_ns:?} collides with contexts.{prev_ctx} ({prev_ns:?}) under environment encoding"
            )));
        }
        seen_namespaces.insert(encoded_ns, (name.as_str(), effective_ns));
        if ctx.vpn.mode == ContextVpnMode::None
            && ctx
                .vpn
                .profile
                .as_deref()
                .is_some_and(|p| !p.trim().is_empty())
        {
            return Err(ConfigError::validation(format!(
                "contexts.{name}.vpn.profile cannot be set when vpn.mode is none"
            )));
        }
        if let Some(integrations) = ctx.integrations.as_ref() {
            if let Some(raw_acct) = integrations.gcp_account.as_deref() {
                let acct = raw_acct.trim();
                if !valid_gcp_account(acct) {
                    return Err(ConfigError::validation(format!(
                        "contexts.{name}.integrations.gcp_account {raw_acct:?} must be a valid Google account email without flags or whitespace"
                    )));
                }
            }
            if let Some(raw_dir) = integrations.gcp_config_dir.as_deref() {
                let dir = raw_dir.trim();
                if !valid_gcp_config_dir(dir) {
                    return Err(ConfigError::validation(format!(
                        "contexts.{name}.integrations.gcp_config_dir {raw_dir:?} must be an absolute or ~/ path without control characters"
                    )));
                }
            }
        }
        crate::bundles::validate_bundle_map(&format!("contexts.{name}.bundles"), &ctx.bundles)?;
    }
    if let Some(default_name) = default_context.map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_context_name(default_name) {
            return Err(ConfigError::validation(format!(
                "default_context {default_name:?} is not a valid context name"
            )));
        }
        if !contexts.contains_key(default_name) {
            return Err(ConfigError::validation(format!(
                "default_context {default_name:?} must reference a key in contexts"
            )));
        }
    }
    Ok(())
}

/// Which precedence layer selected the active context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSource {
    Flag,
    Env,
    Directory,
    SomewhereEnvFile,
    ActiveFile,
    DefaultConfig,
    ImplicitDefault,
}

/// Result of deterministic context resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedContext {
    pub name: String,
    pub source: ContextSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<ContextConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blueprint_path: Option<PathBuf>,
}

/// Path to `<config_dir>/active-context`.
pub fn active_context_path(config_dir: &Path) -> PathBuf {
    config_dir.join(ACTIVE_CONTEXT_FILE)
}

/// Reads `<config_dir>/active-context`, returning `None` when absent or empty.
pub fn read_active_context(config_dir: &Path) -> Result<Option<String>, ConfigError> {
    let path = active_context_path(config_dir);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ConfigError::validation(format!("{}: {e}", path.display()))),
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !valid_context_name(trimmed) {
        return Err(ConfigError::validation(format!(
            "{}: invalid active context name {trimmed:?}",
            path.display()
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Atomically writes `<config_dir>/active-context` via a sibling temporary file and rename.
pub fn write_active_context(config_dir: &Path, name: &str) -> Result<PathBuf, ConfigError> {
    let trimmed = name.trim();
    if !valid_context_name(trimmed) {
        return Err(ConfigError::validation(format!(
            "invalid context name {trimmed:?} (must match ^[a-z][a-z0-9-]{{0,62}}$)"
        )));
    }
    std::fs::create_dir_all(config_dir)
        .map_err(|e| ConfigError::validation(format!("{}: {e}", config_dir.display())))?;
    let path = active_context_path(config_dir);
    let tmp = path.with_extension("tmp");
    let content = format!("{trimmed}\n");
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): active-context written via temporary file and rename"
    )]
    std::fs::write(&tmp, content.as_bytes())
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))?;
    Ok(path)
}

/// Removes `<config_dir>/active-context` if it exists.
pub fn clear_active_context(config_dir: &Path) -> Result<(), ConfigError> {
    let path = active_context_path(config_dir);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ConfigError::validation(format!("{}: {e}", path.display()))),
    }
}

fn lexical_clean(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            _ => out.push(comp),
        }
    }
    out
}

fn paths_match(a: &Path, b: &Path) -> bool {
    if let (Ok(ca), Ok(cb)) = (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        return ca == cb;
    }
    lexical_clean(a) == lexical_clean(b)
}

fn sanitize_dir_context_name(dir: &Path) -> Option<String> {
    let raw = dir.file_name()?.to_str()?;
    let mut out = String::new();
    for ch in raw.to_ascii_lowercase().chars() {
        if out.is_empty() {
            if ch.is_ascii_lowercase() {
                out.push(ch);
            }
        } else if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
            out.push(ch);
        } else if ch == '_' || ch == '.' || ch == ' ' {
            out.push('-');
        }
        if out.len() == 63 {
            break;
        }
    }
    let trimmed = out.trim_end_matches('-').to_owned();
    valid_context_name(&trimmed).then_some(trimmed)
}

fn finish_resolved(
    name: String,
    source: ContextSource,
    blueprint_path: Option<PathBuf>,
    cfg: &Config,
) -> Result<ResolvedContext, ConfigError> {
    if !valid_context_name(&name) {
        return Err(ConfigError::validation(format!(
            "invalid context name {name:?} (must match ^[a-z][a-z0-9-]{{0,62}}$)"
        )));
    }
    let ctx_cfg = if cfg.contexts.is_empty() {
        None
    } else {
        let Some(found) = cfg.contexts.get(&name).cloned() else {
            return Err(ConfigError::validation(format!(
                "context {name:?} is not defined in config.toml"
            )));
        };
        Some(found)
    };
    let resolved_bp = blueprint_path.or_else(|| {
        ctx_cfg
            .as_ref()
            .and_then(|c| c.blueprint.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    });
    Ok(ResolvedContext {
        name,
        source,
        config: ctx_cfg,
        blueprint_path: resolved_bp,
    })
}

/// Resolves the active context using Contract #2's deterministic precedence order:
/// 1) explicit `--context` flag
/// 2) `SOMEWHERE_CONTEXT` env var
/// 3) nearest `somewhere.env.ts` or matching `contexts.<name>.directory` walking up from `cwd`
/// 4) persisted `<config_dir>/active-context`
/// 5) `default_context` in `config.toml` (or implicit `"default"`)
pub fn resolve_context(
    flag: Option<&str>,
    env_val: Option<&str>,
    cwd: Option<&Path>,
    config_dir: &Path,
    cfg: &Config,
) -> Result<ResolvedContext, ConfigError> {
    if let Some(name) = flag.map(str::trim).filter(|s| !s.is_empty()) {
        return finish_resolved(name.to_owned(), ContextSource::Flag, None, cfg);
    }
    if let Some(name) = env_val.map(str::trim).filter(|s| !s.is_empty()) {
        return finish_resolved(name.to_owned(), ContextSource::Env, None, cfg);
    }
    if let Some(start) = cwd {
        for dir in start.ancestors() {
            if let Some((name, ctx)) = cfg.contexts.iter().find(|(_, ctx)| {
                non_empty(ctx.directory.as_deref()).is_some_and(|d| paths_match(Path::new(d), dir))
            }) {
                let bp = non_empty(ctx.blueprint.as_deref())
                    .map(PathBuf::from)
                    .or_else(|| {
                        let candidate = dir.join("somewhere.env.ts");
                        candidate.is_file().then_some(candidate)
                    });
                return Ok(ResolvedContext {
                    name: name.clone(),
                    source: ContextSource::Directory,
                    config: Some(ctx.clone()),
                    blueprint_path: bp,
                });
            }
            let candidate = dir.join("somewhere.env.ts");
            if candidate.is_file() {
                if let Some((name, ctx)) = cfg.contexts.iter().find(|(_, ctx)| {
                    non_empty(ctx.blueprint.as_deref())
                        .is_some_and(|bp| paths_match(Path::new(bp), &candidate))
                }) {
                    return Ok(ResolvedContext {
                        name: name.clone(),
                        source: ContextSource::SomewhereEnvFile,
                        config: Some(ctx.clone()),
                        blueprint_path: Some(candidate),
                    });
                }
                let inferred =
                    sanitize_dir_context_name(dir).unwrap_or_else(|| "default".to_owned());
                return Ok(ResolvedContext {
                    config: cfg.contexts.get(&inferred).cloned(),
                    name: inferred,
                    source: ContextSource::SomewhereEnvFile,
                    blueprint_path: Some(candidate),
                });
            }
        }
    }
    if let Some(active) = read_active_context(config_dir)? {
        return finish_resolved(active, ContextSource::ActiveFile, None, cfg);
    }
    if let Some(default_name) = non_empty(cfg.default_context.as_deref()) {
        return finish_resolved(
            default_name.to_owned(),
            ContextSource::DefaultConfig,
            None,
            cfg,
        );
    }
    Ok(ResolvedContext {
        name: "default".to_owned(),
        source: ContextSource::ImplicitDefault,
        config: cfg.contexts.get("default").cloned(),
        blueprint_path: None,
    })
}

pub use crate::context_boundary::{BoundaryKind, ContextBoundary, ContextBoundaryError};
