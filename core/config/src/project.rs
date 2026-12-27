//! Committed project manifest (`<repo>/somewhere.toml`),
//! cleanly separated from user host configuration (`~/.config/somewhere/config.toml`).
//!
//! Enforces strict schema validation (`SW_CONFIG_KEY_UNKNOWN` on any unknown top-level or
//! nested key), mutual exclusion against `somewhere.env.ts` blueprints in the same directory
//! (`SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST`), non-secret literal `env` checks, service
//! dependency cycle detection, relative-only artifact path checks, and canonical RFC 8785
//! `[requires]` trust digest computation.

mod parse;
mod validate;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_digest::Payload;

use crate::ConfigError;

pub use validate::{
    REASON_AMBIGUOUS_PROJECT_MANIFEST, split_command_words, topological_service_order,
};

/// Top-level sections that identify a committed project manifest.
pub const PROJECT_SECTIONS: &[&str] =
    &["workspace", "services", "workloads", "bindings", "requires"];

/// Which project authoring source was discovered in a repository root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectSourceKind {
    Toml,
    Blueprint,
}

/// Result of upward project manifest discovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredProject {
    pub root: PathBuf,
    pub path: PathBuf,
    pub kind: ProjectSourceKind,
}

/// Restart policy for a declared workspace service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceRestart {
    No,
    OnFailure,
    Always,
}

impl ServiceRestart {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::OnFailure => "on-failure",
            Self::Always => "always",
        }
    }
}

/// Execution locality preference for a declared workload.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadWhere {
    #[default]
    Inplace,
    Auto,
    Remote,
}

impl WorkloadWhere {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inplace => "inplace",
            Self::Auto => "auto",
            Self::Remote => "remote",
        }
    }
}

/// Service readiness probe (`http` loopback path/URL or `cmd` argv).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReady {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
}

/// `[workspace]` section of a project manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectWorkspace {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolchains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// One `[services.<name>]` entry of a project manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectService {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<ServiceReady>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_ceiling_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<ServiceRestart>,
}

/// One `[workloads.<name>]` entry of a project manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectWorkload {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmd: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(rename = "where", default)]
    pub locality: WorkloadWhere,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
}

/// One `[bindings.<name>]` declarative ingress binding entry of a project manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
    pub machine: String,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn parse_bindings(
    path: &Path,
    val: &toml::Value,
) -> Result<BTreeMap<String, ProjectBinding>, ConfigError> {
    const BINDING_KEYS: &[&str] = &[
        "consumer",
        "machine",
        "service",
        "port",
        "listen_port",
        "mode",
        "tap",
        "fixture_ref",
        "ttl_seconds",
    ];
    let tbl = parse::as_table(path, "bindings", val)?;
    let mut out = BTreeMap::new();
    for (name, b_val) in tbl {
        let p = format!("bindings.{name}");
        let bt = parse::as_table(path, &p, b_val)?;
        parse::check_known_keys(path, &p, bt, BINDING_KEYS)?;
        let machine =
            parse::opt_string(path, &format!("{p}.machine"), bt, "machine")?.ok_or_else(|| {
                ConfigError::validation(format!("{}: {p}.machine is required", path.display()))
            })?;
        let service =
            parse::opt_string(path, &format!("{p}.service"), bt, "service")?.ok_or_else(|| {
                ConfigError::validation(format!("{}: {p}.service is required", path.display()))
            })?;
        let port = match bt.get("port") {
            Some(v) => Some(parse::parse_one_port(path, &format!("{p}.port"), v)?),
            None => None,
        };
        let listen_port = match bt.get("listen_port") {
            Some(v) => Some(parse::parse_one_port(path, &format!("{p}.listen_port"), v)?),
            None => None,
        };
        let tap = match bt.get("tap") {
            Some(v) => v.as_bool().ok_or_else(|| {
                ConfigError::validation(format!("{}: {p}.tap must be a boolean", path.display()))
            })?,
            None => false,
        };
        out.insert(
            name.clone(),
            ProjectBinding {
                consumer: parse::opt_string(path, &format!("{p}.consumer"), bt, "consumer")?,
                machine,
                service,
                port,
                listen_port,
                mode: parse::opt_string(path, &format!("{p}.mode"), bt, "mode")?,
                tap,
                fixture_ref: parse::opt_string(
                    path,
                    &format!("{p}.fixture_ref"),
                    bt,
                    "fixture_ref",
                )?,
                ttl_seconds: parse::opt_u64(path, &format!("{p}.ttl_seconds"), bt, "ttl_seconds")?,
            },
        );
    }
    Ok(out)
}

fn validate_binding(
    name: &str,
    b: &ProjectBinding,
    listen_ports: &mut BTreeMap<u16, String>,
) -> Result<(), ConfigError> {
    let p = format!("bindings.{name}");
    if b.machine.trim().is_empty() || b.machine.chars().any(char::is_control) {
        return Err(ConfigError::validation(format!(
            "{p}.machine must be a non-empty machine name without control chars"
        )));
    }
    let sb = b.service.as_bytes();
    let valid_svc = (1..=31).contains(&sb.len())
        && sb[0].is_ascii_lowercase()
        && sb
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && !b.service.contains("--");
    if !valid_svc {
        return Err(ConfigError::validation(format!(
            "{p}.service {:?} must match ^[a-z][a-z0-9-]{{0,30}}$ without '--'",
            b.service
        )));
    }
    for (label, port) in [("port", b.port), ("listen_port", b.listen_port)] {
        if let Some(v) = port
            && v < 1024
        {
            return Err(ConfigError::validation(format!(
                "{p}.{label} {v} must be between 1024 and 65535"
            )));
        }
    }
    if let Some(lp) = b.listen_port
        && let Some(prev) = listen_ports.insert(lp, name.to_owned())
    {
        return Err(ConfigError::validation(format!(
            "{p}.listen_port {lp} duplicates bindings.{prev}.listen_port"
        )));
    }
    if let Some(m) = b.mode.as_deref()
        && !matches!(m, "pin" | "follow")
    {
        return Err(ConfigError::validation(format!(
            "{p}.mode {m:?} must be \"pin\" or \"follow\""
        )));
    }
    if let Some(t) = b.ttl_seconds
        && !(60..=86_400).contains(&t)
    {
        return Err(ConfigError::validation(format!(
            "{p}.ttl_seconds {t} must be between 60 and 86400"
        )));
    }
    for (label, opt) in [("consumer", &b.consumer), ("fixture_ref", &b.fixture_ref)] {
        if let Some(v) = opt
            && (v.trim().is_empty() || v.chars().any(char::is_control))
        {
            return Err(ConfigError::validation(format!(
                "{p}.{label} must be non-empty without control chars"
            )));
        }
    }
    Ok(())
}

/// VPN requirement declared under `[requires].vpn`: either `true` (default VPN) or a named profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProjectVpnRequirement {
    Enabled(bool),
    Profile(String),
}

impl ProjectVpnRequirement {
    /// Label used in trust prompts and summaries (`"default"` for `true`, else profile name).
    pub fn label(&self) -> &str {
        match self {
            Self::Enabled(_) => "default",
            Self::Profile(name) => name.as_str(),
        }
    }
}

/// `[requires]` trust boundary declaration. A committed repo may declare requirements, never
/// self-grant credentials, broker destinations, VPN access, or paid providers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectRequires {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn: Option<ProjectVpnRequirement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundles: Vec<String>,
}

/// Returns `true` when `provider` is one of the exact lowercase local-free provider kinds exempt
/// from the `[requires]` trust gate (`local`, `local_free`, `docker`, `apple`, `firecracker`,
/// `hostdir`).
pub fn is_local_free_provider(provider: &str) -> bool {
    matches!(
        provider,
        "local" | "local_free" | "docker" | "apple" | "firecracker" | "hostdir"
    )
}

impl ProjectRequires {
    /// Returns `true` when no external/privileged requirements are declared (zero-prompt path).
    pub fn is_empty(&self) -> bool {
        self.destinations.is_empty()
            && self.secrets.is_empty()
            && self.vpn.is_none()
            && self.network.is_empty()
            && self.providers.is_empty()
            && self.bundles.is_empty()
    }

    /// Returns `true` when `[requires]` or a `.env.ts` blueprint requires a digest-keyed
    /// `Decision`. Exact lowercase local-free providers (`local`, `local_free`, `docker`, `apple`,
    /// `firecracker`, `hostdir`) are exempt.
    pub fn requires_trust_approval(&self, blueprint_digest: Option<&str>) -> bool {
        if blueprint_digest.is_some_and(|d| !d.trim().is_empty()) {
            return true;
        }
        if !self.destinations.is_empty()
            || !self.secrets.is_empty()
            || self.vpn.is_some()
            || !self.network.is_empty()
            || !self.bundles.is_empty()
        {
            return true;
        }
        self.providers
            .iter()
            .any(|p| !is_local_free_provider(p.as_str()))
    }

    /// Returns a canonical copy with all lists sorted and deduplicated.
    pub fn normalized(&self) -> Self {
        let mut out = self.clone();
        sort_dedup(&mut out.destinations);
        sort_dedup(&mut out.secrets);
        sort_dedup(&mut out.network);
        sort_dedup(&mut out.providers);
        sort_dedup(&mut out.bundles);
        out
    }
}

/// Parsed and validated `<repo>/somewhere.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectManifest {
    #[serde(skip)]
    pub root: Option<PathBuf>,
    #[serde(default)]
    pub workspace: ProjectWorkspace,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, ProjectService>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workloads: BTreeMap<String, ProjectWorkload>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bindings: BTreeMap<String, ProjectBinding>,
    #[serde(default)]
    pub requires: ProjectRequires,
}

impl ProjectManifest {
    /// Validates semantic constraints (identifier names, env hygiene, service DAG acyclicity,
    /// workload dependencies & artifact paths, and `[requires]` shapes).
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate::validate_manifest(self)
    }

    /// Computes a deterministic slug for `sw.plan.v1` `plan_id` generation.
    pub fn plan_slug(&self) -> String {
        self.plan_slug_with_root(None)
    }

    /// Computes a deterministic slug for `sw.plan.v1` `plan_id` generation, falling back to
    /// `explicit_root` when the manifest has neither `workspace.name` nor `root`.
    pub fn plan_slug_with_root(&self, explicit_root: Option<&Path>) -> String {
        if let Some(name) = self
            .workspace
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let slug = sanitize_slug(name);
            if !slug.is_empty() {
                return slug;
            }
        }
        let root = self
            .root
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
            .or(explicit_root);
        if let Some(dir_name) = root.and_then(Path::file_name).and_then(|s| s.to_str()) {
            let slug = sanitize_slug(dir_name);
            if !slug.is_empty() {
                return slug;
            }
        }
        "workspace".to_owned()
    }

    /// Returns the effective normalized `[requires]` for trust gating, folding non-local
    /// `[workspace].provider` into `providers` so requesting a remote provider with an empty
    /// `[requires]` still triggers digest-keyed approval.
    pub fn effective_requires(&self) -> ProjectRequires {
        let mut req = self.requires.clone();
        if let Some(provider) = self
            .workspace
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            && !is_local_free_provider(provider)
        {
            req.providers.push(provider.to_owned());
        }
        req.normalized()
    }

    /// Returns the effective project root string used in trust digests (`root` path if known,
    /// else workspace name, else `"."`).
    pub fn effective_project_root(&self) -> String {
        if let Some(root) = &self.root {
            return root.display().to_string();
        }
        if let Some(name) = self
            .workspace
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return name.to_owned();
        }
        ".".to_owned()
    }

    /// Computes the canonical RFC 8785 trust digest over
    /// `(project_root, context_id, self.effective_requires(), blueprint_digest)`.
    pub fn trust_digest(
        &self,
        project_root: &str,
        context_id: &str,
        blueprint_digest: Option<&str>,
    ) -> Result<String, ConfigError> {
        compute_project_trust_digest(
            project_root,
            context_id,
            &self.effective_requires(),
            blueprint_digest,
        )
    }
}

/// Computes the canonical RFC 8785 `sw_digest` (`sha256:<64 hex>`) over
/// `(project_root, context_id, requires, blueprint_digest)` for digest-keyed trust approvals.
pub fn compute_project_trust_digest(
    project_root: &str,
    context_id: &str,
    requires: &ProjectRequires,
    blueprint_digest: Option<&str>,
) -> Result<String, ConfigError> {
    let norm = requires.normalized();
    let mut req_obj = Map::new();
    if !norm.bundles.is_empty() {
        req_obj.insert("bundles".into(), json!(norm.bundles));
    }
    if !norm.destinations.is_empty() {
        req_obj.insert("destinations".into(), json!(norm.destinations));
    }
    if !norm.network.is_empty() {
        req_obj.insert("network".into(), json!(norm.network));
    }
    if !norm.providers.is_empty() {
        req_obj.insert("providers".into(), json!(norm.providers));
    }
    if !norm.secrets.is_empty() {
        req_obj.insert("secrets".into(), json!(norm.secrets));
    }
    if let Some(vpn) = &norm.vpn {
        req_obj.insert(
            "vpn".into(),
            match vpn {
                ProjectVpnRequirement::Enabled(b) => Value::Bool(*b),
                ProjectVpnRequirement::Profile(p) => Value::String(p.clone()),
            },
        );
    }

    let mut payload = Map::new();
    if let Some(bp) = blueprint_digest.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("blueprint_digest".into(), Value::String(bp.to_owned()));
    }
    payload.insert("context".into(), Value::String(context_id.to_owned()));
    payload.insert(
        "project_root".into(),
        Value::String(project_root.to_owned()),
    );
    payload.insert("requires".into(), Value::Object(req_obj));

    let text = serde_json::to_string(&Value::Object(payload))
        .map_err(|e| ConfigError::validation(format!("serialize project trust payload: {e}")))?;
    sw_digest::digest::<Payload>(&text)
        .map(|d| d.to_string())
        .map_err(|e| ConfigError::validation(format!("digest project trust payload: {e}")))
}

/// Parses and validates a project manifest TOML string with strict unknown-key rejection.
pub fn parse_project_manifest(path: &Path, text: &str) -> Result<ProjectManifest, ConfigError> {
    let raw: toml::Value = toml::from_str(text)
        .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))?;
    let Some(table) = raw.as_table() else {
        return Err(ConfigError::validation(format!(
            "{}: project manifest root must be a TOML table",
            path.display()
        )));
    };
    let mut manifest = parse::parse_table(path, table)?;
    manifest.root = path.parent().map(Path::to_path_buf);
    manifest.validate()?;
    Ok(manifest)
}

/// Reads, parses, and validates a project manifest file from disk.
pub fn load_project_manifest(path: &Path) -> Result<ProjectManifest, ConfigError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::validation(format!("{}: {e}", path.display())))?;
    parse_project_manifest(path, &text)
}

/// Walks `start_dir` and its ancestors to locate the nearest project manifest
/// (`somewhere.toml`) or TypeScript blueprint (`somewhere.env.ts`).
///
/// If both a TOML project manifest and a TypeScript blueprint exist in the same directory,
/// returns `SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST`.
pub fn discover_project_manifest(
    start_dir: &Path,
) -> Result<Option<DiscoveredProject>, ConfigError> {
    let mut current = if start_dir.is_file() {
        let Some(parent) = start_dir.parent() else {
            return Ok(None);
        };
        parent.to_path_buf()
    } else {
        start_dir.to_path_buf()
    };

    loop {
        let somewhere_toml = current.join("somewhere.toml");
        let has_toml = somewhere_toml.is_file();

        let somewhere_bp = current.join("somewhere.env.ts");
        let has_bp = somewhere_bp.is_file();

        if has_toml && has_bp {
            return Err(ConfigError::ambiguous_project_manifest(format!(
                "{}: found both TOML project manifest ({}) and TypeScript blueprint ({}); keep only one project manifest per directory",
                current.display(),
                somewhere_toml.display(),
                somewhere_bp.display(),
            )));
        }

        if has_toml {
            return Ok(Some(DiscoveredProject {
                root: current,
                path: somewhere_toml,
                kind: ProjectSourceKind::Toml,
            }));
        }
        if has_bp {
            return Ok(Some(DiscoveredProject {
                root: current,
                path: somewhere_bp,
                kind: ProjectSourceKind::Blueprint,
            }));
        }

        if !current.pop() {
            return Ok(None);
        }
    }
}

fn sort_dedup(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.to_ascii_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
        } else if matches!(ch, '-' | '_' | '.' | ' ') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    out.trim_end_matches('-').to_owned()
}
