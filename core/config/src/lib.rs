//! Shared configuration reader and validator for `forge.yaml` (cli.md, decision 8): reads
//! the sections `forged` owns (`fleet`, `machines`, `extensions`) into typed structs beside the
//! provider instances and CLI-owned sections (`aws`, `accounts`, `vpn`), so both `forged` and
//! the thin CLI (`sw config validate|show`) inspect configuration even while `forged` is
//! stopped.
//!
//! Version coexistence (kernel.md, Generation; S10): two builds share the file, and every
//! Forge edit records the build that wrote it, and each key it set, in the sidecar
//! `<file>.writer.json`. A key in an owned section this build does not know is skipped and
//! logged as `SW_CONFIG_KEY_UNKNOWN`, naming the key, the build that wrote it and the
//! build needed, when the record names another build for it. A key no build is recorded as
//! writing is a hand edit's mistake, and loading refuses it, naming the key.
//!
//! The configuration Generation is a counter beside the store that moves when the owned
//! sections' digest changes, and every Operation pins it.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod bundles;
pub mod bundles_lock;
mod context_boundary;
pub mod contexts;
pub mod format;
pub mod placement;
pub mod project;
pub mod updates;
pub mod vpn;

pub use bundles::{BundleDesiredConfig, BundleRegistryConfig, BundleRegistryKind, BundleTrust};
pub use bundles_lock::{BundlesLock, LockedBundle};
pub use contexts::{
    ACTIVE_CONTEXT_FILE, BoundaryKind, ContextBoundary, ContextBoundaryError, ContextConfig,
    ContextIntegrationsConfig, ContextSource, ContextVpnConfig, ContextVpnMode,
    REASON_CONTEXT_BOUNDARY_VIOLATION, ResolvedContext, active_context_path, clear_active_context,
    encode_namespace_env, read_active_context, resolve_context, valid_context_name,
    write_active_context,
};
pub use format::{discover_workspace_blueprint, discover_workspace_config};
pub use placement::{
    ComputeAllowanceConfig, Cost, HostPressureConfig, PlacementConfig, PlacementTerms,
};
pub use project::{
    DiscoveredProject, ProjectManifest, ProjectRequires, ProjectService, ProjectSourceKind,
    ProjectVpnRequirement, ProjectWorkload, ProjectWorkspace, REASON_AMBIGUOUS_PROJECT_MANIFEST,
    ServiceReady, ServiceRestart, WorkloadWhere, compute_project_trust_digest,
    discover_project_manifest, is_local_free_provider, load_project_manifest,
    parse_project_manifest, topological_service_order,
};
pub use updates::Updates;
pub use vpn::{DEFAULT_VPN_ID, VpnDriver, VpnProfile};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sw_digest::Payload;

/// Why a configuration file or value was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}: {message}")]
pub struct ConfigError {
    pub reason: &'static str,
    pub message: String,
}

impl ConfigError {
    pub fn validation(message: String) -> Self {
        Self {
            reason: "SW_CONFIG_VALIDATION_FAILED",
            message,
        }
    }

    pub fn unknown_key(message: String) -> Self {
        Self {
            reason: "SW_CONFIG_KEY_UNKNOWN",
            message,
        }
    }

    pub fn ambiguous_project_manifest(message: String) -> Self {
        Self {
            reason: project::REASON_AMBIGUOUS_PROJECT_MANIFEST,
            message,
        }
    }
}

/// How often the daemon refreshes the host's Git mirrors when the configuration says nothing.
pub const DEFAULT_MIRROR_REFRESH: SignedDuration = SignedDuration::from_mins(15);

/// The sections `forged` owns, and the keys this build knows in each.
pub const OWNED: &[(&str, &[&str])] = &[
    ("fleet", &["local_name", "tailnet", "port"]),
    (
        "machines",
        &["idle_timeout", "memory_mib", "mirror_refresh"],
    ),
    ("extensions", &["untrusted"]),
    ("updates", updates::KEYS),
    ("placement", &["host_pressure", "allowance"]),
];

/// Retired keys in owned sections: refused with an explanation so operators remove stale
/// Go-daemon settings from `forge.yaml` instead of relying on no-op knobs.
pub const RETIRED: &[(&str, &str, &str)] = &[
    (
        "fleet",
        "memory_limit_mib",
        "the Rust forged manages resident memory via Tier 0 RSS shedding instead of a Go memory limit",
    ),
    (
        "fleet",
        "gc_percent",
        "the Rust forged has no Go garbage collector",
    ),
];

/// `fleet`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fleet {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// `extensions`: what an installed bundle may be given (K4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extensions {
    /// The operator's ceilings on an untrusted bundle's limits; a member left out is the
    /// build's default ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted: Option<Untrusted>,
}

/// `extensions.untrusted`: the most memory in MiB, CPU in per cent of one CPU and processes
/// an untrusted bundle may ask for. A manifest past one does not load. 0 is the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Untrusted {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tasks: Option<u32>,
}

/// `machines`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machines {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_refresh: Option<String>,
}

impl Machines {
    /// `idle_timeout` as a span: a Go duration such as `30m` or `1h30m`, or 0, which turns
    /// the idle sweep off. A value that does not read is named in the error.
    pub fn idle_timeout(&self) -> Result<Option<SignedDuration>, ConfigError> {
        let Some(text) = self.idle_timeout.as_deref().map(str::trim) else {
            return Ok(None);
        };
        if text == "0" || text.is_empty() {
            return Ok(None);
        }
        text.parse::<SignedDuration>()
            .map(|d| d.is_positive().then_some(d))
            .map_err(|e| {
                ConfigError::validation(format!(
                    "machines.idle_timeout {text:?} is not a duration such as 30m: {e}"
                ))
            })
    }

    /// `mirror_refresh` as a span: how often the daemon refreshes the host's Git mirrors,
    /// 15 minutes when unset, none when 0. Less than a minute is refused.
    pub fn mirror_refresh(&self) -> Result<Option<SignedDuration>, ConfigError> {
        let Some(text) = self.mirror_refresh.as_deref().map(str::trim) else {
            return Ok(Some(DEFAULT_MIRROR_REFRESH));
        };
        if text == "0" || text.is_empty() {
            return Ok(None);
        }
        let refused = |detail: String| {
            ConfigError::validation(format!("machines.mirror_refresh {text:?} {detail}"))
        };
        let span = text
            .parse::<SignedDuration>()
            .map_err(|e| refused(format!("is not a duration such as 15m: {e}")))?;
        if span < SignedDuration::from_mins(1) {
            return Err(refused("is shorter than a minute".into()));
        }
        Ok(Some(span))
    }
}

/// A key this build skipped: the key, the file, the build that wrote it and the one needed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedKey {
    pub key: String,
    pub file: PathBuf,
    pub written_by: String,
    pub needed: String,
}

impl SkippedKey {
    /// The report the log carries.
    pub fn report(&self, this_build: &str) -> String {
        format!(
            "SW_CONFIG_KEY_UNKNOWN: configuration {}: key {} was written by {}, which this build ({this_build}) does not know; it is skipped. The rest of the configuration applies. Use {} or newer to use this key.",
            self.file.display(),
            self.key,
            self.written_by,
            self.needed
        )
    }
}

/// One provider instance `forged` configures, by kind and ID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceSpec {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub configuration: Value,
    /// What placement may spend on the instance and its price, the owner's terms beside the
    /// kind's configuration.
    #[serde(default)]
    pub placement: PlacementTerms,
}

/// The CLI's `aws` section, which the accounts family reads and `forged` never writes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aws {
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub source_profile: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub source_ssh: String,
    #[serde(default)]
    pub credentials_file: String,
    #[serde(default)]
    pub login_command: Vec<String>,
}

/// The CLI's `accounts` section: where account values are kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accounts {
    /// `keychain`, the default, or `1password`.
    #[serde(default)]
    pub store: String,
    #[serde(default)]
    pub op_vault: String,
}

/// Synthetic address pool tuning under `vpn.pool`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnPool {
    /// `lru` (default) or `error`.
    #[serde(default)]
    pub eviction: String,
    /// Pool utilization warning threshold in percent (1..=100; default 80).
    #[serde(default)]
    pub warn_percent: Option<u8>,
}

/// The CLI's `vpn` section: mode, placement, remote gateway target, guard scope,
/// synthetic prefix, pool tuning, tailnet sharing and external probe targets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vpn {
    /// `none`, `external`, or `managed`. Omitted implies `managed` when `placement` is set,
    /// and `none` otherwise.
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub placement: Option<String>,
    /// Remote cloud gateway Tailscale DNS name (legacy alias for `remote_target`).
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub remote_target: Option<String>,
    #[serde(default)]
    pub synthetic_prefix: Option<String>,
    #[serde(default)]
    pub guards: Option<String>,
    #[serde(default)]
    pub rules_file: Option<String>,
    #[serde(default)]
    pub pool: Option<VpnPool>,
    #[serde(default)]
    pub probe_targets: Vec<String>,
    /// Whether the native gateway joins Tailscale via tsnet (default `true`; `false` enables local-only mode).
    #[serde(default)]
    pub tailnet_share: Option<bool>,
    /// Local loopback DNS listen address when `tailnet_share: false` (default `127.0.0.1:5353`).
    #[serde(default)]
    pub local_dns_addr: Option<String>,
}

impl Vpn {
    /// Effective VPN mode: explicit `vpn.mode`, or `managed` when legacy `vpn.placement`
    /// is set, or `none` when neither is configured.
    pub fn effective_mode(&self) -> &str {
        if let Some(mode) = self
            .mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return mode;
        }
        if self
            .placement
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        {
            return "managed";
        }
        "none"
    }

    /// Effective resolver guard scope: `strict-only` (default), `all`, or `off`.
    pub fn effective_guards(&self) -> &str {
        self.guards
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("strict-only")
    }

    /// Effective tailnet sharing setting for native mode (`true` by default).
    pub fn effective_tailnet_share(&self) -> bool {
        self.tailnet_share.unwrap_or(true)
    }
}

/// The CLI's `network` section: corporate CA bundle & proxy environment propagation into guests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    #[serde(default)]
    pub ca_bundle_path: String,
    #[serde(default)]
    pub propagate_proxy: bool,
}

/// The CLI's `gitlab` section: where Git mirrors fetch from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitLab {
    #[serde(default)]
    pub ssh_base_url: String,
}

/// The ID of the host's own instance.
pub const HOST_INSTANCE: &str = "local";

/// What was read from `forge.yaml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    pub fleet: Fleet,
    pub machines: Machines,
    pub extensions: Extensions,
    /// `updates`: the release channel and schedule the daemon checks.
    pub updates: Updates,
    pub skipped: Vec<SkippedKey>,
    /// The digest of the owned sections as read, which the configuration Generation follows.
    pub digest: String,
    /// The provider instances to configure.
    pub instances: Vec<InstanceSpec>,
    /// The CLI's `aws` and `accounts` sections, read like the instances' sections: other
    /// keys in them are the CLI's, and neither moves the configuration Generation.
    pub aws: Aws,
    pub accounts: Accounts,
    /// The CLI's `vpn` section, read the same way.
    pub vpn: Vpn,
    /// Named multi-VPN profiles (`vpns:` in `forge.yaml`).
    #[serde(default)]
    pub vpns: BTreeMap<String, VpnProfile>,
    /// The CLI's `network` section (corporate CA bundle & proxy propagation).
    #[serde(default)]
    pub network: Network,
    /// The CLI's `gitlab` section, read the same way.
    pub gitlab: GitLab,
    /// Named bundle registries (`bundle_registries:` in `forge.yaml`).
    #[serde(default)]
    pub bundle_registries: BTreeMap<String, BundleRegistryConfig>,
    /// Desired bundles (`bundles:` in `forge.yaml`).
    #[serde(default)]
    pub bundles: BTreeMap<String, BundleDesiredConfig>,
    /// Placement configuration (`placement:` in `forge.yaml`).
    #[serde(default)]
    pub placement: PlacementConfig,
    /// Optional default context name (`default_context:` in `forge.yaml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_context: Option<String>,
    /// Named multi-context workspace configurations (`contexts:` in `forge.yaml`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, ContextConfig>,
}

impl Config {
    /// Validates semantic constraints on the loaded configuration (durations, bounds, VPNs,
    /// bundle registries, Forge Doctor auth/budgets, and workspace contexts).
    pub fn validate(&self) -> Result<(), ConfigError> {
        let _ = self.machines.idle_timeout()?;
        let _ = self.machines.mirror_refresh()?;
        self.updates.validate()?;
        vpn::validate_vpn(&self.vpn)?;
        vpn::validate_vpns(&self.vpns)?;
        bundles::validate(&self.bundle_registries, &self.bundles)?;
        self.placement.validate()?;
        contexts::validate_contexts(self.default_context.as_deref(), &self.contexts)?;
        Ok(())
    }

    /// Returns all named VPN profiles, synthesizing a backwards-compatible `work` profile
    /// from legacy `vpn.placement` when `vpns:` is omitted.
    pub fn resolved_vpns(&self) -> BTreeMap<String, VpnProfile> {
        vpn::resolved_vpns(&self.vpn, &self.vpns)
    }
}

/// The CLI's section `name`, keeping only the keys `T` reads; a section that is not a
/// mapping or whose keys do not read is refused, naming it.
fn cli_section<T: for<'de> Deserialize<'de> + Default>(
    path: &Path,
    document: &Value,
    name: &str,
    keys: &[&str],
) -> Result<T, ConfigError> {
    let Some(section) = document.get(name).filter(|v| !v.is_null()) else {
        return Ok(T::default());
    };
    let Some(members) = section.as_object() else {
        return Err(ConfigError::validation(format!(
            "{}: {name} is not a mapping",
            path.display()
        )));
    };
    let kept: Map<String, Value> = members
        .iter()
        .filter(|(k, v)| keys.contains(&k.as_str()) && !v.is_null())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    serde_json::from_value(Value::Object(kept))
        .map_err(|e| ConfigError::validation(format!("{}: {name}: {e}", path.display())))
}

/// The backends whose CLI section configures the host's own instance, each with the keys of
/// that section its kind reads.
const HOST_BACKENDS: &[(&str, &[&str])] = &[
    ("firecracker", &["socket", "arch", "imported_machine_ids"]),
    ("apple", &["image"]),
];

/// The provider instances `document` configures: its `instances` list, or the host's own
/// instance of the backend it names, or of the one backend whose section it has.
fn instances(path: &Path, document: &Value) -> Result<Vec<InstanceSpec>, ConfigError> {
    if let Some(list) = document.get("instances").filter(|v| !v.is_null()) {
        return serde_json::from_value(list.clone())
            .map_err(|e| ConfigError::validation(format!("{}: instances: {e}", path.display())));
    }
    let named = document.get("backend").and_then(Value::as_str);
    let host = HOST_BACKENDS.iter().find(|(backend, _)| match named {
        Some(named) => named == *backend,
        None => document.get(*backend).is_some_and(Value::is_object),
    });
    let Some((kind, keys)) = host else {
        return Ok(Vec::new());
    };
    let section = document.get(*kind).and_then(Value::as_object);
    let mut configuration = Map::new();
    for key in *keys {
        if let Some(value) = section.and_then(|s| s.get(*key)) {
            configuration.insert((*key).to_owned(), value.clone());
        }
    }
    Ok(vec![InstanceSpec {
        id: HOST_INSTANCE.to_owned(),
        kind: (*kind).to_owned(),
        configuration: Value::Object(configuration),
        placement: PlacementTerms::default(),
    }])
}

/// `<file>.writer.json`.
#[derive(Debug, Clone, Default, Deserialize)]
struct WriterRecord {
    #[serde(default)]
    written_by: String,
    #[serde(default)]
    keys: BTreeMap<String, String>,
}

impl WriterRecord {
    /// The build the record says set `key` or a section holding it, and the build needed.
    fn writer_of(&self, key: &str) -> Option<(String, String)> {
        let mut prefix = key;
        loop {
            if let Some(build) = self.keys.get(prefix) {
                return Some((build.clone(), build.clone()));
            }
            match prefix.rfind('.') {
                Some(cut) => prefix = &prefix[..cut],
                None => break,
            }
        }
        (!self.written_by.is_empty())
            .then(|| (self.written_by.clone(), "the build that wrote it".into()))
    }
}

/// The host configuration file `forged` reads: `--config`, or the user host config under `home`
/// (`forge.yaml`, `config.toml`, or `forge.toml` under `~/.config/somewhere`, or
/// `~/.config/somewhere/config.toml`).
pub fn path(explicit: Option<&Path>, home: &Path) -> PathBuf {
    explicit.map_or_else(|| format::default_host_config_path(home), Path::to_path_buf)
}

/// Reads the owned sections of the file at `path`. A missing file is the defaults.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Config {
                digest: digest(&Map::new())?,
                ..Config::default()
            });
        }
        Err(e) => {
            return Err(ConfigError::validation(format!("{}: {e}", path.display())));
        }
    };
    let document = format::parse_document(path, &text)?;
    let writer: WriterRecord = std::fs::read_to_string(format!("{}.writer.json", path.display()))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut skipped = Vec::new();
    let mut owned = Map::new();
    for (section, known) in OWNED {
        let Some(members) = document.get(*section) else {
            continue;
        };
        let Some(members) = members.as_object() else {
            return Err(ConfigError::validation(format!(
                "{}: {section} is not a mapping",
                path.display()
            )));
        };
        let mut kept = Map::new();
        for (key, value) in members {
            if known.contains(&key.as_str()) {
                kept.insert(key.clone(), value.clone());
                continue;
            }
            let dotted = format!("{section}.{key}");
            if let Some((_, _, note)) = RETIRED
                .iter()
                .find(|(sec, retired, _)| sec == section && *retired == key.as_str())
            {
                return Err(ConfigError::unknown_key(format!(
                    "configuration {}: key {dotted} is retired ({note}); remove it from forge.yaml",
                    path.display()
                )));
            }
            match writer.writer_of(&dotted) {
                Some((written_by, needed)) => skipped.push(SkippedKey {
                    key: dotted,
                    file: path.to_path_buf(),
                    written_by,
                    needed,
                }),
                None => {
                    return Err(ConfigError::unknown_key(format!(
                        "configuration {}: key {dotted} is not one any build is recorded as writing; it knows {}",
                        path.display(),
                        known
                            .iter()
                            .map(|k| format!("{section}.{k}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )));
                }
            }
        }
        owned.insert((*section).to_owned(), Value::Object(kept));
    }
    let section = |name: &str| {
        owned
            .get(name)
            .cloned()
            .unwrap_or(Value::Object(Map::new()))
    };
    let fleet: Fleet = serde_json::from_value(section("fleet"))
        .map_err(|e| ConfigError::validation(format!("{}: fleet: {e}", path.display())))?;
    let machines: Machines = serde_json::from_value(section("machines"))
        .map_err(|e| ConfigError::validation(format!("{}: machines: {e}", path.display())))?;
    let extensions: Extensions = serde_json::from_value(section("extensions"))
        .map_err(|e| ConfigError::validation(format!("{}: extensions: {e}", path.display())))?;
    let updates: Updates = serde_json::from_value(section("updates"))
        .map_err(|e| ConfigError::validation(format!("{}: updates: {e}", path.display())))?;
    let placement: PlacementConfig = serde_json::from_value(section("placement"))
        .map_err(|e| ConfigError::validation(format!("{}: placement: {e}", path.display())))?;
    placement.validate()?;
    let bundle_registries = bundles::parse_registries(path, &document)?;
    let bundles_cfg = bundles::parse_bundles(path, &document)?;
    if let Some(raw) = document.get("bundle_registries").filter(|v| !v.is_null()) {
        owned.insert("bundle_registries".to_owned(), raw.clone());
    }
    if let Some(raw) = document.get("bundles").filter(|v| !v.is_null()) {
        owned.insert("bundles".to_owned(), raw.clone());
    }
    bundles::validate(&bundle_registries, &bundles_cfg)?;
    let (default_context, contexts_cfg) = contexts::load_section(path, &document, &mut owned)?;
    if let Some(mode) = &fleet.tailnet
        && !matches!(mode.as_str(), "" | "host")
    {
        return Err(ConfigError::validation(format!(
            "{}: fleet.tailnet is {mode}; the Rust forged uses the host's tailscaled only",
            path.display()
        )));
    }
    const AWS_KEYS: &[&str] = &[
        "profile",
        "source_profile",
        "region",
        "source_ssh",
        "credentials_file",
        "login_command",
    ];
    const VPN_KEYS: &[&str] = &[
        "mode",
        "placement",
        "remote_target",
        "synthetic_prefix",
        "guards",
        "rules_file",
        "pool",
        "probe_targets",
        "tailnet_share",
        "local_dns_addr",
    ];
    Ok(Config {
        path: Some(path.to_path_buf()),
        fleet,
        machines,
        extensions,
        updates,
        skipped,
        digest: digest(&owned)?,
        instances: instances(path, &document)?,
        aws: cli_section(path, &document, "aws", AWS_KEYS)?,
        accounts: cli_section(path, &document, "accounts", &["store", "op_vault"])?,
        vpn: cli_section(path, &document, "vpn", VPN_KEYS)?,
        vpns: vpn::parse_vpns(path, &document)?,
        network: cli_section(
            path,
            &document,
            "network",
            &["ca_bundle_path", "propagate_proxy"],
        )?,
        gitlab: cli_section(path, &document, "gitlab", &["ssh_base_url"])?,
        bundle_registries,
        bundles: bundles_cfg,
        placement,
        default_context,
        contexts: contexts_cfg,
    })
}

fn digest(owned: &Map<String, Value>) -> Result<String, ConfigError> {
    sw_digest::digest::<Payload>(&Value::Object(owned.clone()).to_string())
        .map(|d| d.to_string())
        .map_err(|e| ConfigError::validation(e.to_string()))
}

/// The configuration Generation for `digest`: the counter in `swd.configuration` beside
/// the store, moved by one when the owned sections changed since it was written. The first
/// is 0.
pub fn generation(state_dir: &Path, digest: &str) -> Result<u64, ConfigError> {
    let file = state_dir.join("swd.configuration");
    let previous: Option<(u64, String)> = std::fs::read_to_string(&file).ok().and_then(|t| {
        let value: Value = serde_json::from_str(&t).ok()?;
        Some((
            value.get("generation")?.as_u64()?,
            value.get("digest")?.as_str()?.to_owned(),
        ))
    });
    let generation = match previous {
        Some((n, d)) if d == digest => return Ok(n),
        Some((n, _)) => n + 1,
        None => 0,
    };
    let text = serde_json::json!({"generation": generation, "digest": digest}).to_string();
    #[expect(
        clippy::disallowed_methods,
        reason = "debt(files): the configuration's generation file"
    )]
    std::fs::write(&file, text)
        .map_err(|e| ConfigError::validation(format!("{}: {e}", file.display())))?;
    Ok(generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_key_another_build_wrote_is_skipped_and_named() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        std::fs::write(
            &path,
            "fleet:\n  local_name: mac\n  replicas: 3\nvpn:\n  anything: here\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("forge.yaml.writer.json"),
            r#"{"written_by":"forge 2026.11.2","keys":{"fleet.replicas":"forge 2026.11.2"}}"#,
        )
        .unwrap();
        let config = load(&path).unwrap();
        assert_eq!(config.fleet.local_name.as_deref(), Some("mac"));
        assert_eq!(config.skipped.len(), 1);
        let report = config.skipped[0].report("forged dev");
        assert!(
            report.contains("fleet.replicas") && report.contains("forge 2026.11.2"),
            "{report}"
        );
    }

    #[test]
    fn a_hand_edited_unknown_key_refuses_to_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        std::fs::write(&path, "machines:\n  idle_timout: 30m\n").unwrap();
        let refused = load(&path).unwrap_err();
        assert_eq!(refused.reason, "SW_CONFIG_KEY_UNKNOWN");
        assert!(refused.to_string().contains("machines.idle_timout"));
    }

    #[test]
    fn retired_fleet_memory_keys_are_reported_as_retired() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        for (yaml, key) in [
            ("fleet:\n  gc_percent: 100\n", "fleet.gc_percent"),
            (
                "fleet:\n  memory_limit_mib: 512\n",
                "fleet.memory_limit_mib",
            ),
        ] {
            std::fs::write(&path, yaml).unwrap();
            let err = load(&path).unwrap_err();
            assert_eq!(err.reason, "SW_CONFIG_KEY_UNKNOWN");
            let msg = err.to_string();
            assert!(
                msg.contains(key) && msg.contains("retired"),
                "expected retired key report for {key}, got: {msg}"
            );
            // Even when an older build recorded the key in writer.json, a retired key is still reported.
            std::fs::write(
                dir.path().join("forge.yaml.writer.json"),
                format!(
                    r#"{{"written_by":"forge 2026.10.1","keys":{{"{key}":"forge 2026.10.1"}}}}"#
                ),
            )
            .unwrap();
            let err_with_writer = load(&path).unwrap_err();
            assert_eq!(err_with_writer.reason, "SW_CONFIG_KEY_UNKNOWN");
            assert!(
                err_with_writer.to_string().contains("retired"),
                "{err_with_writer}"
            );
            let _ = std::fs::remove_file(dir.path().join("forge.yaml.writer.json"));
        }
    }

    #[test]
    fn the_host_firecracker_instance_comes_from_the_clis_sections_unless_instances_are_listed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        std::fs::write(
            &path,
            "backend: firecracker\nfirecracker:\n  host_address: 172.31.240.1\n  imported_machine_ids:\n    - face0000000000000000000000000078\n",
        )
        .unwrap();
        let host = load(&path).unwrap().instances;
        assert_eq!(host.len(), 1);
        assert_eq!(
            (host[0].id.as_str(), host[0].kind.as_str()),
            ("local", "firecracker")
        );
        assert_eq!(
            host[0].configuration,
            serde_json::json!({"imported_machine_ids": ["face0000000000000000000000000078"]}),
            "only the keys the kind reads"
        );
        std::fs::write(
            &path,
            "backend: firecracker\ninstances:\n  - {id: fake, kind: fake}\n",
        )
        .unwrap();
        let listed = load(&path).unwrap().instances;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].kind, "fake");
        std::fs::write(
            &path,
            "backend: apple\napple:\n  image: \"local/somewhere-dev-base:2026-10-15\"\n  cpus: 6\nfirecracker:\n  imported_machine_ids: []\n",
        )
        .unwrap();
        let apple = load(&path).unwrap().instances;
        assert_eq!(
            (apple[0].id.as_str(), apple[0].kind.as_str()),
            ("local", "apple")
        );
        assert_eq!(
            apple[0].configuration,
            serde_json::json!({"image": "local/somewhere-dev-base:2026-10-15"}),
            "the backend named wins over another section, with only the keys the kind reads"
        );
        std::fs::write(&path, "apple:\n  image: base\n").unwrap();
        assert_eq!(load(&path).unwrap().instances[0].kind, "apple");
        std::fs::write(&path, "backend: wsl\n").unwrap();
        assert!(load(&path).unwrap().instances.is_empty());
        assert!(
            load(&dir.path().join("none.yaml"))
                .unwrap()
                .instances
                .is_empty()
        );
    }

    #[test]
    fn the_configuration_generation_moves_only_when_the_owned_sections_change() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(generation(dir.path(), "sha256:a").unwrap(), 0);
        assert_eq!(generation(dir.path(), "sha256:a").unwrap(), 0);
        assert_eq!(generation(dir.path(), "sha256:b").unwrap(), 1);
    }

    #[test]
    fn validate_checks_machine_durations() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        std::fs::write(&path, "machines:\n  mirror_refresh: 30s\n").unwrap();
        let cfg = load(&path).unwrap();
        let err = cfg.validate().unwrap_err();
        assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED");
        assert!(err.message.contains("shorter than a minute"));

        std::fs::write(
            &path,
            "machines:\n  idle_timeout: 30m\n  mirror_refresh: 15m\n",
        )
        .unwrap();
        load(&path).unwrap().validate().unwrap();
    }

    #[test]
    fn loads_tailnet_share_local_dns_and_network_propagation_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        std::fs::write(
            &path,
            "vpn:\n  mode: managed\n  placement: native\n  tailnet_share: false\n  local_dns_addr: 127.0.0.1:1053\nnetwork:\n  ca_bundle_path: /etc/ssl/corp-ca.pem\n  propagate_proxy: true\n",
        )
        .unwrap();
        let cfg = load(&path).unwrap();
        cfg.validate().unwrap();
        assert!(!cfg.vpn.effective_tailnet_share());
        assert_eq!(cfg.vpn.local_dns_addr.as_deref(), Some("127.0.0.1:1053"));
        assert_eq!(cfg.network.ca_bundle_path, "/etc/ssl/corp-ca.pem");
        assert!(cfg.network.propagate_proxy);
    }

    #[test]
    fn loads_bundle_registries_and_bundle_settings() {
        let dir = tempfile::tempdir().unwrap();
        let baseline = dir.path().join("baseline.yaml");
        std::fs::write(&baseline, "fleet:\n  local_name: dev\n").unwrap();
        let base_cfg = load(&baseline).unwrap();
        assert!(base_cfg.bundle_registries.is_empty());
        assert!(base_cfg.bundles.is_empty());

        let full = dir.path().join("forge.yaml");
        std::fs::write(
            &full,
            r#"
fleet:
  local_name: dev
bundle_registries:
  ghcr:
    kind: oci
    url: https://ghcr.io/v2
    trusted_signers:
      - release@fairlycertain.dev
  local-dir:
    kind: local
    url: file:///opt/forge/bundles
bundles:
  forge-doctor:
    registry: ghcr
    reference: ghcr.io/forge/bundles/forge-doctor:0.2.0
    version: "0.2.0"
    trust: trusted
    auto_update: true
    settings:
      enabled: true
      autonomy: scoped-auto
      router:
        provider: typesafe
        model: jev-latest
      auth:
        coordinator: true
        pi_auth_path: ~/.pi/agent/auth.json
      budgets:
        max_investigations_per_hour: 12
        cooldown_same_fault: 15m
"#,
        )
        .unwrap();
        let cfg = load(&full).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.bundle_registries["ghcr"].kind, BundleRegistryKind::Oci);
        assert_eq!(
            cfg.bundle_registries["local-dir"].kind,
            BundleRegistryKind::Local
        );
        let doc_bundle = &cfg.bundles["forge-doctor"];
        assert_eq!(doc_bundle.trust, BundleTrust::Trusted);
        assert!(doc_bundle.auto_update);
        assert_eq!(doc_bundle.settings["enabled"], serde_json::json!(true));
        assert_eq!(
            doc_bundle.settings["autonomy"],
            serde_json::json!("scoped-auto")
        );

        // Bad registry URL and bad trust tier are refused.
        for bad_yaml in [
            "bundle_registries:\n  bad:\n    url: http://insecure.invalid\n",
            "bundles:\n  b:\n    trust: root\n",
        ] {
            let p = dir.path().join("bad.yaml");
            std::fs::write(&p, bad_yaml).unwrap();
            let err = load(&p).unwrap_err();
            assert_eq!(err.reason, "SW_CONFIG_VALIDATION_FAILED", "{bad_yaml}");
        }
    }

    #[test]
    fn loads_placement_tags_catalog_only_and_host_pressure_thresholds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("forge.yaml");
        std::fs::write(
            &path,
            r#"
placement:
  host_pressure:
    saturated_cpu_load_ratio: 0.80
    moderate_cpu_load_ratio: 0.50
    saturated_exit_cpu_load_ratio: 0.65
    saturated_mem_available_mib: 4096
    moderate_mem_available_mib: 8192
    saturated_heavy_jobs: 3
    moderate_heavy_jobs: 1
    cache_ttl_seconds: 5
instances:
  - id: runner-dev
    kind: boat
    placement:
      tags: [rust, go]
      catalog_only: true
"#,
        )
        .unwrap();
        let cfg = load(&path).unwrap();
        cfg.validate().unwrap();
        let hp = cfg.placement.host_pressure.as_ref().unwrap();
        assert_eq!(hp.saturated_cpu_load_ratio, Some(0.80));
        assert_eq!(hp.cache_ttl_seconds, Some(5));
        assert_eq!(cfg.instances[0].placement.tags, vec!["rust", "go"]);
        assert!(cfg.instances[0].placement.catalog_only);

        let bad = dir.path().join("bad_hp.yaml");
        std::fs::write(
            &bad,
            "placement:\n  host_pressure:\n    moderate_cpu_load_ratio: 0.90\n    saturated_cpu_load_ratio: 0.70\n",
        )
        .unwrap();
        assert_eq!(
            load(&bad).unwrap_err().reason,
            "SW_CONFIG_VALIDATION_FAILED"
        );
    }
}
