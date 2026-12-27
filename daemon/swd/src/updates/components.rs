//! Dev-override lease parsing, component receipt scanning (`~/.local/state/somewhere/components/*.json`),
//! `PATH` shadow detection, and stale running binary detection for the `updates` View.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::components_io::{
    MAX_PROC_ENTRIES, ensure_no_symlink_ancestors, exe_matches_receipt, file_id, is_executable,
    is_serve_artifacts_cmdline, normalize_sha256, proc_matches_receipt, read_proc_cmdline,
    sha256_file,
};
pub(super) use super::components_io::{MAX_RECEIPT_BYTES, read_regular_file_under};
use super::version::Channel;

/// Binaries checked for earlier executables on `$PATH` shadowing `~/.local/bin/<name>`.
pub(super) const SHADOW_CHECK_NAMES: &[&str] =
    &["sw", "somewhere", "swd", "plugged-in-agent", "io-fabric"];

/// Active or inactive local dev-override lease read from `~/.local/share/somewhere/dev-override.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevOverride {
    pub schema_version: u32,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_channel: Option<String>,
}

impl DevOverride {
    /// Returns the parsed release channel to return to, excluding `local`.
    pub(super) fn return_channel_parsed(&self) -> Option<Channel> {
        self.return_channel
            .as_deref()
            .and_then(Channel::parse)
            .filter(|c| matches!(c, Channel::Stable | Channel::Beta | Channel::Canary))
    }

    /// Serialises the additive `dev_override` object attached to the `host` View row.
    pub(super) fn to_row_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("active".into(), json!(self.active));
        if let Some(version) = &self.version {
            obj.insert("version".into(), json!(version));
        }
        if let Some(commit) = &self.commit {
            obj.insert("commit".into(), json!(commit));
        }
        if let Some(dirty) = self.dirty {
            obj.insert("dirty".into(), json!(dirty));
        }
        if let Some(digest) = &self.manifest_digest {
            obj.insert("manifest_digest".into(), json!(digest));
        }
        if let Some(installed_at) = &self.installed_at {
            obj.insert("installed_at".into(), json!(installed_at));
        }
        if let Some(return_channel) = &self.return_channel {
            obj.insert("return_channel".into(), json!(return_channel));
        }
        Value::Object(obj)
    }
}

/// Parses and validates `dev-override.json` text strictly (fails closed on missing fields,
/// unsupported `schema_version`, or incomplete active leases).
pub(super) fn parse_dev_override(text: &str) -> Result<DevOverride, String> {
    let parsed: DevOverride =
        serde_json::from_str(text).map_err(|e| format!("dev-override.json does not read: {e}"))?;
    if parsed.schema_version != 1 {
        return Err(format!(
            "dev-override.json has unsupported schema_version {}",
            parsed.schema_version
        ));
    }
    if parsed.active {
        if parsed
            .version
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            return Err("dev-override.json is active but missing version".into());
        }
        if parsed.commit.as_deref().is_none_or(|c| c.trim().is_empty()) {
            return Err("dev-override.json is active but missing commit".into());
        }
        if parsed.return_channel_parsed().is_none() {
            return Err(format!(
                "dev-override.json is active with invalid return_channel {:?}",
                parsed.return_channel
            ));
        }
    }
    Ok(parsed)
}

/// State reported for a component row in the `updates` View.
/// Precedence: `error > restart_pending > path_shadow > dev_override > ok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentState {
    Ok,
    DevOverride,
    RestartPending,
    PathShadow,
    Error,
}

/// Uniform `schema_version: 1` receipt written by component installers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentReceipt {
    pub schema_version: u32,
    pub component: String,
    #[serde(default)]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default)]
    pub dev_override: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<String>,
}

/// Derived component row emitted into the `updates` View under key `component:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentRow {
    pub component: String,
    #[serde(default)]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default)]
    pub dev_override: bool,
    pub state: ComponentState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_unit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ComponentRow {
    pub(super) fn into_view_row(self, checked_at: Timestamp) -> Map<String, Value> {
        let mut row = Map::new();
        row.insert("key".into(), json!(format!("component:{}", self.component)));
        row.insert("kind".into(), json!("component"));
        row.insert("component".into(), json!(self.component));
        row.insert("version".into(), json!(self.version));
        if let Some(commit) = self.commit {
            row.insert("commit".into(), json!(commit));
        }
        if let Some(channel) = self.channel {
            row.insert("channel".into(), json!(channel));
        }
        row.insert("dev_override".into(), json!(self.dev_override));
        row.insert("state".into(), json!(self.state));
        if let Some(installed_path) = self.installed_path {
            row.insert("installed_path".into(), json!(installed_path));
        }
        if let Some(shadow_path) = self.shadow_path {
            row.insert("shadow_path".into(), json!(shadow_path));
        }
        if let Some(service_unit) = self.service_unit {
            row.insert("service_unit".into(), json!(service_unit));
        }
        if let Some(detail) = self.detail {
            row.insert("detail".into(), json!(detail));
        }
        row.insert("checked_at".into(), json!(checked_at));
        row
    }
}

/// Returns the first executable `name` on `path_env` when its canonical path differs from
/// `expected_path`'s canonical path. Returns `None` if `expected_path` does not exist or if
/// the first executable on `path_env` resolves to the same target (e.g. via symlink).
pub(super) fn find_path_shadow(
    name: &str,
    path_env: &OsStr,
    expected_path: &Path,
) -> Option<PathBuf> {
    let expected_canon = fs::canonicalize(expected_path).ok()?;
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !is_executable(&meta) {
            continue;
        }
        let Ok(cand_canon) = fs::canonicalize(&candidate) else {
            continue;
        };
        if cand_canon == expected_canon {
            return None;
        }
        return Some(candidate);
    }
    None
}

/// Scans [`SHADOW_CHECK_NAMES`] for earlier executables on `path_env` shadowing `~/.local/bin/<name>`.
pub(super) fn scan_path_shadows(path_env: &OsStr, home: &Path) -> BTreeMap<String, PathBuf> {
    let bin_dir = home.join(".local/bin");
    let mut shadows = BTreeMap::new();
    for name in SHADOW_CHECK_NAMES {
        let expected = bin_dir.join(name);
        if let Some(shadow) = find_path_shadow(name, path_env, &expected) {
            shadows.insert((*name).to_owned(), shadow);
        }
    }
    shadows
}

/// Returns `true` when `receipt` records a valid SHA-256 and at least one running process
/// executable has a different normalised SHA-256.
pub(super) fn is_restart_pending(receipt: &ComponentReceipt, running_sha256s: &[String]) -> bool {
    let Some(expected) = receipt.binary_sha256.as_deref().and_then(normalize_sha256) else {
        return false;
    };
    running_sha256s
        .iter()
        .any(|raw| normalize_sha256(raw).is_some_and(|got| got != expected))
}

/// Scans `<proc_dir>/<pid>/exe` symlinks and hashes all matched running binaries per component,
/// deduplicating file hashing by `(dev, ino)` and separating `swd --serve-artifacts` as
/// `sw-artifact-cache`.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn scan_proc_running_binaries(
    proc_dir: &Path,
    receipts: &[ComponentReceipt],
) -> BTreeMap<String, Vec<String>> {
    let active: Vec<&ComponentReceipt> = receipts
        .iter()
        .filter(|r| r.installed_path.is_some() && r.binary_sha256.is_some())
        .collect();
    if active.is_empty() {
        return BTreeMap::new();
    }
    let Ok(entries) = fs::read_dir(proc_dir) else {
        return BTreeMap::new();
    };
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut hash_cache: HashMap<(u64, u64), String> = HashMap::new();
    for entry in entries.flatten().take(MAX_PROC_ENTRIES) {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let proc_entry = entry.path();
        let exe_link = proc_entry.join("exe");
        let Ok(target) = fs::read_link(&exe_link) else {
            continue;
        };
        let cmdline = read_proc_cmdline(&proc_entry);
        let matched: Vec<&ComponentReceipt> = active
            .iter()
            .copied()
            .filter(|r| proc_matches_receipt(&target, &cmdline, r))
            .collect();
        if matched.is_empty() {
            continue;
        }
        let Ok(meta) = fs::metadata(&exe_link) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let hash = match file_id(&meta) {
            Some(id) => {
                if let Some(cached) = hash_cache.get(&id) {
                    cached.clone()
                } else {
                    let Ok(h) = sha256_file(&exe_link) else {
                        continue;
                    };
                    hash_cache.insert(id, h.clone());
                    h
                }
            }
            None => {
                let Ok(h) = sha256_file(&exe_link) else {
                    continue;
                };
                h
            }
        };
        for r in matched {
            let list = out.entry(r.component.clone()).or_default();
            if !list.contains(&hash) {
                list.push(hash.clone());
            }
        }
    }
    out
}

fn read_receipts(home: &Path, dir: &Path) -> (Vec<ComponentReceipt>, Vec<ComponentRow>) {
    match ensure_no_symlink_ancestors(home, dir) {
        Ok(true) => {}
        Ok(false) => return (Vec::new(), Vec::new()),
        Err(why) => return (Vec::new(), vec![error_row("components".into(), why)]),
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return (Vec::new(), Vec::new());
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension() == Some(OsStr::new("json")))
        .collect();
    paths.sort();

    let mut receipts = Vec::new();
    let mut errors = Vec::new();
    for path in paths {
        let fallback_name = path
            .file_stem()
            .and_then(OsStr::to_str)
            .unwrap_or("unknown")
            .to_owned();
        let text = match read_regular_file_under(home, &path, MAX_RECEIPT_BYTES) {
            Ok(Some(t)) => t,
            Ok(None) => continue,
            Err(why) => {
                errors.push(error_row(fallback_name, why));
                continue;
            }
        };
        let receipt: ComponentReceipt = match serde_json::from_str(&text) {
            Ok(r) => r,
            Err(e) => {
                errors.push(error_row(
                    fallback_name,
                    format!("{}: invalid receipt JSON: {e}", path.display()),
                ));
                continue;
            }
        };
        if receipt.schema_version != 1 {
            errors.push(error_row(
                if receipt.component.trim().is_empty() {
                    fallback_name
                } else {
                    receipt.component.trim().to_owned()
                },
                format!(
                    "{}: unsupported schema_version {}",
                    path.display(),
                    receipt.schema_version
                ),
            ));
            continue;
        }
        if receipt.component.trim().is_empty() {
            errors.push(error_row(
                fallback_name,
                format!("{}: receipt component name is empty", path.display()),
            ));
            continue;
        }
        receipts.push(receipt);
    }
    (receipts, errors)
}

fn error_row(component: String, detail: String) -> ComponentRow {
    ComponentRow {
        component,
        version: String::new(),
        commit: None,
        channel: None,
        dev_override: false,
        state: ComponentState::Error,
        installed_path: None,
        shadow_path: None,
        service_unit: None,
        detail: Some(detail),
    }
}

/// Returns a `component:dev-override` error row when `dev-override.json` failed to read or
/// failed strict parsing. Absent or valid leases (active or inactive) return `None`.
pub(super) fn dev_override_error_row(
    home: &Path,
    dev_override: &Result<Option<String>, String>,
) -> Option<ComponentRow> {
    let why = match dev_override {
        Ok(None) => return None,
        Err(why) => why.clone(),
        Ok(Some(text)) => match parse_dev_override(text) {
            Ok(_) => return None,
            Err(why) => why,
        },
    };
    let path = home.join(".local/share/somewhere/dev-override.json");
    Some(ComponentRow {
        component: "dev-override".into(),
        version: String::new(),
        commit: None,
        channel: None,
        dev_override: false,
        state: ComponentState::Error,
        installed_path: Some(path.display().to_string()),
        shadow_path: None,
        service_unit: None,
        detail: Some(why),
    })
}

fn scan_components_with_dev_override(
    home: &Path,
    path_env: &OsStr,
    running_hashes: &BTreeMap<String, Vec<String>>,
    dev_override: &Result<Option<String>, String>,
) -> Vec<ComponentRow> {
    let dir = home.join(".local/state/somewhere/components");
    let (receipts, errors) = read_receipts(home, &dir);
    let mut shadows = scan_path_shadows(path_env, home);
    let mut by_name: BTreeMap<String, ComponentRow> = BTreeMap::new();

    if let Some(row) = dev_override_error_row(home, dev_override) {
        by_name.insert(row.component.clone(), row);
    }
    for row in errors {
        by_name.insert(row.component.clone(), row);
    }
    for receipt in receipts {
        let name = receipt.component.trim().to_owned();
        if by_name
            .get(&name)
            .is_some_and(|existing| existing.state == ComponentState::Error)
        {
            continue;
        }
        let shadow = shadows.remove(&name);
        let hashes = running_hashes.get(&name).map(Vec::as_slice).unwrap_or(&[]);
        let restart_pending = is_restart_pending(&receipt, hashes);
        let (state, detail) = if restart_pending {
            (
                ComponentState::RestartPending,
                Some(format!(
                    "running {name} binary differs from installed receipt"
                )),
            )
        } else if let Some(ref s) = shadow {
            let expected = home.join(".local/bin").join(&name);
            (
                ComponentState::PathShadow,
                Some(format!("{} shadows {}", s.display(), expected.display())),
            )
        } else if receipt.dev_override {
            (ComponentState::DevOverride, None)
        } else {
            (ComponentState::Ok, None)
        };
        by_name.insert(
            name.clone(),
            ComponentRow {
                component: name,
                version: receipt.version,
                commit: receipt.commit,
                channel: receipt.channel,
                dev_override: receipt.dev_override,
                state,
                installed_path: receipt.installed_path,
                shadow_path: shadow.map(|p| p.display().to_string()),
                service_unit: receipt.service_unit,
                detail,
            },
        );
    }
    for (name, shadow) in shadows {
        let expected = home.join(".local/bin").join(&name);
        by_name.entry(name.clone()).or_insert_with(|| ComponentRow {
            component: name,
            version: String::new(),
            commit: None,
            channel: None,
            dev_override: false,
            state: ComponentState::PathShadow,
            installed_path: Some(expected.display().to_string()),
            shadow_path: Some(shadow.display().to_string()),
            service_unit: None,
            detail: Some(format!(
                "{} shadows {}",
                shadow.display(),
                expected.display()
            )),
        });
    }
    by_name.into_values().collect()
}

/// Pure, injectable component scanner used by unit tests.
/// Precedence: `error > restart_pending > path_shadow > dev_override > ok`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn scan_components_with(
    home: &Path,
    path_env: &OsStr,
    running_hashes: &BTreeMap<String, Vec<String>>,
) -> Vec<ComponentRow> {
    let dev_override = read_regular_file_under(
        home,
        &home.join(".local/share/somewhere/dev-override.json"),
        MAX_RECEIPT_BYTES,
    );
    scan_components_with_dev_override(home, path_env, running_hashes, &dev_override)
}

/// Scans `~/.local/state/somewhere/components/*.json`, `$PATH` shadows, running process
/// binary digests (Linux `/proc` scan + `std::env::current_exe()` check for `swd` or
/// `sw-artifact-cache`), and emits a `component:dev-override` error row when `dev_override`
/// failed to read or parse.
pub(super) fn scan_components(
    home: &Path,
    dev_override: &Result<Option<String>, String>,
) -> Vec<ComponentRow> {
    let dir = home.join(".local/state/somewhere/components");
    let (receipts, _) = read_receipts(home, &dir);
    #[cfg(target_os = "linux")]
    let mut running_hashes = scan_proc_running_binaries(Path::new("/proc"), &receipts);
    #[cfg(not(target_os = "linux"))]
    let mut running_hashes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Ok(self_exe) = std::env::current_exe() {
        let args: Vec<String> = std::env::args().collect();
        let self_component = if is_serve_artifacts_cmdline(&args) {
            "sw-artifact-cache"
        } else {
            "swd"
        };
        for r in &receipts {
            if r.component == self_component
                && exe_matches_receipt(&self_exe, r)
                && let Ok(hash) = sha256_file(&self_exe)
            {
                let list = running_hashes.entry(r.component.clone()).or_default();
                if !list.contains(&hash) {
                    list.push(hash);
                }
            }
        }
    }
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    scan_components_with_dev_override(home, &path_env, &running_hashes, dev_override)
}
