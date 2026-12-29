//! Component receipts under `~/.local/state/somewhere/components/` and local version scans.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::version;

use crate::layout::{
    DEV_OVERRIDE_FILENAME, MAX_STATE_FILE_BYTES, UpdaterClock, current_link, install_root,
    now_rfc3339, read_bounded_regular_file, read_dev_override, validate_no_symlink_ancestors,
    write_json_file,
};
use crate::manifest::{
    CHANNEL_LOCAL, MANIFEST_FILENAME, MAX_MANIFEST_BYTES, PlatformRelease, ReleaseManifest,
    parse_release_manifest,
};
use crate::manifest_verify::file_sha256_and_size;

/// Component receipt schema version.
pub const COMPONENT_RECEIPT_SCHEMA_VERSION: i32 = 1;

/// Healthy component state.
pub const VERSION_STATE_OK: &str = "ok";
/// Local dev override active state.
pub const VERSION_STATE_DEV_OVERRIDE: &str = "dev_override";
/// Installed binary differs from running process state.
pub const VERSION_STATE_RESTART_PENDING: &str = "restart_pending";
/// Another binary on `PATH` shadows `~/.local/bin/<name>`.
pub const VERSION_STATE_PATH_SHADOW: &str = "path_shadow";
/// Corrupt or unsafe receipt/state file.
pub const VERSION_STATE_ERROR: &str = "error";

/// Systemd unit name for `sw-artifact-cache` on Linux.
pub const ARTIFACT_CACHE_SYSTEMD_UNIT: &str = "sw-artifact-cache.service";
/// Launchd label for `sw-artifact-cache` on macOS.
pub const ARTIFACT_CACHE_LAUNCHD_LABEL: &str = "dev.fairlycertain.somewhere.artifact-cache";

/// Uniform `schema_version: 1` receipt stored at
/// `~/.local/state/somewhere/components/<component>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentReceipt {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// Component name (`somewhere`, `swd`, `sw-artifact-cache`, ...).
    pub component: String,
    /// Installed version string.
    pub version: String,
    /// Git commit SHA.
    #[serde(default)]
    pub commit: String,
    /// Release channel.
    #[serde(default)]
    pub channel: String,
    /// True if installed from a local dev build.
    #[serde(default)]
    pub dev_override: bool,
    /// Path to installed binary or symlink.
    pub installed_path: String,
    /// `sha256:<hex>` digest of the installed binary.
    #[serde(default)]
    pub binary_sha256: String,
    /// Optional systemd unit or launchd label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_unit: String,
    /// RFC 3339 installation timestamp.
    #[serde(default)]
    pub installed_at: String,
}

/// One unified row for `sw status --versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentVersionRow {
    /// Optional host label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// Component identifier.
    pub component: String,
    /// Kind (`component`, `bundle`, `unmanaged`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// Installed version.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Git commit SHA.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    /// Channel name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
    /// State (`ok`, `dev_override`, `restart_pending`, `path_shadow`, `error`).
    pub state: String,
    /// True if dev override is active.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dev_override: bool,
    /// Installed path.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub installed_path: String,
    /// Installed binary SHA-256 digest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binary_sha256: String,
    /// Running binary SHA-256 digest if mismatched.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub running_sha256: String,
    /// Shadowing binary path on `PATH`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub shadow_path: String,
    /// Service unit or launchd label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service_unit: String,
    /// Installation timestamp.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub installed_at: String,
    /// Human-readable age (e.g. `5m`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub age: String,
    /// Return channel for active dev overrides.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub return_channel: String,
    /// Optional detail string.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Report returned by [`scan_local_versions`] for `sw status --versions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalVersionsReport {
    /// Unified component version rows sorted by component name.
    pub rows: Vec<ComponentVersionRow>,
    /// True when an active `dev-override.json` lease is present.
    pub dev_override_active: bool,
}

/// Returns `<home>/.local/state/somewhere/components`.
pub fn component_receipts_dir(home: &Path) -> PathBuf {
    home.join(".local")
        .join("state")
        .join("somewhere")
        .join("components")
}

/// Writes `receipt` atomically to `~/.local/state/somewhere/components/<component>.json`.
pub fn write_component_receipt(home: &Path, mut receipt: ComponentReceipt) -> CliResult<()> {
    let comp = receipt.component.trim().to_owned();
    if comp.is_empty() || comp == "." || comp == ".." || comp.contains('/') || comp.contains('\\') {
        return Err(CliError::new(
            "SW_UPDATE_RECEIPT_INVALID",
            format!("invalid component receipt name {:?}", receipt.component),
        ));
    }
    if receipt.schema_version == 0 {
        receipt.schema_version = COMPONENT_RECEIPT_SCHEMA_VERSION;
    }
    receipt.component = comp.clone();
    let dir = component_receipts_dir(home);
    validate_no_symlink_ancestors(home, &dir)?;
    let path = dir.join(format!("{comp}.json"));
    write_json_file(&path, &receipt)
}

/// Removes an obsolete component receipt if it exists as a regular file under `home`.
pub fn remove_component_receipt(home: &Path, component: &str) -> CliResult<()> {
    let comp = component.trim();
    if comp.is_empty() || comp == "." || comp == ".." || comp.contains('/') || comp.contains('\\') {
        return Err(CliError::new(
            "SW_UPDATE_RECEIPT_INVALID",
            format!("invalid component receipt name {component:?}"),
        ));
    }
    let dir = component_receipts_dir(home);
    validate_no_symlink_ancestors(home, &dir)?;
    let path = dir.join(format!("{comp}.json"));
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_INSTALL_FAILED",
                format!("cannot inspect receipt {}", path.display()),
            )
            .with_cause(e));
        }
    };
    if !meta.file_type().is_file() {
        return Err(CliError::new(
            "SW_UPDATE_INSTALL_FAILED",
            format!("refusing to remove non-regular receipt {}", path.display()),
        ));
    }
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CliError::new(
            "SW_UPDATE_INSTALL_FAILED",
            format!("cannot remove obsolete receipt {}", path.display()),
        )
        .with_cause(e)),
    }
}

/// Writes `somewhere`, `swd` (if shipped), and `sw-artifact-cache` (when its unit exists)
/// receipts for an activated release, pruning obsolete receipts.
pub fn write_host_component_receipts(
    home: &Path,
    host_os: &str,
    host_arch: &str,
    manifest: &ReleaseManifest,
    release_dir: &Path,
    clock: &dyn UpdaterClock,
) -> CliResult<()> {
    let platform = format!("{host_os}-{host_arch}");
    let plat_release = manifest.platforms.get(&platform);
    let installed_at = now_rfc3339(clock);
    let service_unit = daemon_service_unit(host_os);
    let dev_override = manifest.channel == CHANNEL_LOCAL;
    let cur = current_link(&install_root(home));

    let sw_name = if plat_release.is_some_and(|p| p.components.contains_key("sw"))
        || release_dir.join(&platform).join("sw").is_file()
    {
        "sw"
    } else {
        "somewhere"
    };
    let sw_sha = component_manifest_sha(
        plat_release,
        sw_name,
        &release_dir.join(&platform).join(sw_name),
    );
    write_component_receipt(
        home,
        ComponentReceipt {
            schema_version: COMPONENT_RECEIPT_SCHEMA_VERSION,
            component: "somewhere".to_owned(),
            version: manifest.version.clone(),
            commit: manifest.commit.clone(),
            channel: manifest.channel.clone(),
            dev_override,
            installed_path: cur.join(&platform).join(sw_name).display().to_string(),
            binary_sha256: sw_sha,
            service_unit: String::new(),
            installed_at: installed_at.clone(),
        },
    )?;

    if plat_release.is_some_and(|p| p.components.contains_key("swd")) {
        let swd_path = cur.join(&platform).join("swd");
        let swd_sha = component_manifest_sha(
            plat_release,
            "swd",
            &release_dir.join(&platform).join("swd"),
        );
        write_component_receipt(
            home,
            ComponentReceipt {
                schema_version: COMPONENT_RECEIPT_SCHEMA_VERSION,
                component: "swd".to_owned(),
                version: manifest.version.clone(),
                commit: manifest.commit.clone(),
                channel: manifest.channel.clone(),
                dev_override,
                installed_path: swd_path.display().to_string(),
                binary_sha256: swd_sha.clone(),
                service_unit: service_unit.to_owned(),
                installed_at: installed_at.clone(),
            },
        )?;
        if let Some((unit_path, unit_name)) = artifact_cache_unit_info(home, host_os)
            && unit_path.is_file()
        {
            write_component_receipt(
                home,
                ComponentReceipt {
                    schema_version: COMPONENT_RECEIPT_SCHEMA_VERSION,
                    component: "sw-artifact-cache".to_owned(),
                    version: manifest.version.clone(),
                    commit: manifest.commit.clone(),
                    channel: manifest.channel.clone(),
                    dev_override,
                    installed_path: swd_path.display().to_string(),
                    binary_sha256: swd_sha,
                    service_unit: unit_name.to_owned(),
                    installed_at,
                },
            )?;
        } else {
            remove_component_receipt(home, "sw-artifact-cache")?;
        }
    } else {
        remove_component_receipt(home, "swd")?;
        remove_component_receipt(home, "sw-artifact-cache")?;
    }
    Ok(())
}

/// Returns the artifact-cache unit file path and name for `host_os`.
pub fn artifact_cache_unit_info(home: &Path, host_os: &str) -> Option<(PathBuf, &'static str)> {
    match host_os {
        "linux" => Some((
            home.join(".config")
                .join("systemd")
                .join("user")
                .join(ARTIFACT_CACHE_SYSTEMD_UNIT),
            ARTIFACT_CACHE_SYSTEMD_UNIT,
        )),
        "darwin" => Some((
            home.join("Library")
                .join("LaunchAgents")
                .join(format!("{ARTIFACT_CACHE_LAUNCHD_LABEL}.plist")),
            ARTIFACT_CACHE_LAUNCHD_LABEL,
        )),
        _ => None,
    }
}

/// Returns the daemon service unit name for `host_os`.
pub fn daemon_service_unit(host_os: &str) -> &'static str {
    match host_os {
        "linux" => "swd.service",
        "darwin" => "dev.fairlycertain.somewhere.swd",
        _ => "",
    }
}

/// Normalizes a SHA-256 digest to `sha256:<lowercase-hex>`.
pub fn normalize_sha256_digest(s: &str) -> String {
    let trimmed = s.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with("sha256:") {
        trimmed
    } else {
        format!("sha256:{trimmed}")
    }
}

fn component_manifest_sha(plat: Option<&PlatformRelease>, name: &str, path: &Path) -> String {
    if let Some(comp) = plat.and_then(|p| p.components.get(name))
        && !comp.binary_sha256.is_empty()
    {
        return normalize_sha256_digest(&comp.binary_sha256);
    }
    file_sha256_and_size(path)
        .map(|(sha, _)| normalize_sha256_digest(&sha))
        .unwrap_or_default()
}

/// Orders component version states by severity.
pub fn version_state_rank(state: &str) -> i32 {
    match state {
        VERSION_STATE_ERROR => 4,
        VERSION_STATE_RESTART_PENDING => 3,
        VERSION_STATE_PATH_SHADOW => 2,
        VERSION_STATE_DEV_OVERRIDE => 1,
        _ => 0,
    }
}

fn set_state(row: &mut ComponentVersionRow, next: &str) {
    if version_state_rank(next) > version_state_rank(&row.state) {
        row.state = next.to_owned();
    }
}

fn format_age(installed_at: &str, now_ms: i64) -> String {
    let Ok(ts) = installed_at.trim().parse::<Timestamp>() else {
        return String::new();
    };
    let diff_secs = (now_ms.div_euclid(1000))
        .saturating_sub(ts.as_second())
        .max(0);
    if diff_secs < 60 {
        format!("{diff_secs}s")
    } else if diff_secs < 3600 {
        format!("{}m", diff_secs / 60)
    } else if diff_secs < 48 * 3600 {
        format!("{}h", diff_secs / 3600)
    } else {
        format!("{}d", diff_secs / (24 * 3600))
    }
}

/// Scans local component receipts, `current/release-manifest.json`, `dev-override.json`,
/// and `PATH` shadows under `home`.
pub fn scan_local_versions(home: &Path) -> CliResult<LocalVersionsReport> {
    let path_env = std::env::var("PATH").unwrap_or_default();
    scan_local_versions_with_options(home, &path_env, &crate::layout::RealClock)
}

/// Scans local component versions using explicit `path_env` and `clock`.
pub fn scan_local_versions_with_options(
    home: &Path,
    path_env: &str,
    clock: &dyn UpdaterClock,
) -> CliResult<LocalVersionsReport> {
    let root = install_root(home);
    let now_ms = clock.now_ms();
    let mut rows: BTreeMap<String, ComponentVersionRow> = BTreeMap::new();
    fn ensure<'a>(
        map: &'a mut BTreeMap<String, ComponentVersionRow>,
        comp: &str,
    ) -> &'a mut ComponentVersionRow {
        let key = comp.to_owned();
        map.entry(key.clone())
            .or_insert_with(|| ComponentVersionRow {
                host: String::new(),
                component: key,
                kind: "component".to_owned(),
                version: String::new(),
                commit: String::new(),
                channel: String::new(),
                state: VERSION_STATE_OK.to_owned(),
                dev_override: false,
                installed_path: String::new(),
                binary_sha256: String::new(),
                running_sha256: String::new(),
                shadow_path: String::new(),
                service_unit: String::new(),
                installed_at: String::new(),
                age: String::new(),
                return_channel: String::new(),
                detail: String::new(),
            })
    }

    let dev_override = match read_dev_override(home) {
        Ok(opt) => opt,
        Err(e) => {
            let r = ensure(&mut rows, "dev-override");
            r.installed_path = root.join(DEV_OVERRIDE_FILENAME).display().to_string();
            r.detail = format!("invalid dev-override.json: {e}");
            set_state(r, VERSION_STATE_ERROR);
            None
        }
    };
    let dev_active = dev_override.as_ref().is_some_and(|d| d.active);

    let current_manifest: Option<ReleaseManifest> =
        fs::canonicalize(&root).ok().and_then(|resolved_root| {
            let cur = fs::canonicalize(current_link(&resolved_root)).ok()?;
            let raw = read_bounded_regular_file(
                &resolved_root,
                &cur.join(MANIFEST_FILENAME),
                MAX_MANIFEST_BYTES,
            )
            .ok()??;
            parse_release_manifest(&raw).ok().map(|(m, _, _, _)| m)
        });

    let receipts_dir = component_receipts_dir(home);
    if let Err(e) = validate_no_symlink_ancestors(home, &receipts_dir) {
        let r = ensure(&mut rows, "components");
        r.installed_path = receipts_dir.display().to_string();
        r.detail = format!("unsafe components directory: {e}");
        set_state(r, VERSION_STATE_ERROR);
    } else if let Ok(entries) = fs::read_dir(&receipts_dir) {
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if !name.ends_with(".json") {
                continue;
            }
            let fallback = name.trim_end_matches(".json").to_owned();
            let path = entry.path();
            if path.is_dir() {
                continue;
            }
            let raw = match read_bounded_regular_file(home, &path, MAX_STATE_FILE_BYTES) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => continue,
                Err(e) => {
                    let r = ensure(&mut rows, &fallback);
                    r.installed_path = path.display().to_string();
                    r.detail = format!("unreadable receipt: {e}");
                    set_state(r, VERSION_STATE_ERROR);
                    continue;
                }
            };
            let rec: ComponentReceipt = match serde_json::from_slice(&raw) {
                Ok(r) => r,
                Err(e) => {
                    let r = ensure(&mut rows, &fallback);
                    r.installed_path = path.display().to_string();
                    r.detail = format!("invalid receipt JSON: {e}");
                    set_state(r, VERSION_STATE_ERROR);
                    continue;
                }
            };
            let comp = if rec.component.trim().is_empty() {
                fallback
            } else {
                rec.component.trim().to_owned()
            };
            if rec.schema_version != COMPONENT_RECEIPT_SCHEMA_VERSION {
                let r = ensure(&mut rows, &comp);
                r.installed_path = path.display().to_string();
                r.detail = format!("unsupported receipt schema_version {}", rec.schema_version);
                set_state(r, VERSION_STATE_ERROR);
                continue;
            }
            let r = ensure(&mut rows, &comp);
            r.version = rec.version;
            r.commit = rec.commit;
            r.channel = rec.channel;
            r.dev_override = rec.dev_override;
            r.installed_path = rec.installed_path;
            r.binary_sha256 = normalize_sha256_digest(&rec.binary_sha256);
            r.service_unit = rec.service_unit;
            r.installed_at = rec.installed_at.clone();
            r.age = format_age(&rec.installed_at, now_ms);
            if rec.dev_override {
                set_state(r, VERSION_STATE_DEV_OVERRIDE);
            }
        }
    }

    if let Some(manifest) = &current_manifest
        && !rows.contains_key("somewhere")
    {
        let plat_key = format!("{}-{}", version::go_os(), version::go_arch());
        let plat = manifest.platforms.get(&plat_key);
        let sw_name = if plat.is_some_and(|p| p.components.contains_key("sw")) {
            "sw"
        } else {
            "somewhere"
        };
        let installed_path = current_link(&root).join(&plat_key).join(sw_name);
        let sha = component_manifest_sha(plat, sw_name, &installed_path);
        let r = ensure(&mut rows, "somewhere");
        r.version = manifest.version.clone();
        r.commit = manifest.commit.clone();
        r.channel = manifest.channel.clone();
        r.installed_path = installed_path.display().to_string();
        r.binary_sha256 = sha;
        r.installed_at = manifest.build_date.clone();
        r.age = format_age(&manifest.build_date, now_ms);
        if manifest.channel == CHANNEL_LOCAL {
            r.dev_override = true;
            set_state(r, VERSION_STATE_DEV_OVERRIDE);
        }
    }

    if let Some(dev) = &dev_override
        && dev.active
    {
        for comp in ["somewhere", "swd"] {
            if comp == "swd" && !rows.contains_key("swd") {
                continue;
            }
            let r = ensure(&mut rows, comp);
            if r.version.is_empty() {
                r.version = dev.version.clone();
                r.commit = dev.commit.clone();
                r.channel = CHANNEL_LOCAL.to_owned();
                r.installed_at = dev.installed_at.clone();
            }
            r.dev_override = true;
            if r.return_channel.is_empty() {
                r.return_channel = dev.return_channel.clone();
            }
            if r.age.is_empty() {
                r.age = format_age(&dev.installed_at, now_ms);
            }
            set_state(r, VERSION_STATE_DEV_OVERRIDE);
        }
    }

    for name in ["sw", "somewhere", "swd"] {
        let expected = home.join(".local").join("bin").join(name);
        if !expected.exists() {
            continue;
        }
        if let Some(shadow) = find_path_shadow(path_env, name, &expected) {
            let key = if rows.contains_key(name) {
                name
            } else if name == "sw" && rows.contains_key("somewhere") {
                "somewhere"
            } else {
                name
            };
            let r = ensure(&mut rows, key);
            r.shadow_path = shadow;
            set_state(r, VERSION_STATE_PATH_SHADOW);
        }
    }

    Ok(LocalVersionsReport {
        rows: rows.into_values().collect(),
        dev_override_active: dev_active,
    })
}

fn find_path_shadow(path_env: &str, name: &str, expected: &Path) -> Option<String> {
    let expected_resolved = fs::canonicalize(expected).unwrap_or_else(|_| expected.to_path_buf());
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(name);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || !is_executable(&meta) {
            continue;
        }
        let cand_resolved = fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if cand_resolved == expected_resolved {
            return None;
        }
        return Some(candidate.display().to_string());
    }
    None
}

#[cfg(unix)]
fn is_executable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    meta.permissions().mode() & 0o111 != 0
}
