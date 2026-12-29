//! Install root layout, state/override/receipt persistence, safe reads, staging, and clock.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_client_cli_core::error::{CliError, CliResult};
use sw_client_cli_core::fs::write_atomic;
use sw_client_core::{HostClock as _, SystemClock};

pub use crate::layout_stage::stage_and_commit_release;
use crate::manifest::{CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_LOCAL, CHANNEL_STABLE};

/// Product directory under `~/.local/share/`.
pub const PRODUCT_DIR: &str = "somewhere";
/// `staged.json` filename under install root.
pub const STAGED_FILENAME: &str = "staged.json";
/// `update-state.json` filename under install root.
pub const UPDATE_STATE_FILENAME: &str = "update-state.json";
/// `dev-override.json` filename under install root.
pub const DEV_OVERRIDE_FILENAME: &str = "dev-override.json";
/// `pending-privileged.json` filename under install root.
pub const PENDING_PRIVILEGED_FILENAME: &str = "pending-privileged.json";

/// Schema version for updater state JSON files.
pub const STATE_SCHEMA_VERSION: i32 = 1;
/// Maximum accepted state file size (64 KiB).
pub const MAX_STATE_FILE_BYTES: usize = 64 * 1024;
/// Maximum number of upgrade receipts kept in the ring buffer.
pub const MAX_UPGRADE_RECEIPTS: usize = 50;
/// Maximum upgrade receipts file size (1 MiB).
pub const MAX_UPGRADE_RECEIPTS_BYTES: usize = 1 << 20;

/// Updater state value when idle and healthy.
pub const STATE_CURRENT: &str = "current";
/// Updater state value when a release is staged.
pub const STATE_STAGED: &str = "staged";
/// Updater state value while waiting for pinned operations to drain.
pub const STATE_WAITING_FOR_DRAIN: &str = "waiting_for_drain";
/// Updater state value during activation.
pub const STATE_APPLYING: &str = "applying";
/// Updater state value after an automatic rollback.
pub const STATE_ROLLED_BACK: &str = "rolled_back";
/// Updater state value after an error.
pub const STATE_ERROR: &str = "error";

/// Hint for finalizing pending root-owned helpers.
pub const PRIVILEGED_FINALIZE_HINT: &str = "sudo somewhere update finalize-privileged";
/// Linux target path for `sw-machined`.
pub const LINUX_MACHINED_TARGET: &str = "/usr/local/sbin/sw-machined";

/// Clock abstraction delegating to `sw_client_core::SystemClock` in production.
pub trait UpdaterClock: Send + Sync + std::fmt::Debug {
    /// Current wall clock time in milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// Sleeps for `millis` milliseconds.
    fn sleep_ms(&self, millis: u64);
}

/// Production clock backed by `sw_client_core::SystemClock`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealClock;

impl UpdaterClock for RealClock {
    fn now_ms(&self) -> i64 {
        SystemClock.now_ms()
    }

    fn sleep_ms(&self, millis: u64) {
        SystemClock.sleep_ms(millis);
    }
}

/// Formats `clock`'s current time as RFC 3339 UTC (second precision).
pub fn now_rfc3339(clock: &dyn UpdaterClock) -> String {
    let secs = clock.now_ms().div_euclid(1000);
    Timestamp::from_second(secs)
        .map(|ts| ts.to_string())
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

/// Returns `<home>/.local/share/somewhere`.
pub fn install_root(home: &Path) -> PathBuf {
    home.join(".local").join("share").join(PRODUCT_DIR)
}

/// Returns `<root>/releases`.
pub fn releases_dir(root: &Path) -> PathBuf {
    root.join("releases")
}

/// Returns `<root>/current`.
pub fn current_link(root: &Path) -> PathBuf {
    root.join("current")
}

/// Returns `<root>/previous`.
pub fn previous_link(root: &Path) -> PathBuf {
    root.join("previous")
}

/// Returns `<home>/.local/bin/<name>`.
pub fn bin_path(home: &Path, name: &str) -> PathBuf {
    home.join(".local").join("bin").join(name)
}

/// Returns `<home>/.local/state/somewhere/upgrade-receipts.jsonl`.
pub fn upgrade_receipts_path(home: &Path) -> PathBuf {
    home.join(".local")
        .join("state")
        .join(PRODUCT_DIR)
        .join("upgrade-receipts.jsonl")
}

/// Returns `<home>/.local/state/somewhere/upgrade-evidence.jsonl`.
pub fn upgrade_evidence_path(home: &Path) -> PathBuf {
    home.join(".local")
        .join("state")
        .join(PRODUCT_DIR)
        .join("upgrade-evidence.jsonl")
}

/// `dev-override.json` lease written when activating a local dev build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevOverride {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// True while the dev override lease is active.
    pub active: bool,
    /// Installed dev version string.
    pub version: String,
    /// Git commit SHA.
    pub commit: String,
    /// True if built from a dirty working tree.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dirty: bool,
    /// Optional manifest digest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_digest: String,
    /// RFC 3339 installation timestamp.
    pub installed_at: String,
    /// Channel to return to on `sw dev reset`.
    pub return_channel: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// `staged.json` record of a verified release committed under `releases/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedRelease {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// Staged version.
    pub version: String,
    /// Release channel.
    pub channel: String,
    /// Directory path under `releases/`.
    pub path: String,
    /// Canonical `sha256:<hex>` manifest digest.
    pub manifest_digest: String,
    /// Optional return channel for local builds.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub return_channel: String,
    /// RFC 3339 staging timestamp.
    pub staged_at: String,
}

/// `update-state.json` record of the host updater's latest state and anti-rollback floors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateState {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// State name (`current`, `staged`, `waiting_for_drain`, `applying`, `rolled_back`, `error`).
    pub state: String,
    /// Available or active version string.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub available_version: String,
    /// Manifest digest.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_digest: String,
    /// Operation IDs pinning the previous daemon generation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_operations: Vec<String>,
    /// Monotonic per-channel release epoch floor (Unix seconds).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub min_release_epoch: BTreeMap<String, i64>,
    /// Optional error detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<UpdateStateError>,
    /// RFC 3339 update timestamp.
    pub updated_at: String,
}

/// Reason and message recorded in `update-state.json` on error or rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStateError {
    /// Stable `SW_*` reason code.
    pub reason: String,
    /// Human-readable message.
    pub message: String,
}

/// `pending-privileged.json` listing root-owned helpers needing installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPrivileged {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// Release version.
    pub version: String,
    /// Current release directory path.
    pub release_dir: String,
    /// Canonical manifest digest.
    pub manifest_digest: String,
    /// Helpers differing from their installed copies.
    pub components: Vec<PendingPrivilegedComponent>,
}

/// One pending root-owned helper update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPrivilegedComponent {
    /// Component name (e.g. `sw-machined`).
    pub name: String,
    /// Path inside the release directory.
    pub staged_path: String,
    /// Installed target path (e.g. `/usr/local/sbin/sw-machined`).
    pub target: String,
    /// Lowercase hex SHA-256 of the staged binary.
    pub staged_sha256: String,
    /// Lowercase hex SHA-256 of the currently installed binary.
    pub installed_sha256: String,
}

/// Schema v1 NDJSON receipt appended on activation or automatic rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeReceipt {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// Receipt identifier (`rcpt_<hex>`).
    pub id: String,
    /// RFC 3339 timestamp.
    pub timestamp: String,
    /// Host OS (`linux`, `darwin`).
    pub host_os: String,
    /// Host arch (`amd64`, `arm64`).
    pub host_arch: String,
    /// Previous version string.
    pub from_version: String,
    /// Target version string.
    pub to_version: String,
    /// Previous manifest digest.
    pub from_digest: String,
    /// Target manifest digest.
    pub to_digest: String,
    /// Release channel.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub channel: String,
    /// Transaction duration in ms.
    pub duration_ms: i64,
    /// Health gate duration in ms.
    pub health_gate_ms: i64,
    /// True if automatically rolled back.
    pub rolled_back: bool,
    /// Outcome code (`ok` or `SW_*`).
    pub reason: String,
    /// Optional detail message.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// Whether rollback succeeded when `rolled_back` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_ok: Option<bool>,
}

/// Schema v1 NDJSON evidence packet for pinned blocks or automatic rollbacks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeEvidence {
    /// Schema version (`1`).
    pub schema_version: i32,
    /// Event kind (`host.upgrade.rolled_back`, `host.upgrade.blocked_pinned`).
    pub kind: String,
    /// RFC 3339 timestamp.
    pub timestamp: String,
    /// Host OS.
    pub host_os: String,
    /// Host arch.
    pub host_arch: String,
    /// Previous version.
    pub from_version: String,
    /// Target version.
    pub to_version: String,
    /// Target manifest digest.
    pub manifest_digest: String,
    /// Stable reason code.
    pub reason_code: String,
    /// Short summary.
    pub summary: String,
    /// Detailed error text.
    pub detail: String,
    /// Rollback target path.
    pub rollback_target: String,
    /// Whether rollback succeeded.
    pub rollback_ok: bool,
    /// Operation IDs pinning the daemon generation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_operations: Vec<String>,
}

/// Normalizes a configured channel into a valid return channel (`stable`, `beta`, or `canary`).
pub fn normalize_return_channel(ch: &str) -> &'static str {
    match ch.trim() {
        CHANNEL_BETA => CHANNEL_BETA,
        CHANNEL_CANARY | CHANNEL_LOCAL => CHANNEL_CANARY,
        _ => CHANNEL_STABLE,
    }
}

/// Returns true for valid return channels (`stable`, `beta`, `canary`).
pub fn is_valid_return_channel(ch: &str) -> bool {
    matches!(ch, CHANNEL_STABLE | CHANNEL_BETA | CHANNEL_CANARY)
}

/// Walks every path segment strictly below `home` down to `target` and rejects symlinks.
pub fn validate_no_symlink_ancestors(home: &Path, target: &Path) -> CliResult<()> {
    let rel = target.strip_prefix(home).map_err(|_| {
        CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            format!(
                "managed path {} escapes root {}",
                target.display(),
                home.display()
            ),
        )
    })?;
    let mut cur = home.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(CliError::new(
                        "SW_UPDATE_STATE_UNREADABLE",
                        format!("refusing symlink {}", cur.display()),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(CliError::new(
                    "SW_UPDATE_STATE_UNREADABLE",
                    format!("cannot inspect {}", cur.display()),
                )
                .with_cause(e));
            }
        }
    }
    Ok(())
}

/// Reads a bounded regular file under `home` refusing symlink ancestors and `O_NOFOLLOW`.
/// Returns `Ok(None)` when the file does not exist.
pub fn read_bounded_regular_file(
    home: &Path,
    path: &Path,
    max_bytes: usize,
) -> CliResult<Option<Vec<u8>>> {
    validate_no_symlink_ancestors(home, path)?;
    read_regular_nofollow_opt(path, max_bytes)
}

/// Reads a regular file via `O_NOFOLLOW` up to `max_bytes`, returning `Ok(None)` if absent.
#[cfg(unix)]
pub fn read_regular_nofollow_opt(path: &Path, max_bytes: usize) -> CliResult<Option<Vec<u8>>> {
    let flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(rustix::fs::CWD, path, flags, rustix::fs::Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(CliError::new(
                "SW_UPDATE_STATE_UNREADABLE",
                format!(
                    "cannot open {}: {}",
                    path.display(),
                    io::Error::from_raw_os_error(e.raw_os_error())
                ),
            ));
        }
    };
    let file = File::from(fd);
    let meta = file.metadata().map_err(|e| {
        CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            format!("cannot stat {}", path.display()),
        )
        .with_cause(e)
    })?;
    if !meta.is_file() {
        return Err(CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            format!("refusing non-regular file {}", path.display()),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            format!("file {} exceeds {max_bytes} bytes", path.display()),
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            CliError::new(
                "SW_UPDATE_STATE_UNREADABLE",
                format!("cannot read {}", path.display()),
            )
            .with_cause(e)
        })?;
    if buf.len() > max_bytes {
        return Err(CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            format!("file {} exceeds {max_bytes} bytes", path.display()),
        ));
    }
    Ok(Some(buf))
}

/// Writes `value` as pretty JSON with trailing newline atomically (`0644`, parent `0755`).
pub fn write_json_file<T: Serialize>(path: &Path, value: &T) -> CliResult<()> {
    let mut data = serde_json::to_vec_pretty(value).map_err(|e| {
        CliError::new(
            "SW_UPDATE_INSTALL_FAILED",
            format!("cannot encode {}", path.display()),
        )
        .with_cause(e)
    })?;
    data.push(b'\n');
    write_atomic(path, &data, 0o644, 0o755)
}

/// Reads and strictly validates `dev-override.json` under `home`.
pub fn read_dev_override(home: &Path) -> CliResult<Option<DevOverride>> {
    let path = install_root(home).join(DEV_OVERRIDE_FILENAME);
    let Some(raw) = read_bounded_regular_file(home, &path, MAX_STATE_FILE_BYTES)? else {
        return Ok(None);
    };
    let lease: DevOverride = serde_json::from_slice(&raw).map_err(|e| {
        CliError::new("SW_UPDATE_STATE_UNREADABLE", "invalid dev-override.json").with_cause(e)
    })?;
    if lease.schema_version != STATE_SCHEMA_VERSION {
        return Err(CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            format!(
                "dev-override.json has unsupported schema_version {}",
                lease.schema_version
            ),
        ));
    }
    if lease.active {
        if lease.version.trim().is_empty() || lease.commit.trim().is_empty() {
            return Err(CliError::new(
                "SW_UPDATE_STATE_UNREADABLE",
                "dev-override.json active lease missing version or commit",
            ));
        }
        if !is_valid_return_channel(&lease.return_channel) {
            return Err(CliError::new(
                "SW_UPDATE_STATE_UNREADABLE",
                format!(
                    "dev-override.json active lease has invalid return_channel {:?}",
                    lease.return_channel
                ),
            ));
        }
    }
    Ok(Some(lease))
}

/// Writes `dev-override.json` atomically.
pub fn write_dev_override(home: &Path, lease: &DevOverride) -> CliResult<()> {
    let path = install_root(home).join(DEV_OVERRIDE_FILENAME);
    validate_no_symlink_ancestors(home, &path)?;
    write_json_file(&path, lease)
}

/// Removes `dev-override.json` if present, returning whether it existed.
pub fn clear_dev_override(home: &Path) -> CliResult<bool> {
    let path = install_root(home).join(DEV_OVERRIDE_FILENAME);
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(
            CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot clear dev-override.json")
                .with_cause(e),
        ),
    }
}

/// Reads `staged.json` if present.
pub fn read_staged(home: &Path) -> CliResult<Option<StagedRelease>> {
    let path = install_root(home).join(STAGED_FILENAME);
    let Some(raw) = read_bounded_regular_file(home, &path, MAX_STATE_FILE_BYTES)? else {
        return Ok(None);
    };
    let staged: StagedRelease = serde_json::from_slice(&raw).map_err(|e| {
        CliError::new("SW_UPDATE_STATE_UNREADABLE", "invalid staged.json").with_cause(e)
    })?;
    Ok(Some(staged))
}

/// Writes `staged.json`.
pub fn write_staged(home: &Path, staged: &StagedRelease) -> CliResult<()> {
    let path = install_root(home).join(STAGED_FILENAME);
    validate_no_symlink_ancestors(home, &path)?;
    write_json_file(&path, staged)
}

/// Reads `update-state.json` strictly.
pub fn read_update_state(home: &Path) -> CliResult<Option<UpdateState>> {
    let path = install_root(home).join(UPDATE_STATE_FILENAME);
    let Some(raw) = read_bounded_regular_file(home, &path, MAX_STATE_FILE_BYTES)? else {
        return Ok(None);
    };
    let state: UpdateState = serde_json::from_slice(&raw).map_err(|e| {
        CliError::new(
            "SW_UPDATE_STATE_UNREADABLE",
            "cannot parse update-state.json",
        )
        .with_cause(e)
    })?;
    Ok(Some(state))
}

/// Writes `update-state.json` atomically.
pub fn write_update_state(home: &Path, state: &UpdateState) -> CliResult<()> {
    let path = install_root(home).join(UPDATE_STATE_FILENAME);
    validate_no_symlink_ancestors(home, &path)?;
    write_json_file(&path, state)
}

/// Appends one schema v1 receipt line to `upgrade-receipts.jsonl` (ring buffer of 50 entries).
pub fn append_upgrade_receipt(home: &Path, mut receipt: UpgradeReceipt) -> CliResult<()> {
    if receipt.schema_version == 0 {
        receipt.schema_version = 1;
    }
    if receipt.id.is_empty() {
        receipt.id = format!(
            "rcpt_{:016x}",
            receipt.timestamp.len() as u64 ^ receipt.duration_ms.unsigned_abs()
        );
    }
    receipt.duration_ms = receipt.duration_ms.max(0);
    receipt.health_gate_ms = receipt.health_gate_ms.max(0);
    let line = serde_json::to_string(&receipt).map_err(|e| {
        CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot encode upgrade receipt").with_cause(e)
    })?;
    let path = upgrade_receipts_path(home);
    validate_no_symlink_ancestors(home, &path)?;
    let mut lines: Vec<String> =
        match read_bounded_regular_file(home, &path, MAX_UPGRADE_RECEIPTS_BYTES)? {
            Some(raw) => String::from_utf8_lossy(&raw)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect(),
            None => Vec::new(),
        };
    lines.push(line);
    if lines.len() > MAX_UPGRADE_RECEIPTS {
        let drop_n = lines.len() - MAX_UPGRADE_RECEIPTS;
        lines.drain(..drop_n);
    }
    let mut total: usize = lines.iter().map(|l| l.len() + 1).sum();
    while lines.len() > 1 && total > MAX_UPGRADE_RECEIPTS_BYTES {
        total = total.saturating_sub(lines[0].len() + 1);
        lines.remove(0);
    }
    let content = format!("{}\n", lines.join("\n"));
    write_atomic(&path, content.as_bytes(), 0o600, 0o700)
}

/// Appends one NDJSON evidence line to `upgrade-evidence.jsonl`.
pub fn append_upgrade_evidence(home: &Path, mut packet: UpgradeEvidence) -> CliResult<()> {
    if packet.schema_version == 0 {
        packet.schema_version = 1;
    }
    let line = serde_json::to_string(&packet).map_err(|e| {
        CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot encode upgrade evidence").with_cause(e)
    })?;
    let path = upgrade_evidence_path(home);
    let mut buf = match fs::read(&path) {
        Ok(existing) => existing,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(
                CliError::new("SW_UPDATE_INSTALL_FAILED", "cannot read upgrade evidence")
                    .with_cause(e),
            );
        }
    };
    if !buf.is_empty() && !buf.ends_with(b"\n") {
        buf.push(b'\n');
    }
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    write_atomic(&path, &buf, 0o600, 0o700)
}
