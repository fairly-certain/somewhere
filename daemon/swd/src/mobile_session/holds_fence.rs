//! Optional, zero-dependency, safe-Rust reader for Cradle's `holds.json` human hold fence.
//!
//! Resolution precedence matches `cradle/pkg/providers/holds.blood`:
//! `CRADLE_HOLDS_PATH` > `$XDG_RUNTIME_DIR/cradle/holds.json` > `$HOME/.cache/cradle/holds.json`.
//!
//! When the file is absent (`NotFound`), checks return `Ok(None)` immediately so `swd` stands
//! alone with zero overhead. If the file exists, symlinks, non-regular files, oversized files
//! (`> 256 KiB`), empty/whitespace-only files, and corrupt or unreadable JSON all fail closed
//! with `Err(...)`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use serde_json::{Value, json};
use sw_compute::{Clock, SystemClock};

use super::MobileSessionGrant;
use super::policy::has_ascii_ctl_byte;
use super::policy_steps::parse_strict_json;

/// Maximum `holds.json` payload accepted before failing closed (256 KiB).
pub(super) const MAX_HOLDS_FILE_BYTES: usize = 256 * 1024;
const MAX_HOLD_REASON_BYTES: usize = 256;

/// Source used by [`super::LocalAdbBackend`] to locate Cradle's optional `holds.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) enum HoldsSource {
    /// Resolve from `CRADLE_HOLDS_PATH`, `XDG_RUNTIME_DIR`, or `HOME` at check time.
    #[default]
    Env,
    /// Check an explicit file path (used by tests to stay isolated from host state).
    Path(PathBuf),
    /// Disable `holds.json` checks completely.
    Disabled,
}

/// Active human hold record matching a session's device ID or serial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHold {
    pub target_id: String,
    pub serial: String,
    pub owner: String,
    pub reason: String,
    pub expires_ms: u64,
    pub generation: u64,
}

impl ActiveHold {
    pub(super) fn to_json(&self) -> Value {
        json!({
            "target_id": self.target_id,
            "serial": self.serial,
            "owner": self.owner,
            "reason": self.reason,
            "expires_ms": self.expires_ms,
            "generation": self.generation,
        })
    }

    pub(super) fn human_message(&self) -> String {
        if self.reason.is_empty() {
            format!(
                "human hold active on '{}' until {} (owner '{}')",
                self.target_id, self.expires_ms, self.owner
            )
        } else {
            format!(
                "human hold active on '{}' until {} (owner '{}'): {}",
                self.target_id, self.expires_ms, self.owner, self.reason
            )
        }
    }
}

/// Returns current wall-clock Unix time in milliseconds using `sw_compute::SystemClock`.
pub(super) fn system_wall_ms() -> u64 {
    u64::try_from(SystemClock.now().as_millisecond()).unwrap_or(0)
}

/// Resolves Cradle's optional `holds.json` path from environment variables.
pub(super) fn resolve_holds_path() -> Option<PathBuf> {
    if let Some(raw) = non_empty_abs_env("CRADLE_HOLDS_PATH") {
        return Some(PathBuf::from(raw));
    }
    if let Some(xdg) = non_empty_abs_env("XDG_RUNTIME_DIR") {
        return Some(PathBuf::from(xdg).join("cradle").join("holds.json"));
    }
    if let Some(home) = non_empty_abs_env("HOME") {
        return Some(
            PathBuf::from(home)
                .join(".cache")
                .join("cradle")
                .join("holds.json"),
        );
    }
    None
}

fn non_empty_abs_env(key: &str) -> Option<String> {
    let val = std::env::var(key).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || has_ascii_ctl_byte(trimmed) {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Checks `source` for an active human hold matching `grant.device_id` or `grant.serial`.
pub(super) fn check_active_hold(
    source: &HoldsSource,
    grant: &MobileSessionGrant,
    now_ms: u64,
) -> Result<Option<ActiveHold>, String> {
    let path = match source {
        HoldsSource::Disabled => return Ok(None),
        HoldsSource::Path(p) => p.clone(),
        HoldsSource::Env => match resolve_holds_path() {
            Some(p) => p,
            None => return Ok(None),
        },
    };
    check_active_hold_at(&path, &grant.device_id, &grant.serial, now_ms)
}

/// Checks `path` for an active human hold matching `device_id` or non-empty `serial`.
pub(super) fn check_active_hold_at(
    path: &Path,
    device_id: &str,
    serial: &str,
    now_ms: u64,
) -> Result<Option<ActiveHold>, String> {
    let raw = match read_holds_file_strict(path)? {
        Some(text) => text,
        None => return Ok(None),
    };
    let parsed = parse_strict_json(&raw)
        .map_err(|e| format!("corrupt holds file '{}': {e}", path.display()))?;
    let root = parsed.as_object().ok_or_else(|| {
        format!(
            "corrupt holds file '{}': root must be a JSON object",
            path.display()
        )
    })?;
    let Some(holds_val) = root.get("holds") else {
        return Ok(None);
    };
    let holds = holds_val.as_array().ok_or_else(|| {
        format!(
            "corrupt holds file '{}': 'holds' must be an array",
            path.display()
        )
    })?;
    for (idx, entry) in holds.iter().enumerate() {
        let obj = entry.as_object().ok_or_else(|| {
            format!(
                "corrupt holds file '{}': holds[{idx}] must be an object",
                path.display()
            )
        })?;
        let target_id = req_clean_string(obj, "target_id", path, idx)?;
        let rec_serial = opt_clean_string(obj, "serial", path, idx)?;
        let owner = opt_clean_string(obj, "owner", path, idx)?;
        let reason = opt_clean_string(obj, "reason", path, idx)?;
        if reason.len() > MAX_HOLD_REASON_BYTES {
            return Err(format!(
                "corrupt holds file '{}': holds[{idx}].reason exceeds {MAX_HOLD_REASON_BYTES} bytes",
                path.display()
            ));
        }
        let pid = opt_u32(obj, "pid", path, idx)?;
        let expires_ms = opt_u64(obj, "expires_ms", path, idx)?;
        let generation = match obj.get("generation") {
            None => 1,
            Some(_) => opt_u64(obj, "generation", path, idx)?,
        };

        let target_matches = target_id == device_id || (!serial.is_empty() && rec_serial == serial);
        if !target_matches {
            continue;
        }
        if expires_ms > 0 && expires_ms <= now_ms {
            continue;
        }
        if pid > 0 && !is_pid_alive(pid) {
            continue;
        }
        return Ok(Some(ActiveHold {
            target_id,
            serial: rec_serial,
            owner,
            reason,
            expires_ms,
            generation,
        }));
    }
    Ok(None)
}

fn read_holds_file_strict(path: &Path) -> Result<Option<String>, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "failed inspecting holds file '{}': {e}",
                path.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "holds file '{}' must be a regular file (not a symlink or special file)",
            path.display()
        ));
    }
    if meta.len() > MAX_HOLDS_FILE_BYTES as u64 {
        return Err(format!(
            "holds file '{}' exceeds maximum size ({MAX_HOLDS_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("failed opening holds file '{}': {e}", path.display()))?;
    let file = File::from(fd);
    let opened_meta = file
        .metadata()
        .map_err(|e| format!("failed statting holds file '{}': {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "holds file '{}' must be a regular file",
            path.display()
        ));
    }
    if opened_meta.len() > MAX_HOLDS_FILE_BYTES as u64 {
        return Err(format!(
            "holds file '{}' exceeds maximum size ({MAX_HOLDS_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take((MAX_HOLDS_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading holds file '{}': {e}", path.display()))?;
    if buf.len() > MAX_HOLDS_FILE_BYTES {
        return Err(format!(
            "holds file '{}' exceeds maximum size ({MAX_HOLDS_FILE_BYTES} bytes)",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("corrupt holds file '{}': invalid UTF-8", path.display()))?;
    if text.trim().is_empty() {
        return Err(format!(
            "corrupt holds file '{}': file is empty or whitespace-only",
            path.display()
        ));
    }
    Ok(Some(text))
}

fn req_clean_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    path: &Path,
    idx: usize,
) -> Result<String, String> {
    let val = obj.get(key).and_then(Value::as_str).ok_or_else(|| {
        format!(
            "corrupt holds file '{}': holds[{idx}].{key} must be a non-empty string",
            path.display()
        )
    })?;
    if val.is_empty() || has_ascii_ctl_byte(val) {
        return Err(format!(
            "corrupt holds file '{}': holds[{idx}].{key} must be non-empty without control bytes",
            path.display()
        ));
    }
    Ok(val.to_owned())
}

fn opt_clean_string(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    path: &Path,
    idx: usize,
) -> Result<String, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => {
            if has_ascii_ctl_byte(s) {
                return Err(format!(
                    "corrupt holds file '{}': holds[{idx}].{key} contains control bytes",
                    path.display()
                ));
            }
            Ok(s.clone())
        }
        Some(_) => Err(format!(
            "corrupt holds file '{}': holds[{idx}].{key} must be a string",
            path.display()
        )),
    }
}

fn opt_u64(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    path: &Path,
    idx: usize,
) -> Result<u64, String> {
    match obj.get(key) {
        None => Ok(0),
        Some(v) => v.as_u64().ok_or_else(|| {
            format!(
                "corrupt holds file '{}': holds[{idx}].{key} must be a non-negative integer",
                path.display()
            )
        }),
    }
}

fn opt_u32(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    path: &Path,
    idx: usize,
) -> Result<u32, String> {
    let v = opt_u64(obj, key, path, idx)?;
    u32::try_from(v).map_err(|_| {
        format!(
            "corrupt holds file '{}': holds[{idx}].{key} out of u32 range",
            path.display()
        )
    })
}

/// Checks whether `pid` is alive without unsafe code.
/// On Linux, inspects `/proc/{pid}/stat` and treats missing entries as dead and zombie (`Z`) /
/// dead (`X`) states as dead (matching `guest/sw-emu-bridge/src/fence.rs`), falling back to
/// `rustix::process::test_kill_process` on unreadable `/proc` entries.
#[cfg(target_os = "linux")]
fn is_pid_alive(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Ok(stat) => {
            let Some((_, rest)) = stat.rsplit_once(')') else {
                return pid_alive_via_signal(pid);
            };
            !matches!(rest.split_whitespace().next(), Some("Z" | "X"))
        }
        Err(_) => pid_alive_via_signal(pid),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_pid_alive(pid: u32) -> bool {
    pid_alive_via_signal(pid)
}

#[cfg(unix)]
fn pid_alive_via_signal(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    let Some(p) = rustix::process::Pid::from_raw(raw) else {
        return false;
    };
    match rustix::process::test_kill_process(p) {
        Ok(()) | Err(rustix::io::Errno::PERM) => true,
        Err(rustix::io::Errno::SRCH) => false,
        Err(_) => true,
    }
}

#[cfg(not(unix))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}
