//! Optional Hydraulics v5 CLI bridge for `LocalAdbBackend`.
//!
//! Invokes the host `hydraulics` binary using safe `argv` arrays (zero shell interpolation),
//! explicit `--serial <grant.serial>`, bounded timeouts, `kill_on_drop(true)` (via the injected
//! `sw_compute::ProcessRunner`), and a 2 MiB output cap. When `hydraulics` is absent,
//! `LocalAdbBackend` continues serving standard `adb` tools and returns `ToolUnsupported` for
//! Hydraulics-only tools.

mod exec;
mod expect;
mod plan;
mod plan_controls;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::Value;
use sw_compute::{ProcessError, ProcessRequest, ProcessRunner};
use sw_kernel_types::EffectFuture;

use super::MobileSessionGrant;
use super::backend::ToolBackendError;
use super::policy_steps::parse_strict_json;

pub(super) use exec::{
    execute_act, execute_batch, execute_device_control, virtual_display_dry_run,
};
#[cfg(test)]
pub(super) use expect::ui_matches_expect;
#[cfg(test)]
pub(super) use plan::plan_act;
pub(super) use plan::{plan_ui_tree, plan_wait};
pub(super) use plan_controls::{
    extract_owned_lease_ids, plan_batch, plan_device_control, plan_display_destroy,
    plan_display_list, plan_virtual_display,
};

const MAX_HYDRAULICS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);
const SUBPROCESS_TIMEOUT_OVERHEAD: Duration = Duration::from_secs(5);
pub(super) const MIN_WAIT_TIMEOUT_MS: u64 = 1;
pub(super) const MAX_WAIT_TIMEOUT_MS: u64 = 30_000;
pub(super) const MIN_BATCH_TIMEOUT_MS: u64 = 1;
pub(super) const MAX_BATCH_TIMEOUT_MS: u64 = 60_000;
pub(super) const MIN_LONG_PRESS_MS: u64 = 100;
pub(super) const MAX_LONG_PRESS_MS: u64 = 5_000;
const MAX_ERROR_KIND_LEN: usize = 64;
pub(super) const MAX_CLIPBOARD_BYTES: usize = 16_384;
const MAX_VDISPLAY_OWNER_LEN: usize = 64;
pub(super) const MIN_VDISPLAY_DIM: u64 = 320;
pub(super) const MAX_VDISPLAY_DIM: u64 = 2_560;
pub(super) const MIN_VDISPLAY_DPI: u64 = 120;
pub(super) const MAX_VDISPLAY_DPI: u64 = 640;
pub(super) const MAX_VDISPLAY_TTL_MS: u64 = 3_600_000;
pub(super) const REVOKE_LIST_TIMEOUT: Duration = Duration::from_secs(2);
pub(super) const REVOKE_DESTROY_TIMEOUT: Duration = Duration::from_secs(4);
pub(super) const REVOKE_IN_FLIGHT_WAIT: Duration = Duration::from_secs(2);

/// Returns `true` only for exact structured lease-absence error codes emitted by Hydraulics
/// (`VDisplayError::LeaseNotFound`, `VDisplayError::DisplayExpired`, or `AgentRpcBridge` `not_found`).
/// Never matches message substrings (e.g. `"deadline expired before daemon connect"`).
pub(super) fn is_lease_absent_code(code: &str) -> bool {
    matches!(code, "lease_not_found" | "display_expired" | "not_found")
}

/// Managed v5 tools advertised when `hydraulics` is available on the host.
pub(super) const V5_TOOL_NAMES: &[&str] = &[
    "ui_tree",
    "act",
    "act_and_observe",
    "wait_for",
    "wait_idle",
    "wait_change",
    "device_control",
    "virtual_display",
    "run_batch",
];

/// Returns `true` when `tool` is handled by the optional Hydraulics v5 bridge.
pub(super) fn is_hydraulics_v5_tool(tool: &str) -> bool {
    V5_TOOL_NAMES.contains(&tool)
}

/// Async runner abstraction for invoking the optional `hydraulics` v5 CLI binary.
pub trait HydraulicsRunner: Send + Sync + 'static {
    /// Returns `true` when a usable `hydraulics` executable is available.
    fn is_available(&self) -> bool;

    /// Executes `hydraulics` with the given safe `argv` slice and timeout.
    fn run_hydraulics<'a>(
        &'a self,
        args: &'a [String],
        timeout: Duration,
    ) -> EffectFuture<'a, Result<sw_compute::RunOutput, String>>;
}

/// Resolves an executable `hydraulics` binary from `PATH` or `$HOME/.local/bin/hydraulics`.
pub(super) fn resolve_hydraulics_binary() -> Option<PathBuf> {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("hydraulics");
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let candidate = PathBuf::from(home)
            .join(".local")
            .join("bin")
            .join("hydraulics");
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
}

/// [`HydraulicsRunner`] used when no host [`ProcessRunner`] is configured.
pub(super) struct UnavailableHydraulicsRunner;

impl HydraulicsRunner for UnavailableHydraulicsRunner {
    fn is_available(&self) -> bool {
        false
    }

    fn run_hydraulics<'a>(
        &'a self,
        _args: &'a [String],
        _timeout: Duration,
    ) -> EffectFuture<'a, Result<sw_compute::RunOutput, String>> {
        Box::pin(async { Err("hydraulics binary is not installed".into()) })
    }
}

/// Real [`HydraulicsRunner`] invoking `hydraulics` via the injected [`ProcessRunner`]
/// (`kill_on_drop(true)`, process-group cleanup, bounded timeout, and 2 MiB output cap).
#[derive(Debug, Clone)]
pub struct ProcessHydraulicsRunner {
    runner: Arc<dyn ProcessRunner>,
    binary: Option<PathBuf>,
}

impl ProcessHydraulicsRunner {
    pub fn new(runner: Arc<dyn ProcessRunner>) -> Self {
        Self {
            runner,
            binary: resolve_hydraulics_binary(),
        }
    }

    pub fn with_path(runner: Arc<dyn ProcessRunner>, binary: PathBuf) -> Self {
        let bin = is_executable_file(&binary).then_some(binary);
        Self {
            runner,
            binary: bin,
        }
    }
}

impl HydraulicsRunner for ProcessHydraulicsRunner {
    fn is_available(&self) -> bool {
        self.binary.as_deref().is_some_and(is_executable_file)
    }

    fn run_hydraulics<'a>(
        &'a self,
        args: &'a [String],
        timeout: Duration,
    ) -> EffectFuture<'a, Result<sw_compute::RunOutput, String>> {
        Box::pin(async move {
            let Some(program) = self.binary.clone() else {
                return Err("hydraulics binary is not installed".into());
            };
            let signed_timeout =
                SignedDuration::try_from(timeout).unwrap_or_else(|_| SignedDuration::from_secs(30));
            let request = ProcessRequest {
                program,
                args: args.to_vec(),
                stdin: None,
                timeout: signed_timeout,
                output_cap: MAX_HYDRAULICS_OUTPUT_BYTES,
            };
            let out = self.runner.run(request).await.map_err(|err| match err {
                ProcessError::Timeout { .. } => {
                    format!(
                        "hydraulics command timed out after {}ms",
                        timeout.as_millis()
                    )
                }
                ProcessError::Spawn { program, message } => {
                    format!("failed spawning {program}: {message}")
                }
                ProcessError::Io { program, message } => {
                    format!("failed running {program}: {message}")
                }
            })?;
            Ok(sw_compute::RunOutput {
                status: out.status,
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: out.truncated > 0,
            })
        })
    }
}

/// Computes a unique, Hydraulics-valid (`[A-Za-z0-9._-]{1,64}`) owner string scoped to both
/// the session grant and the backend instance's `owner_nonce`, ignoring any untrusted caller
/// `owner`. Sequential sessions on the same `boot_id` never share the same display owner.
pub(super) fn session_display_owner(grant: &MobileSessionGrant, owner_nonce: &str) -> String {
    let raw = format!("swd:{}:{}:{}", grant.device_id, grant.boot_id, owner_nonce);
    let mut sanitized = String::with_capacity(raw.len());
    let mut replaced = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
            replaced = true;
        }
    }
    if sanitized.len() <= MAX_VDISPLAY_OWNER_LEN && !replaced {
        return sanitized;
    }
    let hash = fnv1a_64_hex(raw.as_bytes());
    let max_prefix = MAX_VDISPLAY_OWNER_LEN.saturating_sub(hash.len() + 1);
    let prefix = if sanitized.len() > max_prefix {
        &sanitized[..max_prefix]
    } else {
        sanitized.as_str()
    };
    format!("{prefix}-{hash}")
}

fn fnv1a_64_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// Calls `hydraulics` with `args`, parses `--json` stdout strictly, and preserves structured
/// Hydraulics v5 error codes (`SnapshotChanged`, `DisplayOwnerMismatch`, `BusyOwner`,
/// `IncompleteSnapshot`, etc.).
pub(super) async fn run_hydraulics_json(
    runner: &dyn HydraulicsRunner,
    action: &str,
    args: &[String],
    timeout: Duration,
) -> Result<Value, ToolBackendError> {
    let out = runner
        .run_hydraulics(args, timeout)
        .await
        .map_err(ToolBackendError::ExecutionFailed)?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    if !trimmed.is_empty()
        && let Ok(parsed) = parse_strict_json(trimmed)
        && let Some(obj) = parsed.as_object()
    {
        if obj.get("ok").and_then(Value::as_bool) == Some(false) {
            return Err(map_hydraulics_error_object(action, obj));
        }
        if out.succeeded() {
            return Ok(parsed);
        }
        return Err(map_hydraulics_error_object(action, obj));
    }
    if !out.succeeded() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = if stderr.trim().is_empty() {
            trimmed
        } else {
            stderr.trim()
        };
        return Err(ToolBackendError::ExecutionFailed(format!(
            "hydraulics {action} exited {}: {detail}",
            out.status
        )));
    }
    Err(ToolBackendError::ExecutionFailed(format!(
        "hydraulics {action} returned invalid or empty JSON"
    )))
}

fn sanitize_error_kind(raw: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= MAX_ERROR_KIND_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        raw.to_owned()
    } else {
        "ToolFailed".into()
    }
}

pub(super) fn map_hydraulics_error_object(
    action: &str,
    obj: &serde_json::Map<String, Value>,
) -> ToolBackendError {
    let code = obj
        .get("code")
        .or_else(|| obj.get("error_kind"))
        .and_then(Value::as_str)
        .unwrap_or("ToolFailed");
    let message = obj
        .get("error")
        .or_else(|| obj.get("message"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("hydraulics {action} failed ({code})"));
    let dispatched = obj.get("dispatched").and_then(Value::as_bool);
    match code {
        "HumanHoldActive" => {
            if dispatched == Some(false) {
                ToolBackendError::Structured {
                    kind: "HumanHoldActive".into(),
                    message,
                    dispatched,
                }
            } else {
                ToolBackendError::HumanHoldActive(message)
            }
        }
        "Unsupported" | "unsupported" => ToolBackendError::Structured {
            kind: "ToolUnsupported".into(),
            message,
            dispatched,
        },
        "invalid_config" | "invalid_request" => ToolBackendError::Structured {
            kind: "PolicyBlocked".into(),
            message,
            dispatched,
        },
        other => ToolBackendError::Structured {
            kind: sanitize_error_kind(other),
            message,
            dispatched,
        },
    }
}

pub(super) fn call_timeout(request: &Value) -> Duration {
    match request.get("timeout_ms").and_then(Value::as_u64) {
        Some(ms) => Duration::from_millis(ms.clamp(MIN_WAIT_TIMEOUT_MS, MAX_BATCH_TIMEOUT_MS))
            .saturating_add(SUBPROCESS_TIMEOUT_OVERHEAD),
        None => DEFAULT_CALL_TIMEOUT.saturating_add(SUBPROCESS_TIMEOUT_OVERHEAD),
    }
}
