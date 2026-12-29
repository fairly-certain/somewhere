//! Optional Hydraulics v5 CLI bridge for `LocalAdbBackend`.
//!
//! Invokes the host `hydraulics` binary using safe `argv` arrays (zero shell interpolation),
//! explicit `--serial <grant.serial>`, bounded timeouts, `kill_on_drop(true)` (via
//! `crate::process::Runner`), and a 2 MiB output cap. When `hydraulics` is absent,
//! `LocalAdbBackend` continues serving standard `adb` tools and returns `ToolUnsupported` for
//! Hydraulics-only tools.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::{ProcessError, ProcessRequest, ProcessRunner};
use sw_kernel_types::EffectFuture;

use super::MobileSessionGrant;
use super::backend::{DispatchTracker, ToolBackendError};
use super::backend_plan::{is_dry_run, is_safe_shell_arg, opt_str};
use super::policy::{has_ascii_ctl_byte, is_valid_android_package};
use super::policy_steps::parse_strict_json;

const MAX_HYDRAULICS_OUTPUT_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);
const SUBPROCESS_TIMEOUT_OVERHEAD: Duration = Duration::from_secs(5);
const MIN_WAIT_TIMEOUT_MS: u64 = 1;
const MAX_WAIT_TIMEOUT_MS: u64 = 30_000;
const MIN_BATCH_TIMEOUT_MS: u64 = 1;
const MAX_BATCH_TIMEOUT_MS: u64 = 60_000;
const MIN_LONG_PRESS_MS: u64 = 100;
const MAX_LONG_PRESS_MS: u64 = 5_000;
const MAX_ERROR_KIND_LEN: usize = 64;
const MAX_CLIPBOARD_BYTES: usize = 16_384;
const MAX_VDISPLAY_OWNER_LEN: usize = 64;
const MIN_VDISPLAY_DIM: u64 = 320;
const MAX_VDISPLAY_DIM: u64 = 2_560;
const MIN_VDISPLAY_DPI: u64 = 120;
const MAX_VDISPLAY_DPI: u64 = 640;
const MAX_VDISPLAY_TTL_MS: u64 = 3_600_000;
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

/// Real [`HydraulicsRunner`] invoking `hydraulics` via `crate::process::Runner`
/// (`kill_on_drop(true)`, process-group cleanup, bounded timeout, and 2 MiB output cap).
#[derive(Debug, Clone)]
pub struct ProcessHydraulicsRunner {
    binary: Option<PathBuf>,
}

impl Default for ProcessHydraulicsRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessHydraulicsRunner {
    pub fn new() -> Self {
        Self {
            binary: resolve_hydraulics_binary(),
        }
    }

    pub fn with_path(binary: PathBuf) -> Self {
        let bin = is_executable_file(&binary).then_some(binary);
        Self { binary: bin }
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
            let out = crate::process::Runner
                .run(request)
                .await
                .map_err(|err| match err {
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

fn map_hydraulics_error_object(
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

fn extract_display_id(request: &Value) -> Result<u64, ToolBackendError> {
    match request.get("display_id").filter(|v| !v.is_null()) {
        None => Ok(0),
        Some(val) => val.as_u64().ok_or_else(|| {
            ToolBackendError::PolicyBlocked("'display_id' must be a non-negative integer".into())
        }),
    }
}

fn push_display_id(args: &mut Vec<String>, request: &Value) -> Result<u64, ToolBackendError> {
    let id = extract_display_id(request)?;
    if id > 0 {
        args.push("--display-id".into());
        args.push(id.to_string());
    }
    Ok(id)
}

fn push_display_id_and_owner(
    args: &mut Vec<String>,
    request: &Value,
    owner: &str,
) -> Result<u64, ToolBackendError> {
    let id = push_display_id(args, request)?;
    if id > 0 {
        args.push("--owner".into());
        args.push(owner.to_owned());
    }
    Ok(id)
}

fn push_selector_args(args: &mut Vec<String>, request: &Value) -> Result<bool, ToolBackendError> {
    let mut has_sel = false;
    let ref_str = opt_str(request, "ref")?.or(opt_str(request, "node")?);
    if let Some(r) = ref_str {
        if !is_valid_ui_ref(&r) {
            return Err(ToolBackendError::PolicyBlocked(format!(
                "invalid UI ref '{r}' (expected @eN)"
            )));
        }
        args.push("--ref".into());
        args.push(r);
        has_sel = true;
    }
    if let Some(sid) = opt_str(request, "snapshot_id")? {
        if has_ascii_ctl_byte(&sid) {
            return Err(ToolBackendError::PolicyBlocked(
                "invalid 'snapshot_id'".into(),
            ));
        }
        args.push("--snapshot-id".into());
        args.push(sid);
    }
    // Support nested `selector: { ... }` as well as flat fields.
    let sel_obj = request.get("selector").and_then(Value::as_object);
    let get_sel_str = |keys: &[&str]| -> Result<Option<String>, ToolBackendError> {
        for &k in keys {
            if let Some(v) = opt_str(request, k)? {
                return Ok(Some(v));
            }
            if let Some(so) = sel_obj
                && let Some(val) = so.get(k)
            {
                match val {
                    Value::Null => {}
                    Value::String(s) if s.is_empty() => {}
                    Value::String(s) => return Ok(Some(s.clone())),
                    _ => {
                        return Err(ToolBackendError::PolicyBlocked(format!(
                            "selector '{k}' must be a string"
                        )));
                    }
                }
            }
        }
        Ok(None)
    };
    if let Some(r) = get_sel_str(&["ref"])?
        && !args.iter().any(|a| a == "--ref")
    {
        if !is_valid_ui_ref(&r) {
            return Err(ToolBackendError::PolicyBlocked(format!(
                "invalid UI ref '{r}' (expected @eN)"
            )));
        }
        args.push("--ref".into());
        args.push(r);
        has_sel = true;
    }
    if let Some(sid) = get_sel_str(&["snapshot_id"])?
        && !args.iter().any(|a| a == "--snapshot-id")
    {
        if has_ascii_ctl_byte(&sid) {
            return Err(ToolBackendError::PolicyBlocked(
                "invalid 'snapshot_id'".into(),
            ));
        }
        args.push("--snapshot-id".into());
        args.push(sid);
    }
    for (flag, keys) in [
        ("--text", &["text"][..]),
        ("--text-contains", &["text_contains"][..]),
        ("--id", &["id", "resource_id"][..]),
        ("--desc", &["desc", "content_desc"][..]),
        ("--class", &["class", "class_name"][..]),
    ] {
        if let Some(val) = get_sel_str(keys)? {
            if has_ascii_ctl_byte(&val) {
                return Err(ToolBackendError::PolicyBlocked(format!(
                    "selector {flag} must not contain control bytes"
                )));
            }
            args.push(flag.into());
            args.push(val);
            has_sel = true;
        }
    }
    if let Some(idx_val) = request
        .get("index")
        .or_else(|| sel_obj.and_then(|s| s.get("index")))
        .filter(|v| !v.is_null())
    {
        let idx = idx_val
            .as_u64()
            .ok_or_else(|| ToolBackendError::PolicyBlocked("'index' must be integer".into()))?;
        args.push("--index".into());
        args.push(idx.to_string());
    }
    for (flag, key) in [("--clickable", "clickable"), ("--enabled", "enabled")] {
        let enabled = request
            .get(key)
            .or_else(|| sel_obj.and_then(|s| s.get(key)))
            .and_then(Value::as_bool);
        if enabled == Some(true) {
            args.push(flag.into());
            has_sel = true;
        }
    }
    Ok(has_sel)
}

fn is_valid_ui_ref(s: &str) -> bool {
    let Some(digits) = s.strip_prefix("@e") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_ui_tag(tag: &str) -> bool {
    tag.len() == 16
        && tag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn push_if_tag(args: &mut Vec<String>, request: &Value) -> Result<(), ToolBackendError> {
    if let Some(tag) = opt_str(request, "if_tag")? {
        if !is_valid_ui_tag(&tag) {
            return Err(ToolBackendError::PolicyBlocked(format!(
                "invalid 'if_tag' '{tag}' (expected 16 lowercase hex chars)"
            )));
        }
        args.push("--if-tag".into());
        args.push(tag);
    }
    Ok(())
}

pub(super) fn plan_ui_tree(
    serial: &str,
    request: &Value,
    owner: &str,
) -> Result<Vec<String>, ToolBackendError> {
    let mut args = vec!["ui".into(), "--serial".into(), serial.to_owned()];
    if request.get("compact").and_then(Value::as_bool) == Some(true) {
        args.push("--compact".into());
    }
    if let Some(prev_tag) = opt_str(request, "previous_tag")? {
        if !is_valid_ui_tag(&prev_tag) {
            return Err(ToolBackendError::PolicyBlocked(format!(
                "invalid 'previous_tag' '{prev_tag}' (expected 16 lowercase hex chars)"
            )));
        }
        args.push("--previous-tag".into());
        args.push(prev_tag);
    }
    push_display_id_and_owner(&mut args, request, owner)?;
    args.push("--json".into());
    Ok(args)
}

fn validate_snapshot_id_requires_ref(args: &[String]) -> Result<(), ToolBackendError> {
    let has_snapshot = args.iter().any(|a| a == "--snapshot-id");
    let has_ref = args.iter().any(|a| a == "--ref");
    if has_snapshot && !has_ref {
        return Err(ToolBackendError::PolicyBlocked(
            "--snapshot-id requires --ref".into(),
        ));
    }
    Ok(())
}

pub(super) fn plan_act(
    serial: &str,
    request: &Value,
    owner: &str,
) -> Result<Vec<String>, ToolBackendError> {
    let raw_action = opt_str(request, "action")?.unwrap_or_else(|| "tap".into());
    let action = match raw_action.as_str() {
        "tap" => "tap",
        "long_press" | "long-press" => "long-press",
        "fill" => "fill",
        "scroll_to" | "scroll-to" => "scroll-to",
        other => {
            return Err(ToolBackendError::PolicyBlocked(format!(
                "unsupported act action '{other}'"
            )));
        }
    };
    let mut args = vec![
        "act".into(),
        action.into(),
        "--serial".into(),
        serial.to_owned(),
    ];
    let has_sel = push_selector_args(&mut args, request)?;
    if !has_sel {
        return Err(ToolBackendError::PolicyBlocked(
            "act requires at least one selector predicate (ref, text, text_contains, id, desc, class, clickable, or enabled)".into(),
        ));
    }
    validate_snapshot_id_requires_ref(&args)?;
    if action == "fill" {
        let value = request
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| ToolBackendError::PolicyBlocked("act fill requires 'value'".into()))?;
        if has_ascii_ctl_byte(value) {
            return Err(ToolBackendError::PolicyBlocked(
                "act fill 'value' must not contain control bytes".into(),
            ));
        }
        args.push("--value".into());
        args.push(value.to_owned());
        if request.get("no_clear").and_then(Value::as_bool) == Some(true) {
            args.push("--no-clear".into());
        }
    }
    if action == "scroll-to" {
        if let Some(dir) = opt_str(request, "direction")? {
            if !matches!(dir.as_str(), "down" | "up" | "left" | "right") {
                return Err(ToolBackendError::PolicyBlocked(format!(
                    "invalid scroll direction '{dir}'"
                )));
            }
            args.push("--direction".into());
            args.push(dir);
        }
        if let Some(ms) = request.get("max_scrolls").and_then(Value::as_u64) {
            args.push("--max-scrolls".into());
            args.push(ms.clamp(1, 20).to_string());
        }
    }
    if action == "long-press"
        && let Some(dur_val) = request.get("duration_ms").filter(|v| !v.is_null())
    {
        let dur = dur_val
            .as_u64()
            .filter(|&d| (MIN_LONG_PRESS_MS..=MAX_LONG_PRESS_MS).contains(&d))
            .ok_or_else(|| {
                ToolBackendError::PolicyBlocked(format!(
                    "long-press 'duration_ms' must be in {MIN_LONG_PRESS_MS}..={MAX_LONG_PRESS_MS}"
                ))
            })?;
        args.push("--duration-ms".into());
        args.push(dur.to_string());
    }
    push_display_id_and_owner(&mut args, request, owner)?;
    push_if_tag(&mut args, request)?;
    args.push("--json".into());
    Ok(args)
}

fn req_timeout_ms_range(
    request: &Value,
    lo: u64,
    hi: u64,
    label: &str,
) -> Result<Option<u64>, ToolBackendError> {
    match request.get("timeout_ms").filter(|v| !v.is_null()) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|&ms| (lo..=hi).contains(&ms))
            .map(Some)
            .ok_or_else(|| {
                ToolBackendError::PolicyBlocked(format!(
                    "{label} 'timeout_ms' must be in {lo}..={hi}"
                ))
            }),
    }
}

pub(super) fn plan_wait(
    serial: &str,
    tool: &str,
    request: &Value,
) -> Result<Vec<String>, ToolBackendError> {
    let mode = match tool {
        "wait_for" => "for",
        "wait_idle" => "idle",
        "wait_change" => "change",
        other => {
            return Err(ToolBackendError::ToolUnsupported(format!(
                "unsupported wait tool '{other}'"
            )));
        }
    };
    let mut args = vec![
        "wait".into(),
        mode.into(),
        "--serial".into(),
        serial.to_owned(),
    ];
    if mode == "for" {
        let has_sel = push_selector_args(&mut args, request)?;
        validate_snapshot_id_requires_ref(&args)?;
        let activity = opt_str(request, "activity")?;
        if let Some(ref act) = activity {
            if has_ascii_ctl_byte(act) {
                return Err(ToolBackendError::PolicyBlocked(
                    "wait_for 'activity' must not contain control bytes".into(),
                ));
            }
            args.push("--activity".into());
            args.push(act.clone());
        }
        if !has_sel && activity.is_none() {
            return Err(ToolBackendError::PolicyBlocked(
                "wait_for requires a selector predicate or 'activity'".into(),
            ));
        }
        if let Some(cond) = opt_str(request, "condition")? {
            let flag = match cond.as_str() {
                "present" => "--present",
                "gone" => "--gone",
                "enabled" => "--enabled",
                "focused" => "--focused",
                other => {
                    return Err(ToolBackendError::PolicyBlocked(format!(
                        "invalid wait_for condition '{other}'"
                    )));
                }
            };
            args.push(flag.into());
        }
    }
    if let Some(ms) = req_timeout_ms_range(request, MIN_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS, tool)?
    {
        args.push("--timeout-ms".into());
        args.push(ms.to_string());
    }
    if let Some(ms) = request.get("quiet_ms").and_then(Value::as_u64) {
        args.push("--quiet-ms".into());
        args.push(ms.clamp(50, 10_000).to_string());
    }
    // `hydraulics wait` does not accept `--owner`; only forward `--display-id`.
    push_display_id(&mut args, request)?;
    args.push("--json".into());
    Ok(args)
}

fn plan_expect_wait(
    serial: &str,
    expect: &Value,
    request: &Value,
) -> Result<Option<Vec<String>>, ToolBackendError> {
    let Some(obj) = expect.as_object() else {
        return Err(ToolBackendError::PolicyBlocked(
            "'expect' must be a JSON object".into(),
        ));
    };
    if obj.is_empty() {
        return Ok(None);
    }
    let mut args = vec![
        "wait".into(),
        "for".into(),
        "--serial".into(),
        serial.to_owned(),
    ];
    let mut has_pred = false;
    let mut gone = false;
    let has_pos = [
        "text",
        "text_contains",
        "id",
        "resource_id",
        "desc",
        "activity",
    ]
    .iter()
    .any(|k| opt_str(expect, k).ok().flatten().is_some());
    // When positive predicates exist, wait for them via `wait for` and verify `absent_text`
    // (plus every positive predicate together) against the final UI tree.
    if !has_pos && let Some(absent) = opt_str(expect, "absent_text")? {
        if has_ascii_ctl_byte(&absent) {
            return Err(ToolBackendError::PolicyBlocked(
                "expect 'absent_text' must not contain control bytes".into(),
            ));
        }
        args.push("--text".into());
        args.push(absent);
        gone = true;
        has_pred = true;
    }
    for (flag, keys) in [
        ("--text", &["text"][..]),
        ("--text-contains", &["text_contains"][..]),
        ("--id", &["id", "resource_id"][..]),
        ("--desc", &["desc"][..]),
        ("--activity", &["activity"][..]),
    ] {
        for &k in keys {
            if let Some(v) = opt_str(expect, k)? {
                if has_ascii_ctl_byte(&v) {
                    return Err(ToolBackendError::PolicyBlocked(format!(
                        "expect '{k}' must not contain control bytes"
                    )));
                }
                args.push(flag.into());
                args.push(v);
                has_pred = true;
                break;
            }
        }
    }
    if !has_pred {
        return Ok(None);
    }
    if gone {
        args.push("--gone".into());
    } else {
        args.push("--present".into());
    }
    if let Some(ms) =
        req_timeout_ms_range(request, MIN_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS, "expect")?
    {
        args.push("--timeout-ms".into());
        args.push(ms.to_string());
    }
    push_display_id(&mut args, request)?;
    args.push("--json".into());
    Ok(Some(args))
}

pub(super) fn plan_device_control(
    serial: &str,
    request: &Value,
) -> Result<(Vec<String>, bool), ToolBackendError> {
    let raw_action = opt_str(request, "action")?.ok_or_else(|| {
        ToolBackendError::PolicyBlocked("device_control missing string 'action'".into())
    })?;
    let mut args = vec!["control".into()];
    let mut is_mutation = true;
    match raw_action.as_str() {
        "list" => {
            args.push("list".into());
            is_mutation = false;
        }
        "theme" => {
            let mode = opt_str(request, "mode")?
                .ok_or_else(|| ToolBackendError::PolicyBlocked("theme requires 'mode'".into()))?;
            if !matches!(mode.as_str(), "dark" | "light" | "auto") {
                return Err(ToolBackendError::PolicyBlocked(format!(
                    "invalid theme mode '{mode}'"
                )));
            }
            args.extend(["theme".into(), "--mode".into(), mode]);
        }
        "font_scale" | "font-scale" => {
            let scale = request
                .get("scale")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && (0.5..=2.0).contains(v))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked(
                        "font_scale requires 'scale' in 0.5..=2.0".into(),
                    )
                })?;
            args.extend(["font_scale".into(), "--scale".into(), scale.to_string()]);
        }
        "permission" => {
            let op = opt_str(request, "op")?.ok_or_else(|| {
                ToolBackendError::PolicyBlocked("permission requires 'op'".into())
            })?;
            if !matches!(op.as_str(), "grant" | "revoke") {
                return Err(ToolBackendError::PolicyBlocked(format!(
                    "invalid permission op '{op}'"
                )));
            }
            let pkg = opt_str(request, "package")?
                .filter(|p| is_valid_android_package(p))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("permission requires valid 'package'".into())
                })?;
            let perm = opt_str(request, "permission")?
                .filter(|p| is_valid_permission(p))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked(
                        "permission requires valid dotted 'permission'".into(),
                    )
                })?;
            args.extend([
                "permission".into(),
                "--op".into(),
                op,
                "--package".into(),
                pkg,
                "--permission".into(),
                perm,
            ]);
        }
        "clipboard_get" => {
            args.extend(["clipboard".into(), "--op".into(), "get".into()]);
        }
        "clipboard_set" => {
            let text = req_clipboard_text(request)?;
            args.extend([
                "clipboard".into(),
                "--op".into(),
                "set".into(),
                "--text".into(),
                text,
            ]);
        }
        "clipboard" => {
            let op = opt_str(request, "op")?.ok_or_else(|| {
                ToolBackendError::PolicyBlocked("clipboard requires 'op' ('get' or 'set')".into())
            })?;
            match op.as_str() {
                "get" => args.extend(["clipboard".into(), "--op".into(), "get".into()]),
                "set" => {
                    let text = req_clipboard_text(request)?;
                    args.extend([
                        "clipboard".into(),
                        "--op".into(),
                        "set".into(),
                        "--text".into(),
                        text,
                    ]);
                }
                other => {
                    return Err(ToolBackendError::PolicyBlocked(format!(
                        "invalid clipboard op '{other}'"
                    )));
                }
            }
        }
        "locale" => {
            let pkg = opt_str(request, "package")?
                .filter(|p| is_valid_android_package(p))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("locale requires valid 'package'".into())
                })?;
            let tag = opt_str(request, "tag")?
                .filter(|t| is_valid_bcp47_tag(t))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("locale requires valid BCP-47 'tag'".into())
                })?;
            args.extend([
                "locale".into(),
                "--package".into(),
                pkg,
                "--tag".into(),
                tag,
            ]);
        }
        "stay_awake" | "stay-awake" => {
            let mode = match request.get("enabled").and_then(Value::as_bool) {
                Some(true) => "on".to_owned(),
                Some(false) => "off".to_owned(),
                None => opt_str(request, "mode")?
                    .filter(|m| matches!(m.as_str(), "on" | "off"))
                    .ok_or_else(|| {
                        ToolBackendError::PolicyBlocked(
                            "stay_awake requires 'enabled' bool or 'mode' ('on'|'off')".into(),
                        )
                    })?,
            };
            args.extend(["stay_awake".into(), "--mode".into(), mode]);
        }
        "battery" => {
            args.push("battery".into());
            let reset = request.get("reset").and_then(Value::as_bool) == Some(true);
            if reset {
                args.push("--reset".into());
            } else {
                let mut any = false;
                if let Some(level) = request.get("level").filter(|v| !v.is_null()) {
                    let lv = level.as_u64().filter(|&n| n <= 100).ok_or_else(|| {
                        ToolBackendError::PolicyBlocked("battery 'level' must be 0..=100".into())
                    })?;
                    args.extend(["--level".into(), lv.to_string()]);
                    any = true;
                }
                if let Some(ac) = request.get("ac").and_then(Value::as_bool) {
                    args.extend(["--ac".into(), ac.to_string()]);
                    any = true;
                }
                if let Some(usb) = request.get("usb").and_then(Value::as_bool) {
                    args.extend(["--usb".into(), usb.to_string()]);
                    any = true;
                }
                if !any {
                    return Err(ToolBackendError::PolicyBlocked(
                        "battery requires reset=true or at least one of level, ac, usb".into(),
                    ));
                }
            }
        }
        "gps" => {
            let lat = request
                .get("latitude")
                .or_else(|| request.get("lat"))
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && (-90.0..=90.0).contains(v))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("gps requires 'latitude' in -90..=90".into())
                })?;
            let lon = request
                .get("longitude")
                .or_else(|| request.get("lon"))
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && (-180.0..=180.0).contains(v))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("gps requires 'longitude' in -180..=180".into())
                })?;
            args.extend([
                "gps".into(),
                "--lat".into(),
                lat.to_string(),
                "--lon".into(),
                lon.to_string(),
            ]);
            if let Some(alt_val) = request
                .get("altitude")
                .or_else(|| request.get("alt"))
                .filter(|v| !v.is_null())
            {
                let alt = alt_val
                    .as_f64()
                    .filter(|v| v.is_finite() && (-1_000.0..=100_000.0).contains(v))
                    .ok_or_else(|| {
                        ToolBackendError::PolicyBlocked(
                            "gps 'altitude' must be in -1000..=100000".into(),
                        )
                    })?;
                args.extend(["--alt".into(), alt.to_string()]);
            }
        }
        "network" => {
            let profile = opt_str(request, "profile")?
                .filter(|p| matches!(p.as_str(), "full" | "lte" | "3g" | "edge" | "offline"))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked(
                        "network requires 'profile' ('full'|'lte'|'3g'|'edge'|'offline')".into(),
                    )
                })?;
            args.extend(["network".into(), "--profile".into(), profile]);
        }
        other => {
            return Err(ToolBackendError::PolicyBlocked(format!(
                "unsupported device_control action '{other}'"
            )));
        }
    }
    args.extend(["--serial".into(), serial.to_owned(), "--json".into()]);
    Ok((args, is_mutation))
}

fn req_clipboard_text(request: &Value) -> Result<String, ToolBackendError> {
    let text = request
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| ToolBackendError::PolicyBlocked("clipboard set requires 'text'".into()))?;
    if text.len() > MAX_CLIPBOARD_BYTES || text.bytes().any(|b| b == 0) {
        return Err(ToolBackendError::PolicyBlocked(format!(
            "clipboard 'text' must be <= {MAX_CLIPBOARD_BYTES} bytes without NUL bytes"
        )));
    }
    Ok(text.to_owned())
}

fn is_valid_permission(perm: &str) -> bool {
    (3..=128).contains(&perm.len())
        && perm.contains('.')
        && !perm.starts_with('.')
        && !perm.ends_with('.')
        && !perm.contains("..")
        && perm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
}

fn is_valid_bcp47_tag(tag: &str) -> bool {
    (2..=35).contains(&tag.len())
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !tag.starts_with('-')
        && !tag.ends_with('-')
        && !tag.contains("--")
}

pub(super) fn plan_virtual_display(
    grant: &MobileSessionGrant,
    request: &Value,
    owner: &str,
) -> Result<(Vec<String>, String, Option<String>), ToolBackendError> {
    let action = opt_str(request, "action")?.ok_or_else(|| {
        ToolBackendError::PolicyBlocked("virtual_display missing string 'action'".into())
    })?;
    match action.as_str() {
        "list" => Ok((plan_display_list(&grant.serial), action, None)),
        "create" => {
            let mut args = vec![
                "display".into(),
                "create".into(),
                "--serial".into(),
                grant.serial.clone(),
                "--owner".into(),
                owner.to_owned(),
            ];
            for (flag, key, lo, hi) in [
                ("--width", "width", MIN_VDISPLAY_DIM, MAX_VDISPLAY_DIM),
                ("--height", "height", MIN_VDISPLAY_DIM, MAX_VDISPLAY_DIM),
                ("--dpi", "dpi", MIN_VDISPLAY_DPI, MAX_VDISPLAY_DPI),
            ] {
                if let Some(val) = request.get(key).filter(|v| !v.is_null()) {
                    let n = val
                        .as_u64()
                        .filter(|&n| (lo..=hi).contains(&n))
                        .ok_or_else(|| {
                            ToolBackendError::PolicyBlocked(format!(
                                "virtual_display '{key}' must be in {lo}..={hi}"
                            ))
                        })?;
                    args.extend([flag.into(), n.to_string()]);
                }
            }
            if let Some(ttl_val) = request.get("ttl_ms").filter(|v| !v.is_null()) {
                let ttl = ttl_val.as_u64().ok_or_else(|| {
                    ToolBackendError::PolicyBlocked(
                        "virtual_display 'ttl_ms' must be an integer".into(),
                    )
                })?;
                if ttl > MAX_VDISPLAY_TTL_MS {
                    return Err(ToolBackendError::PolicyBlocked(format!(
                        "virtual_display 'ttl_ms' must be <= {MAX_VDISPLAY_TTL_MS}"
                    )));
                }
                if ttl > 0 {
                    args.extend(["--ttl-ms".into(), ttl.to_string()]);
                }
            }
            args.push("--json".into());
            Ok((args, action, None))
        }
        "destroy" => {
            let lease_id = opt_str(request, "lease_id")?
                .filter(|id| is_safe_shell_arg(id))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked(
                        "virtual_display destroy requires valid 'lease_id'".into(),
                    )
                })?;
            let args = plan_display_destroy(&grant.serial, &lease_id, owner);
            Ok((args, action, Some(lease_id)))
        }
        other => Err(ToolBackendError::PolicyBlocked(format!(
            "unsupported virtual_display action '{other}'"
        ))),
    }
}

pub(super) fn plan_display_list(serial: &str) -> Vec<String> {
    vec![
        "display".into(),
        "list".into(),
        "--serial".into(),
        serial.to_owned(),
        "--json".into(),
    ]
}

pub(super) fn extract_owned_lease_ids(list_reply: &Value, owner: &str) -> Vec<String> {
    let Some(displays) = list_reply.get("displays").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in displays {
        if entry.get("owner").and_then(Value::as_str) == Some(owner)
            && let Some(id) = entry
                .get("lease_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
        {
            out.push(id.to_owned());
        }
    }
    out
}

pub(super) fn plan_display_destroy(serial: &str, lease_id: &str, owner: &str) -> Vec<String> {
    vec![
        "display".into(),
        "destroy".into(),
        "--serial".into(),
        serial.to_owned(),
        "--lease-id".into(),
        lease_id.to_owned(),
        "--owner".into(),
        owner.to_owned(),
        "--json".into(),
    ]
}

pub(super) fn plan_batch(serial: &str, request: &Value) -> Result<Vec<String>, ToolBackendError> {
    let steps_json = request
        .get("steps_json")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ToolBackendError::PolicyBlocked("run_batch missing string 'steps_json'".into())
        })?;
    let parsed = parse_strict_json(steps_json)
        .map_err(|e| ToolBackendError::PolicyBlocked(format!("invalid 'steps_json': {e}")))?;
    let steps = parsed.as_array().ok_or_else(|| {
        ToolBackendError::PolicyBlocked("run_batch 'steps_json' must be a JSON array".into())
    })?;
    let top_display = extract_display_id(request)?;
    let step_display = steps
        .iter()
        .filter_map(Value::as_object)
        .any(|s| s.get("display_id").and_then(Value::as_u64).unwrap_or(0) > 0);
    if top_display > 0 || step_display {
        return Err(ToolBackendError::ToolUnsupported(
            "virtual display batches are not supported via hydraulics batch CLI".into(),
        ));
    }
    let mut args = vec![
        "batch".into(),
        "--serial".into(),
        serial.to_owned(),
        "--steps".into(),
        steps_json.to_owned(),
    ];
    if request.get("capture_on_error").and_then(Value::as_bool) == Some(true) {
        args.push("--capture-on-error".into());
    }
    if let Some(ms) = req_timeout_ms_range(
        request,
        MIN_BATCH_TIMEOUT_MS,
        MAX_BATCH_TIMEOUT_MS,
        "run_batch",
    )? {
        args.push("--timeout-ms".into());
        args.push(ms.to_string());
    }
    push_if_tag(&mut args, request)?;
    args.push("--json".into());
    Ok(args)
}

fn dry_run_reply(grant: &MobileSessionGrant, tool: &str, planned: Vec<Vec<String>>) -> Value {
    let mut with_prog = Vec::with_capacity(planned.len());
    for argv in planned {
        let mut full = Vec::with_capacity(argv.len() + 1);
        full.push("hydraulics".into());
        full.extend(argv);
        with_prog.push(full);
    }
    json!({
        "ok": true,
        "dry_run": true,
        "dispatched": false,
        "tool": tool,
        "serial": grant.serial,
        "boot_id": grant.boot_id,
        "planned_argv": with_prog,
    })
}

/// Executes a `hydraulics wait` call and distinguishes a genuine structured Hydraulics wait
/// timeout (`ok: false`, `code: "timeout"`, `matched: false`) from subprocess timeouts,
/// transport failures, or malformed JSON.
async fn run_hydraulics_wait_step(
    runner: &dyn HydraulicsRunner,
    args: &[String],
    timeout: Duration,
) -> Result<(bool, Option<String>), ToolBackendError> {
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
            if obj.get("code").and_then(Value::as_str) == Some("timeout")
                && obj.get("matched").and_then(Value::as_bool) == Some(false)
            {
                return Ok((false, None));
            }
            return Err(map_hydraulics_error_object("wait_for", obj));
        }
        if out.succeeded() {
            let matched = obj.get("matched").and_then(Value::as_bool).unwrap_or(true);
            let activity = obj
                .get("activity")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            return Ok((matched, activity));
        }
        return Err(map_hydraulics_error_object("wait_for", obj));
    }
    if !out.succeeded() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = if stderr.trim().is_empty() {
            trimmed
        } else {
            stderr.trim()
        };
        return Err(ToolBackendError::ExecutionFailed(format!(
            "hydraulics wait_for exited {}: {detail}",
            out.status
        )));
    }
    Err(ToolBackendError::ExecutionFailed(
        "hydraulics wait_for returned invalid or empty JSON".into(),
    ))
}

fn extract_ui_elements<'a>(ui: &'a Value, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
    if let Some(elems) = ui.get("elements").and_then(Value::as_array) {
        for el in elems {
            if let Some(obj) = el.as_object() {
                out.push(obj);
            }
        }
        return;
    }
    if let Some(roots) = ui.get("roots").and_then(Value::as_array) {
        fn visit<'a>(node: &'a Value, out: &mut Vec<&'a serde_json::Map<String, Value>>) {
            let Some(obj) = node.as_object() else {
                return;
            };
            out.push(obj);
            if let Some(children) = obj.get("children").and_then(Value::as_array) {
                for ch in children {
                    visit(ch, out);
                }
            }
        }
        for root in roots {
            visit(root, out);
        }
    }
}

fn matches_resource_id(actual: &str, want: &str) -> bool {
    actual == want || (!want.contains(':') && actual.ends_with(&format!(":id/{want}")))
}

/// Evaluates `expect` against a parsed UI tree JSON payload matching
/// `cradle/pkg/core/guard_hash.blood` (`ui_matches_expect`):
/// - All positive element predicates (`text`, `text_contains`, `id`/`resource_id`, `desc`) must
///   match the SAME single element.
/// - `absent_text` requires that no element has exact `text` or `content_desc` equal to it.
/// - `activity` checks substring match on `activity` or `foreground_activity`, falling back to
///   `activity_fallback` (e.g. returned by `hydraulics wait --activity`) when compact UI omits it.
pub(super) fn ui_matches_expect(
    ui: &Value,
    expect: &Value,
    activity_fallback: Option<&str>,
) -> bool {
    let Some(obj) = expect.as_object() else {
        return false;
    };
    if obj.is_empty() {
        return true;
    }
    let get_s = |keys: &[&str]| -> Option<&str> {
        keys.iter().find_map(|k| {
            obj.get(*k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
    };
    let text = get_s(&["text"]);
    let text_contains = get_s(&["text_contains"]);
    let resource_id = get_s(&["resource_id", "id"]);
    let desc = get_s(&["desc", "content_desc"]);
    let absent_text = get_s(&["absent_text"]);
    let activity = get_s(&["activity"]);

    let has_pos =
        text.is_some() || text_contains.is_some() || resource_id.is_some() || desc.is_some();
    let mut elements = Vec::new();
    extract_ui_elements(ui, &mut elements);

    let mut pos_matched = !has_pos;
    for el in elements {
        let el_text = el.get("text").and_then(Value::as_str).unwrap_or("");
        let el_desc = el.get("content_desc").and_then(Value::as_str).unwrap_or("");
        let el_id = el.get("resource_id").and_then(Value::as_str).unwrap_or("");
        if let Some(absent) = absent_text
            && (el_text == absent || el_desc == absent)
        {
            return false;
        }
        if !pos_matched {
            let ok_text = text.is_none_or(|t| el_text == t);
            let ok_contains = text_contains.is_none_or(|tc| el_text.contains(tc));
            let ok_id = resource_id.is_none_or(|rid| matches_resource_id(el_id, rid));
            let ok_desc = desc.is_none_or(|d| el_desc == d);
            if ok_text && ok_contains && ok_id && ok_desc {
                pos_matched = true;
            }
        }
    }
    if !pos_matched {
        return false;
    }
    if let Some(want_act) = activity {
        let actual_act = ui
            .get("activity")
            .or_else(|| ui.get("foreground_activity"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or(activity_fallback)
            .unwrap_or("");
        if actual_act.is_empty() || !actual_act.contains(want_act) {
            return false;
        }
    }
    true
}

/// Dispatches an `act` or `act_and_observe` call, optionally running `expect` wait and `ui_tree`.
pub(super) async fn execute_act(
    runner: &dyn HydraulicsRunner,
    grant: &MobileSessionGrant,
    owner: &str,
    tool: &str,
    request: &Value,
    tracker: &DispatchTracker,
    observe_default: bool,
) -> Result<Value, ToolBackendError> {
    let act_args = plan_act(&grant.serial, request, owner)?;
    let want_observe =
        observe_default || request.get("observe").and_then(Value::as_bool) == Some(true);
    let mut ui_req = json!({ "compact": true });
    if let Some(disp) = request.get("display_id").filter(|v| !v.is_null()) {
        ui_req["display_id"] = disp.clone();
    }
    let raw_expect = request.get("expect").filter(|v| !v.is_null());
    let expect_wait = match raw_expect {
        Some(exp) => plan_expect_wait(&grant.serial, exp, request)?,
        None => None,
    };
    let expect_val = raw_expect.filter(|_| expect_wait.is_some());
    if is_dry_run(request) {
        let mut planned = vec![act_args];
        if let Some(wait_args) = expect_wait {
            planned.push(wait_args);
        }
        if want_observe || expect_val.is_some() {
            planned.push(plan_ui_tree(&grant.serial, &ui_req, owner)?);
        }
        return Ok(dry_run_reply(grant, tool, planned));
    }
    let timeout = call_timeout(request);
    tracker
        .check_live()
        .map_err(ToolBackendError::SessionRevoked)?;
    tracker.mark_dispatched();
    let action_res = run_hydraulics_json(runner, tool, &act_args, timeout).await?;
    if !want_observe && expect_val.is_none() {
        return Ok(action_res);
    }
    let mut wait_activity: Option<String> = None;
    let mut wait_matched = true;
    if let Some(wait_args) = expect_wait {
        match run_hydraulics_wait_step(runner, &wait_args, timeout).await {
            Ok((matched, act)) => {
                wait_matched = matched;
                wait_activity = act;
            }
            Err(err) => {
                return Err(ToolBackendError::Structured {
                    kind: "ObservationFailed".into(),
                    message: format!("post-action expect wait failed: {}", err.message()),
                    dispatched: Some(true),
                });
            }
        }
    }
    let ui_args = plan_ui_tree(&grant.serial, &ui_req, owner)?;
    let ui_val = run_hydraulics_json(runner, "ui_tree", &ui_args, timeout)
        .await
        .map_err(|err| ToolBackendError::Structured {
            kind: "ObservationFailed".into(),
            message: format!("post-action ui_tree failed: {}", err.message()),
            dispatched: Some(true),
        })?;
    let matched = match expect_val {
        Some(exp) => wait_matched && ui_matches_expect(&ui_val, exp, wait_activity.as_deref()),
        None => true,
    };
    let mut reply = json!({
        "ok": true,
        "dispatched": true,
        "matched": matched,
        "action": action_res,
    });
    if let Some(act) = wait_activity {
        reply["activity"] = Value::String(act);
    }
    if let Some(tag) = ui_val.get("tag").cloned() {
        reply["tag"] = tag;
    }
    if let Some(sid) = ui_val.get("snapshot_id").cloned() {
        reply["snapshot_id"] = sid;
    }
    reply["ui"] = ui_val;
    Ok(reply)
}

/// Dispatches a `device_control` call with `dry_run` support.
pub(super) async fn execute_device_control(
    runner: &dyn HydraulicsRunner,
    grant: &MobileSessionGrant,
    request: &Value,
    args: &[String],
    is_mutation: bool,
    tracker: &DispatchTracker,
) -> Result<Value, ToolBackendError> {
    if is_dry_run(request) {
        return Ok(dry_run_reply(grant, "device_control", vec![args.to_vec()]));
    }
    if is_mutation {
        tracker
            .check_live()
            .map_err(ToolBackendError::SessionRevoked)?;
        tracker.mark_dispatched();
    }
    run_hydraulics_json(runner, "device_control", args, call_timeout(request)).await
}

/// Dispatches a `run_batch` call, checking liveness and marking dispatched only when mutating.
pub(super) async fn execute_batch(
    runner: &dyn HydraulicsRunner,
    grant: &MobileSessionGrant,
    request: &Value,
    args: &[String],
    is_mutation: bool,
    tracker: &DispatchTracker,
) -> Result<Value, ToolBackendError> {
    if is_dry_run(request) {
        return Ok(dry_run_reply(grant, "run_batch", vec![args.to_vec()]));
    }
    if is_mutation {
        tracker
            .check_live()
            .map_err(ToolBackendError::SessionRevoked)?;
        tracker.mark_dispatched();
    }
    run_hydraulics_json(runner, "run_batch", args, call_timeout(request)).await
}

pub(super) fn virtual_display_dry_run(
    grant: &MobileSessionGrant,
    planned_args: Vec<String>,
) -> Value {
    dry_run_reply(grant, "virtual_display", vec![planned_args])
}
