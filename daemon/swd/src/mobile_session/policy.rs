//! Wire request parsing and authoritative server-side policy enforcement for managed mobile
//! sessions, matching `cradle/pkg/core/mcp.blood`'s JSON-lines protocol exactly.

use serde_json::Value;

use super::MobileSessionGrant;
pub use super::policy_steps::is_mutating_tool_call;
use super::policy_steps::{check_batch_policy, check_replay_flow_policy, parse_strict_json};

/// Maximum reply payload size accepted by `cradle` (2 MiB).
pub const MANAGED_SESSION_MAX_REPLY_BYTES: usize = 2_097_152;
/// Maximum Unix domain socket path length accepted by `cradle` and macOS.
pub const MANAGED_SESSION_SOCKET_MAX_BYTES: usize = 103;
/// Maximum request line accepted by the broker (512 KiB).
pub const MAX_REQUEST_LINE_BYTES: usize = 512 * 1024;

/// Parsed wire request sent by `cradle mcp --sw-session-socket`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum WireRequest {
    SessionInfo,
    ToolCall(ToolCallRequest),
}

/// Decoded `tool_call` request envelope.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ToolCallRequest {
    pub(crate) tool: String,
    pub(crate) device_id: String,
    pub(crate) serial: String,
    pub(crate) boot_id: String,
    pub(crate) fence: u64,
    pub(crate) request: Value,
}

/// Policy or protocol error mapped to `cradle`'s structured error reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyError {
    pub(crate) error_kind: &'static str,
    pub(crate) message: String,
}

impl PolicyError {
    fn new(error_kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            error_kind,
            message: sanitize_wire_message(&message.into()),
        }
    }
}

/// Returns `true` when `s` contains any ASCII control byte (`0x00..=0x1f` or `0x7f`).
pub(crate) fn has_ascii_ctl_byte(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Sanitises outgoing error messages so `cradle`'s `parse_managed_tool_reply` always accepts them.
pub fn sanitize_wire_message(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len().min(1024));
    for ch in msg.chars() {
        if out.len() >= 1024 {
            break;
        }
        out.push(if ch.is_ascii_control() { ' ' } else { ch });
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "managed session request failed".into()
    } else {
        trimmed.to_owned()
    }
}

/// Validates an Android application package name (`[A-Za-z0-9._]`, no leading/trailing/double dots).
pub(crate) fn is_valid_android_package(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.len() <= 256
        && !pkg.starts_with('.')
        && !pkg.ends_with('.')
        && !pkg.contains("..")
        && pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// Builds a structured `cradle`-compatible error reply JSON value.
pub(crate) fn error_reply(error_kind: &str, message: &str, dispatched: Option<bool>) -> Value {
    let kind = if error_kind.is_empty() || has_ascii_ctl_byte(error_kind) {
        "SessionDenied"
    } else {
        error_kind
    };
    let mut map = serde_json::Map::new();
    map.insert("ok".into(), Value::Bool(false));
    map.insert("error_kind".into(), Value::String(kind.to_owned()));
    map.insert(
        "message".into(),
        Value::String(sanitize_wire_message(message)),
    );
    if let Some(d) = dispatched {
        map.insert("dispatched".into(), Value::Bool(d));
    }
    Value::Object(map)
}

/// Builds the `session_info` success JSON payload matching `cradle`'s exact schema.
#[cfg(test)]
pub(crate) fn session_info_reply(grant: &MobileSessionGrant, fence: u64) -> Value {
    session_info_reply_with_v5(grant, fence, &[])
}

/// Builds the `session_info` reply, including `"v5_tools"` only when non-empty to preserve
/// backward compatibility with existing golden tests and older `cradle` clients.
pub(crate) fn session_info_reply_with_v5(
    grant: &MobileSessionGrant,
    fence: u64,
    v5_tools: &[String],
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("ok".into(), Value::Bool(true));
    map.insert("device_id".into(), Value::String(grant.device_id.clone()));
    map.insert("serial".into(), Value::String(grant.serial.clone()));
    map.insert("name".into(), Value::String(grant.name.clone()));
    map.insert("platform".into(), Value::String(grant.platform.clone()));
    map.insert("boot_id".into(), Value::String(grant.boot_id.clone()));
    map.insert("fence".into(), Value::from(fence));
    map.insert("capabilities".into(), serde_json::json!(grant.capabilities));
    map.insert(
        "allowed_packages".into(),
        serde_json::json!(grant.allowed_packages),
    );
    map.insert(
        "allowed_open_prefixes".into(),
        serde_json::json!(grant.allowed_open_prefixes),
    );
    if !v5_tools.is_empty() {
        map.insert("v5_tools".into(), serde_json::json!(v5_tools));
    }
    Value::Object(map)
}

/// Parses a single JSON-lines wire request from `cradle`.
pub(crate) fn parse_wire_request(line: &str) -> Result<WireRequest, PolicyError> {
    let value = parse_strict_json(line).map_err(|e| PolicyError::new("SessionProtocol", e))?;
    let obj = value
        .as_object()
        .ok_or_else(|| PolicyError::new("SessionProtocol", "request must be a JSON object"))?;
    match req_clean_str(obj, "op")?.as_str() {
        "session_info" => Ok(WireRequest::SessionInfo),
        "tool_call" => {
            let tool = req_clean_str(obj, "tool")?;
            let device_id = req_clean_str(obj, "device_id")?;
            let serial = req_clean_str(obj, "serial")?;
            let boot_id = req_clean_str(obj, "boot_id")?;
            let fence = obj
                .get("fence")
                .and_then(Value::as_u64)
                .filter(|&f| f > 0)
                .ok_or_else(|| {
                    PolicyError::new(
                        "SessionRevoked",
                        "tool_call requires positive integer 'fence'",
                    )
                })?;
            let request = obj.get("request").cloned().ok_or_else(|| {
                PolicyError::new("SessionProtocol", "tool_call missing 'request'")
            })?;
            if !request.is_object() {
                return Err(PolicyError::new(
                    "SessionProtocol",
                    "tool_call 'request' must be a JSON object",
                ));
            }
            Ok(WireRequest::ToolCall(ToolCallRequest {
                tool,
                device_id,
                serial,
                boot_id,
                fence,
                request,
            }))
        }
        other => Err(PolicyError::new(
            "SessionProtocol",
            format!("unsupported session op '{other}'"),
        )),
    }
}

fn req_clean_str(obj: &serde_json::Map<String, Value>, key: &str) -> Result<String, PolicyError> {
    let s = obj
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| PolicyError::new("SessionProtocol", format!("missing string '{key}'")))?;
    if s.is_empty() || has_ascii_ctl_byte(s) {
        return Err(PolicyError::new(
            "SessionProtocol",
            format!("'{key}' must be non-empty without control bytes"),
        ));
    }
    Ok(s.to_owned())
}

pub(super) fn has_cap(grant: &MobileSessionGrant, cap: &str) -> bool {
    grant.capabilities.iter().any(|c| c == cap)
}

pub(super) fn allows_package(grant: &MobileSessionGrant, pkg: &str) -> bool {
    !grant.allowed_packages.is_empty()
        && is_valid_android_package(pkg)
        && grant.allowed_packages.iter().any(|p| p == pkg)
}

pub(super) fn allows_open_url(grant: &MobileSessionGrant, url: &str) -> bool {
    !grant.allowed_open_prefixes.is_empty()
        && !url.is_empty()
        && !has_ascii_ctl_byte(url)
        && grant
            .allowed_open_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && url.starts_with(prefix))
}

pub(super) fn require_cap(
    grant: &MobileSessionGrant,
    cap: &str,
    tool: &str,
) -> Result<(), (&'static str, String)> {
    if has_cap(grant, cap) {
        Ok(())
    } else {
        Err((
            "PolicyBlocked",
            format!("tool '{tool}' requires '{cap}' capability in managed session"),
        ))
    }
}

fn matches_target(grant: &MobileSessionGrant, target: &str) -> bool {
    let t = target.trim();
    t.is_empty() || t == grant.device_id || t == grant.serial || t == grant.name
}

/// Authoritative server-side policy check for a `tool_call` request.
#[expect(
    clippy::too_many_arguments,
    reason = "matches the flat managed session wire envelope fields"
)]
pub fn authorize_tool_call(
    grant: &MobileSessionGrant,
    expected_fence: u64,
    tool: &str,
    device_id: &str,
    serial: &str,
    boot_id: &str,
    fence: u64,
    request: &Value,
) -> Result<(), (&'static str, String)> {
    if tool == "fleet_run" {
        return Err((
            "PolicyBlocked",
            "fleet_run is disabled in managed session mode; operate only on the single leased device"
                .into(),
        ));
    }
    if device_id != grant.device_id || serial != grant.serial {
        return Err((
            "TargetNotAuthorized",
            format!(
                "device '{device_id}' (serial '{serial}') does not match leased device '{}'",
                grant.device_id
            ),
        ));
    }
    if boot_id != grant.boot_id || fence != expected_fence {
        return Err((
            "SessionRevoked",
            format!(
                "stale session identity (boot_id '{boot_id}', fence {fence}) for leased device '{}'",
                grant.device_id
            ),
        ));
    }
    let obj = request.as_object().ok_or((
        "SessionProtocol",
        "tool_call request must be a JSON object".into(),
    ))?;
    if tool != "list_devices"
        && let Some(target) = obj.get("target").and_then(Value::as_str)
        && !matches_target(grant, target)
    {
        return Err((
            "TargetNotAuthorized",
            format!(
                "target '{target}' is not authorized by managed session (leased device: '{}')",
                grant.device_id
            ),
        ));
    }
    let display_id = obj.get("display_id").and_then(Value::as_u64).unwrap_or(0);
    if display_id > 0
        && !matches!(
            tool,
            "ui_tree"
                | "act"
                | "act_and_observe"
                | "wait_for"
                | "wait_idle"
                | "wait_change"
                | "virtual_display"
        )
    {
        return Err((
            "ToolUnsupported",
            format!(
                "tool '{tool}' does not support virtual display_id > 0 in managed session mode"
            ),
        ));
    }
    match tool {
        "list_devices" => Ok(()),
        "device_info" | "ui_tree" | "screenshot" | "wait_for" | "wait_idle" | "wait_change"
        | "get_logs" | "app_state" | "bundle_failure" => require_cap(grant, "observe", tool),
        "tap" | "swipe" | "type_text" | "press_key" => require_cap(grant, "control", tool),
        "act" => {
            require_cap(grant, "control", tool)?;
            let has_expect = obj
                .get("expect")
                .and_then(Value::as_object)
                .is_some_and(|m| m.values().any(|v| v.as_str().is_some_and(|s| !s.is_empty())));
            let needs_observe = obj.get("observe").and_then(Value::as_bool) == Some(true)
                || has_expect
                || obj.get("include_screenshot").and_then(Value::as_bool) == Some(true);
            if needs_observe {
                require_cap(grant, "observe", "act (observe/expect/include_screenshot)")?;
            }
            Ok(())
        }
        "act_and_observe" => {
            require_cap(grant, "control", tool)?;
            require_cap(grant, "observe", tool)
        }
        "device_control" => check_device_control_policy(grant, obj),
        "virtual_display" => check_virtual_display_policy(grant, obj),
        "capture_trace" => Err((
            "PolicyBlocked",
            "capture_trace is disabled in managed session mode until path confinement is implemented"
                .into(),
        )),
        "launch_app" => {
            require_cap(grant, "app_lifecycle", tool)?;
            let pkg = obj.get("package").and_then(Value::as_str).ok_or((
                "PolicyBlocked",
                "launch_app missing string 'package'".into(),
            ))?;
            if !allows_package(grant, pkg) {
                return Err((
                    "PolicyBlocked",
                    format!("package '{pkg}' is not in managed session allowed_packages"),
                ));
            }
            Ok(())
        }
        "open_url" => {
            require_cap(grant, "open_action", tool)?;
            let url = obj
                .get("url")
                .and_then(Value::as_str)
                .ok_or(("PolicyBlocked", "open_url missing string 'url'".into()))?;
            if !allows_open_url(grant, url) {
                return Err((
                    "PolicyBlocked",
                    format!("url '{url}' does not match managed session allowed_open_prefixes"),
                ));
            }
            Ok(())
        }
        "run_batch" => check_batch_policy(grant, obj),
        "replay_flow" => check_replay_flow_policy(grant, obj),
        other => Err((
            "PolicyBlocked",
            format!("tool '{other}' is not permitted in managed session mode"),
        )),
    }
}

fn check_device_control_policy(
    grant: &MobileSessionGrant,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), (&'static str, String)> {
    let action = obj.get("action").and_then(Value::as_str).ok_or((
        "PolicyBlocked",
        "device_control missing string 'action'".into(),
    ))?;
    match action {
        "list" => require_cap(grant, "observe", "device_control"),
        "theme" | "font_scale" | "font-scale" | "permission" | "clipboard_get"
        | "clipboard_set" | "locale" | "stay_awake" | "stay-awake" | "battery" | "gps"
        | "network" => require_cap(grant, "control", "device_control"),
        "clipboard" => {
            let op = obj.get("op").and_then(Value::as_str).unwrap_or("");
            if matches!(op, "get" | "set") {
                require_cap(grant, "control", "device_control")
            } else {
                Err((
                    "PolicyBlocked",
                    format!("device_control clipboard requires op 'get' or 'set', got '{op}'"),
                ))
            }
        }
        other => Err((
            "PolicyBlocked",
            format!("device_control action '{other}' is not permitted in managed session mode"),
        )),
    }
}

fn check_virtual_display_policy(
    grant: &MobileSessionGrant,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), (&'static str, String)> {
    let action = obj.get("action").and_then(Value::as_str).ok_or((
        "PolicyBlocked",
        "virtual_display missing string 'action'".into(),
    ))?;
    match action {
        "list" => require_cap(grant, "observe", "virtual_display"),
        "create" | "destroy" => require_cap(grant, "control", "virtual_display"),
        other => Err((
            "PolicyBlocked",
            format!("virtual_display action '{other}' is not permitted in managed session mode"),
        )),
    }
}
