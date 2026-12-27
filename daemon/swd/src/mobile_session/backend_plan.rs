//! Argument validation, safe `argv` planning, liveness control checks, notification filtering,
//! and UTF-8 truncation helpers for `GuestMobileBackend`.

use std::time::Duration;

use serde_json::{Value, json};

use super::MobileSessionGrant;
use super::backend::ToolBackendError;
use super::policy::{has_ascii_ctl_byte, is_valid_android_package};

const MAX_TYPE_TEXT_BYTES: usize = 1_024;
const MAX_SWIPE_DURATION_MS: i64 = 10_000;
const MIN_READ_TIMEOUT_MS: u64 = 500;
const DEFAULT_READ_TIMEOUT_MS: u64 = 5_000;
const MAX_READ_TIMEOUT_MS: u64 = 30_000;
pub(super) const LIVENESS_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) fn plan_mutation(
    grant: &MobileSessionGrant,
    tool: &str,
    request: &Value,
) -> Result<(Vec<Vec<String>>, Value), ToolBackendError> {
    let serial = &grant.serial;
    match tool {
        "launch_app" => {
            let pkg = request
                .get("package")
                .and_then(Value::as_str)
                .filter(|p| is_valid_android_package(p))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("invalid or missing 'package'".into())
                })?;
            let mut cmds = Vec::new();
            if request.get("force_stop").and_then(Value::as_bool) == Some(true) {
                cmds.push(adb_argv(
                    serial,
                    &["shell".into(), "am".into(), "force-stop".into(), pkg.into()],
                ));
            }
            cmds.push(adb_argv(
                serial,
                &[
                    "shell".into(),
                    "monkey".into(),
                    "-p".into(),
                    pkg.into(),
                    "-c".into(),
                    "android.intent.category.LAUNCHER".into(),
                    "1".into(),
                ],
            ));
            Ok((cmds, json!({ "ok": true, "package": pkg })))
        }
        "open_url" => {
            let url = request
                .get("url")
                .and_then(Value::as_str)
                .filter(|u| is_safe_shell_arg(u))
                .ok_or_else(|| ToolBackendError::PolicyBlocked("invalid or unsafe 'url'".into()))?;
            let cmd = adb_argv(
                serial,
                &[
                    "shell".into(),
                    "am".into(),
                    "start".into(),
                    "-a".into(),
                    "android.intent.action.VIEW".into(),
                    "-d".into(),
                    url.into(),
                ],
            );
            Ok((vec![cmd], json!({ "ok": true, "url": url })))
        }
        "tap" => {
            let (x, y) = (
                req_non_neg_i64(request, "x")?,
                req_non_neg_i64(request, "y")?,
            );
            let cmd = adb_argv(
                serial,
                &[
                    "shell".into(),
                    "input".into(),
                    "tap".into(),
                    x.to_string(),
                    y.to_string(),
                ],
            );
            Ok((vec![cmd], json!({ "ok": true, "x": x, "y": y })))
        }
        "swipe" => {
            let (x1, y1) = (
                req_non_neg_i64(request, "x1")?,
                req_non_neg_i64(request, "y1")?,
            );
            let (x2, y2) = (
                req_non_neg_i64(request, "x2")?,
                req_non_neg_i64(request, "y2")?,
            );
            let duration_ms = request
                .get("duration_ms")
                .and_then(Value::as_i64)
                .unwrap_or(300)
                .clamp(1, MAX_SWIPE_DURATION_MS);
            let cmd = adb_argv(
                serial,
                &[
                    "shell".into(),
                    "input".into(),
                    "swipe".into(),
                    x1.to_string(),
                    y1.to_string(),
                    x2.to_string(),
                    y2.to_string(),
                    duration_ms.to_string(),
                ],
            );
            Ok((
                vec![cmd],
                json!({ "ok": true, "x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration_ms": duration_ms }),
            ))
        }
        "press_key" => {
            let key = request
                .get("key")
                .and_then(Value::as_str)
                .filter(|k| is_valid_key_token(k))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("invalid or missing 'key'".into())
                })?;
            let cmd = adb_argv(
                serial,
                &[
                    "shell".into(),
                    "input".into(),
                    "keyevent".into(),
                    key.into(),
                ],
            );
            Ok((vec![cmd], json!({ "ok": true, "key": key })))
        }
        "type_text" => {
            let text = request
                .get("text")
                .and_then(Value::as_str)
                .filter(|t| t.len() <= MAX_TYPE_TEXT_BYTES && is_safe_shell_arg(t))
                .ok_or_else(|| {
                    ToolBackendError::PolicyBlocked("invalid or unsafe 'text'".into())
                })?;
            let cmd = adb_argv(
                serial,
                &["shell".into(), "input".into(), "text".into(), text.into()],
            );
            Ok((vec![cmd], json!({ "ok": true, "length": text.len() })))
        }
        other => Err(ToolBackendError::ToolUnsupported(format!(
            "tool '{other}' is not implemented by guest mobile backend"
        ))),
    }
}

pub(super) fn adb_argv(serial: &str, args: &[String]) -> Vec<String> {
    let mut argv = Vec::with_capacity(args.len() + 3);
    argv.push("adb".into());
    argv.push("-s".into());
    argv.push(serial.to_owned());
    argv.extend(args.iter().cloned());
    argv
}

pub(super) fn is_dry_run(request: &Value) -> bool {
    request.get("dry_run").and_then(Value::as_bool) == Some(true)
}

pub(super) fn opt_str(request: &Value, key: &str) -> Result<Option<String>, ToolBackendError> {
    match request.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ToolBackendError::PolicyBlocked(format!(
            "'{key}' must be a string"
        ))),
    }
}

pub(super) fn is_valid_log_tag(tag: &str) -> bool {
    !tag.is_empty() && tag.len() <= 128 && !tag.contains(['*', ':']) && is_safe_shell_arg(tag)
}

fn req_non_neg_i64(request: &Value, key: &str) -> Result<i64, ToolBackendError> {
    request
        .get(key)
        .and_then(Value::as_i64)
        .filter(|&v| v >= 0)
        .ok_or_else(|| {
            ToolBackendError::PolicyBlocked(format!("missing or negative integer '{key}'"))
        })
}

fn is_valid_key_token(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(super) fn is_safe_shell_arg(s: &str) -> bool {
    !s.is_empty()
        && !has_ascii_ctl_byte(s)
        && !s.bytes().any(|b| {
            b.is_ascii_whitespace()
                || matches!(
                    b,
                    b';' | b'|'
                        | b'&'
                        | b'$'
                        | b'`'
                        | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'\\'
                        | b'\''
                        | b'"'
                )
        })
}

pub(super) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Ensures `sw-android-emu.sh liveness` reports agent-compatible control (`"agent"` or `"idle"`),
/// failing closed on human takeover (`"human"`), missing, or unknown controller values.
pub(super) fn check_agent_controller(report: &Value) -> Result<(), ToolBackendError> {
    match report.get("controller").and_then(Value::as_str) {
        Some("agent" | "idle") => Ok(()),
        Some("human") => Err(ToolBackendError::SessionRevoked(
            "human takeover active (controller=human)".into(),
        )),
        Some(other) => Err(ToolBackendError::SessionRevoked(format!(
            "agent does not control device (controller={other})"
        ))),
        None => Err(ToolBackendError::SessionRevoked(
            "missing controller state in liveness report".into(),
        )),
    }
}

/// Parses `timeout_ms` from a read request, clamped to `500..=30000` ms (default `5000` ms).
pub(super) fn request_timeout(request: &Value) -> Duration {
    let ms = request
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_READ_TIMEOUT_MS)
        .clamp(MIN_READ_TIMEOUT_MS, MAX_READ_TIMEOUT_MS);
    Duration::from_millis(ms)
}

/// Filters `dumpsys notification` output to records and lines belonging to `package` using
/// whole-token boundaries so `com.example.app` never matches `com.example.app.evil`.
pub(super) fn filter_notifications_for_package(raw: &str, package: &str) -> String {
    let mut out = Vec::new();
    let mut record_lines: Vec<&str> = Vec::new();
    let mut record_indent: Option<usize> = None;

    for line in raw.lines() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let is_record_start = trimmed.starts_with("NotificationRecord(");

        if is_record_start {
            if record_indent.is_some() {
                flush_record(&mut record_lines, &mut out, package);
            }
            record_indent = Some(indent);
            record_lines.push(line);
            continue;
        }

        if let Some(base_indent) = record_indent {
            if !trimmed.is_empty() && indent <= base_indent {
                flush_record(&mut record_lines, &mut out, package);
                record_indent = None;
                if line_mentions_package(line, package) {
                    out.push(line);
                }
            } else {
                record_lines.push(line);
            }
        } else if line_mentions_package(line, package) {
            out.push(line);
        }
    }

    if record_indent.is_some() {
        flush_record(&mut record_lines, &mut out, package);
    }

    out.join("\n")
}

fn flush_record<'a>(lines: &mut Vec<&'a str>, dest: &mut Vec<&'a str>, package: &str) {
    if lines
        .first()
        .is_some_and(|hdr| line_mentions_package(hdr, package))
    {
        dest.extend(lines.iter().copied());
    }
    lines.clear();
}

fn line_mentions_package(line: &str, package: &str) -> bool {
    let is_boundary = |b: u8| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(offset) = line[start..].find(package) {
        let idx = start + offset;
        let end = idx + package.len();
        let left_ok = idx == 0 || is_boundary(bytes[idx - 1]);
        let right_ok = end == bytes.len() || is_boundary(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}
