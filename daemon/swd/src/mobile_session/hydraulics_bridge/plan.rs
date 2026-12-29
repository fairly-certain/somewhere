//! Argument validation and safe `argv` planning for `ui_tree`, `act`, and `wait` calls.

use serde_json::Value;

use super::super::backend::ToolBackendError;
use super::super::backend_plan::opt_str;
use super::super::policy::has_ascii_ctl_byte;
use super::{MAX_LONG_PRESS_MS, MAX_WAIT_TIMEOUT_MS, MIN_LONG_PRESS_MS, MIN_WAIT_TIMEOUT_MS};

pub(in crate::mobile_session) fn extract_display_id(
    request: &Value,
) -> Result<u64, ToolBackendError> {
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

pub(in crate::mobile_session) fn push_if_tag(
    args: &mut Vec<String>,
    request: &Value,
) -> Result<(), ToolBackendError> {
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

pub(in crate::mobile_session) fn plan_ui_tree(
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

pub(in crate::mobile_session) fn plan_act(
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

pub(in crate::mobile_session) fn req_timeout_ms_range(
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

pub(in crate::mobile_session) fn plan_wait(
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

pub(in crate::mobile_session) fn plan_expect_wait(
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
