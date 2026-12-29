//! Argument validation and safe `argv` planning for `device_control`, `virtual_display`,
//! and `run_batch` calls.

use serde_json::Value;

use super::super::MobileSessionGrant;
use super::super::backend::ToolBackendError;
use super::super::backend_plan::{is_safe_shell_arg, opt_str};
use super::super::policy::is_valid_android_package;
use super::super::policy_steps::parse_strict_json;
use super::plan::{extract_display_id, push_if_tag, req_timeout_ms_range};
use super::{
    MAX_BATCH_TIMEOUT_MS, MAX_CLIPBOARD_BYTES, MAX_VDISPLAY_DIM, MAX_VDISPLAY_DPI,
    MAX_VDISPLAY_TTL_MS, MIN_BATCH_TIMEOUT_MS, MIN_VDISPLAY_DIM, MIN_VDISPLAY_DPI,
};

pub(in crate::mobile_session) fn plan_device_control(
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

pub(in crate::mobile_session) fn plan_virtual_display(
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

pub(in crate::mobile_session) fn plan_display_list(serial: &str) -> Vec<String> {
    vec![
        "display".into(),
        "list".into(),
        "--serial".into(),
        serial.to_owned(),
        "--json".into(),
    ]
}

pub(in crate::mobile_session) fn extract_owned_lease_ids(
    list_reply: &Value,
    owner: &str,
) -> Vec<String> {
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

pub(in crate::mobile_session) fn plan_display_destroy(
    serial: &str,
    lease_id: &str,
    owner: &str,
) -> Vec<String> {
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

pub(in crate::mobile_session) fn plan_batch(
    serial: &str,
    request: &Value,
) -> Result<Vec<String>, ToolBackendError> {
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
