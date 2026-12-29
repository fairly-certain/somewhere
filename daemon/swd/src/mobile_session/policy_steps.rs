//! Strict duplicate-key-rejecting JSON parsing, nested batch/flow policy enforcement, and
//! mutation classification for managed mobile sessions.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

use super::MobileSessionGrant;
use super::policy::{allows_open_url, allows_package, has_cap, require_cap};

const BATCH_MAX_STEPS: usize = 32;
const FLOW_MAX_STEPS: usize = 64;
const FLOW_MAX_JSON_BYTES: usize = 131_072;
const MAX_JSON_DEPTH: usize = 32;

/// Parses one JSON line strictly, rejecting duplicate object keys and excessive nesting.
pub(super) fn parse_strict_json(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("JSON payload must not be empty".into());
    }
    let mut de = serde_json::Deserializer::from_str(trimmed);
    let value = StrictValue(0)
        .deserialize(&mut de)
        .map_err(|e| format!("invalid JSON: {e}"))?;
    de.end().map_err(|e| format!("trailing JSON data: {e}"))?;
    Ok(value)
}

struct StrictValue(usize);

impl<'de> DeserializeSeed<'de> for StrictValue {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        if self.0 > MAX_JSON_DEPTH {
            return Err(de::Error::custom("JSON nesting depth exceeded"));
        }
        deserializer.deserialize_any(StrictVisitor(self.0))
    }
}

struct StrictVisitor(usize);

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| de::Error::custom("non-finite JSON number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValue(self.0 + 1))? {
            out.push(elem);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            let val = map.next_value_seed(StrictValue(self.0 + 1))?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}

pub(super) fn check_batch_policy(
    grant: &MobileSessionGrant,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), (&'static str, String)> {
    let steps_raw = obj.get("steps_json").and_then(Value::as_str).ok_or((
        "PolicyBlocked",
        "run_batch missing string 'steps_json'".into(),
    ))?;
    let parsed = parse_strict_json(steps_raw).map_err(|e| ("PolicyBlocked", e))?;
    let steps = parsed.as_array().ok_or((
        "PolicyBlocked",
        "batch steps_json must be a JSON array".into(),
    ))?;
    if steps.is_empty() || steps.len() > BATCH_MAX_STEPS {
        return Err((
            "PolicyBlocked",
            format!("batch must contain between 1 and {BATCH_MAX_STEPS} steps"),
        ));
    }
    for (idx, step) in steps.iter().enumerate() {
        let step_obj = step.as_object().ok_or((
            "PolicyBlocked",
            format!("batch step {idx} must be an object"),
        ))?;
        let op = step_obj.get("op").and_then(Value::as_str).ok_or((
            "PolicyBlocked",
            format!("batch step {idx} missing string 'op'"),
        ))?;
        check_step_op(grant, "batch", idx, op, step_obj, false)?;
    }
    if obj.get("capture_on_error").and_then(Value::as_bool) == Some(true) {
        require_cap(grant, "observe", "run_batch (capture_on_error)")?;
    }
    Ok(())
}

pub(super) fn check_replay_flow_policy(
    grant: &MobileSessionGrant,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), (&'static str, String)> {
    if obj
        .get("flow_file")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return Err((
            "PolicyBlocked",
            "flow_file is disabled in managed session mode; pass inline flow_json".into(),
        ));
    }
    let flow_raw = obj.get("flow_json").and_then(Value::as_str).ok_or((
        "PolicyBlocked",
        "replay_flow missing string 'flow_json'".into(),
    ))?;
    if flow_raw.trim().len() > FLOW_MAX_JSON_BYTES {
        return Err((
            "PolicyBlocked",
            format!("replay flow JSON exceeds {FLOW_MAX_JSON_BYTES} bytes"),
        ));
    }
    let parsed = parse_strict_json(flow_raw).map_err(|e| ("PolicyBlocked", e))?;
    let root = parsed
        .as_object()
        .ok_or(("PolicyBlocked", "replay flow must be a JSON object".into()))?;
    if root.get("version").and_then(Value::as_i64) != Some(1) {
        return Err((
            "PolicyBlocked",
            "replay flow 'version' must be integer 1".into(),
        ));
    }
    let steps = root
        .get("steps")
        .and_then(Value::as_array)
        .ok_or(("PolicyBlocked", "replay flow missing 'steps' array".into()))?;
    if steps.is_empty() || steps.len() > FLOW_MAX_STEPS {
        return Err((
            "PolicyBlocked",
            format!("replay flow must contain between 1 and {FLOW_MAX_STEPS} steps"),
        ));
    }
    for (idx, step) in steps.iter().enumerate() {
        let step_obj = step.as_object().ok_or((
            "PolicyBlocked",
            format!("flow step {idx} must be an object"),
        ))?;
        let op = step_obj.get("op").and_then(Value::as_str).ok_or((
            "PolicyBlocked",
            format!("flow step {idx} missing string 'op'"),
        ))?;
        check_step_op(grant, "flow", idx, op, step_obj, true)?;
    }
    let needs_obs = obj.get("capture_on_error").and_then(Value::as_bool) == Some(true)
        || obj
            .get("bundle_on_error")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
    if needs_obs {
        require_cap(
            grant,
            "observe",
            "replay_flow (capture_on_error/bundle_on_error)",
        )?;
    }
    Ok(())
}

fn check_step_op(
    grant: &MobileSessionGrant,
    kind: &str,
    idx: usize,
    op: &str,
    step_obj: &serde_json::Map<String, Value>,
    is_flow: bool,
) -> Result<(), (&'static str, String)> {
    match op {
        "launch" => {
            if !has_cap(grant, "app_lifecycle") {
                return Err((
                    "PolicyBlocked",
                    format!("{kind} step {idx} (launch) requires 'app_lifecycle' capability"),
                ));
            }
            let pkg = step_obj.get("package").and_then(Value::as_str).ok_or((
                "PolicyBlocked",
                format!("{kind} step {idx} (launch) missing string 'package'"),
            ))?;
            if !allows_package(grant, pkg) {
                return Err((
                    "PolicyBlocked",
                    format!("{kind} step {idx} package '{pkg}' is not in allowed_packages"),
                ));
            }
            Ok(())
        }
        "open" => {
            if !has_cap(grant, "open_action") {
                return Err((
                    "PolicyBlocked",
                    format!("{kind} step {idx} (open) requires 'open_action' capability"),
                ));
            }
            let url = step_obj.get("url").and_then(Value::as_str).ok_or((
                "PolicyBlocked",
                format!("{kind} step {idx} (open) missing string 'url'"),
            ))?;
            if !allows_open_url(grant, url) {
                return Err((
                    "PolicyBlocked",
                    format!("{kind} step {idx} url '{url}' does not match allowed_open_prefixes"),
                ));
            }
            Ok(())
        }
        "tap" | "swipe" | "key" | "text" | "semantic" if !is_flow => {
            require_step_cap(grant, kind, idx, op, "control")
        }
        "tap" | "long_press" | "fill" | "scroll_to" | "key" if is_flow => {
            require_step_cap(grant, kind, idx, op, "control")
        }
        "ui" | "shot" | "wait" if !is_flow => require_step_cap(grant, kind, idx, op, "observe"),
        "wait_for" | "wait_idle" | "wait_change" | "assert_present" | "assert_gone" if is_flow => {
            require_step_cap(grant, kind, idx, op, "observe")
        }
        _ => Err((
            "PolicyBlocked",
            format!("{kind} step {idx} has unsupported op '{op}' in managed session"),
        )),
    }
}

fn require_step_cap(
    grant: &MobileSessionGrant,
    kind: &str,
    idx: usize,
    op: &str,
    cap: &str,
) -> Result<(), (&'static str, String)> {
    if has_cap(grant, cap) {
        Ok(())
    } else {
        Err((
            "PolicyBlocked",
            format!("{kind} step {idx} ({op}) requires '{cap}' capability"),
        ))
    }
}

/// Returns `true` when `tool` can mutate device state (used for `AmbiguousDispatch` tracking).
pub fn is_mutating_tool_call(tool: &str, request: &Value) -> bool {
    if request
        .as_object()
        .and_then(|o| o.get("dry_run"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return false;
    }
    match tool {
        "list_devices" | "device_info" | "ui_tree" | "screenshot" | "wait_for" | "wait_idle"
        | "wait_change" | "get_logs" | "app_state" | "bundle_failure" => false,
        "device_control" => request.get("action").and_then(Value::as_str) != Some("list"),
        "virtual_display" => request.get("action").and_then(Value::as_str) != Some("list"),
        "tap" | "swipe" | "type_text" | "press_key" | "open_url" | "launch_app" | "act"
        | "act_and_observe" => true,
        "run_batch" => steps_contain_mutation(
            request
                .get("steps_json")
                .and_then(Value::as_str)
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .as_ref()
                .and_then(Value::as_array),
            &["launch", "open", "tap", "swipe", "key", "text", "semantic"],
        ),
        "replay_flow" => steps_contain_mutation(
            request
                .get("flow_json")
                .and_then(Value::as_str)
                .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                .as_ref()
                .and_then(|v| v.get("steps"))
                .and_then(Value::as_array),
            &[
                "launch",
                "open",
                "tap",
                "long_press",
                "fill",
                "scroll_to",
                "key",
            ],
        ),
        _ => true,
    }
}

fn steps_contain_mutation(steps: Option<&Vec<Value>>, mutating_ops: &[&str]) -> bool {
    let Some(steps) = steps else {
        return true;
    };
    steps.iter().any(|s| {
        s.get("op")
            .and_then(Value::as_str)
            .is_some_and(|op| mutating_ops.contains(&op))
    })
}
