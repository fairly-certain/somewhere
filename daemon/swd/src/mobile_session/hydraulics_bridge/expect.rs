//! Post-action `wait` response decoding and `expect` predicate evaluation against UI trees.

use std::time::Duration;

use serde_json::Value;

use super::super::backend::ToolBackendError;
use super::super::policy_steps::parse_strict_json;
use super::{HydraulicsRunner, map_hydraulics_error_object};

/// Executes a `hydraulics wait` call and distinguishes a genuine structured Hydraulics wait
/// timeout (`ok: false`, `code: "timeout"`, `matched: false`) from subprocess timeouts,
/// transport failures, or malformed JSON.
pub(in crate::mobile_session) async fn run_hydraulics_wait_step(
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
pub(in crate::mobile_session) fn ui_matches_expect(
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
