//! Failing-schedule readiness row builder shared between `swd` (default-Context receipt
//! writer) and `sw-transport` (live View read-time synthesis for non-default Contexts).
//!
//! Keeping non-default Context failing schedules out of the daemon's default-Context
//! `readiness.check.daemon.v1` receipt prevents `GET /v1/operations/<id>` and
//! `GET /v1/views/operations` from leaking private Context diagnostics (`last_message`,
//! capability, operation ID) to default-Context readers.

use std::collections::BTreeSet;

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_core::Daemon;
use sw_kernel::{ContextId, FailingSchedule};

const SUBJECT: &str = "daemon";

/// Base order used for live-synthesized non-default Context failing schedule rows at View
/// read time (placed after module condition rows at order 900).
const LIVE_SCHEDULE_ORDER_BASE: usize = 950;

/// Builds the structured `daemon#schedule:...` readiness row for one failing schedule.
/// Non-default Context schedules are scoped with `@<context>` so identical
/// `(capability, instance)` failures in different Contexts never overwrite each other.
pub fn failing_schedule_row(sched: &FailingSchedule, order: usize) -> Value {
    let base_step = match sched.instance.as_deref() {
        Some(inst) => format!("schedule:{}:{inst}", sched.capability),
        None => format!("schedule:{}", sched.capability),
    };
    let step = if sched.context.is_default() {
        base_step
    } else {
        format!("{base_step}@{}", sched.context)
    };
    let reason_str = sched
        .last_reason
        .as_ref()
        .map(|r| r.as_str())
        .unwrap_or("unknown");
    let mut row = Map::new();
    row.insert("key".into(), json!(format!("{SUBJECT}#{step}")));
    row.insert("subject".into(), json!(SUBJECT));
    row.insert("step".into(), json!(step));
    row.insert("order".into(), json!(order));
    row.insert("holds".into(), json!(false));
    row.insert(
        "detail".into(),
        json!(format!(
            "{} failed {} times consecutively (last reason: {reason_str}).",
            sched.capability, sched.consecutive_failures
        )),
    );
    row.insert("fix".into(), Value::Null);
    row.insert("operation".into(), json!(sched.operation.to_string()));
    row.insert("capability".into(), json!(sched.capability.as_str()));
    row.insert("context".into(), json!(sched.context.as_str()));
    if let Some(inst) = &sched.instance {
        row.insert("instance".into(), json!(inst));
    }
    row.insert(
        "consecutive_failures".into(),
        json!(sched.consecutive_failures),
    );
    if let Some(reason) = &sched.last_reason {
        row.insert("last_reason".into(), json!(reason.as_str()));
    }
    if let Some(msg) = &sched.last_message {
        row.insert("last_message".into(), json!(msg));
    }
    if let Some(at) = sched.last_failure_at {
        row.insert("last_failure_at".into(), json!(at));
    }
    if let Some(next_at) = sched.next_at {
        row.insert("next_at".into(), json!(next_at));
    }
    Value::Object(row)
}

/// Synthesizes wrapped readiness View rows for non-default Context failing schedules at
/// View read time. Short-circuits immediately with zero kernel calls when reading only the
/// default Context.
pub async fn non_default_context_schedule_rows(
    daemon: &Daemon,
    context: &ContextId,
    all_contexts: bool,
    now: Timestamp,
) -> Vec<Value> {
    if !all_contexts && context.is_default() {
        return Vec::new();
    }
    let failing = daemon.failing_schedules().await.unwrap_or_default();
    failing
        .into_iter()
        .filter(|s| !s.context.is_default() && (all_contexts || s.context == *context))
        .enumerate()
        .map(|(idx, sched)| {
            let observed_at = sched.last_failure_at.unwrap_or(now).to_string();
            json!({
                "current": failing_schedule_row(&sched, LIVE_SCHEDULE_ORDER_BASE + idx),
                "observed_at": observed_at,
                "freshness": "current",
            })
        })
        .collect()
}

/// Appends synthesized readiness schedule rows whose `/current/key` is not already present
/// in `target`.
pub(crate) fn merge_unique_rows(target: &mut Vec<Value>, extra: Vec<Value>) {
    if extra.is_empty() {
        return;
    }
    let mut seen: BTreeSet<String> = target
        .iter()
        .filter_map(|r| {
            r.pointer("/current/key")
                .or_else(|| r.get("key"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    for row in extra {
        let key = row
            .pointer("/current/key")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if key.is_empty() || seen.insert(key.to_owned()) {
            target.push(row);
        }
    }
}
