//! Execution coordinators for `act` / `act_and_observe`, `device_control`, `run_batch`,
//! and dry-run replies.

use serde_json::{Value, json};

use super::super::MobileSessionGrant;
use super::super::backend::{DispatchTracker, ToolBackendError};
use super::super::backend_plan::is_dry_run;
use super::expect::{run_hydraulics_wait_step, ui_matches_expect};
use super::plan::{plan_act, plan_expect_wait, plan_ui_tree};
use super::{HydraulicsRunner, call_timeout, run_hydraulics_json};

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

/// Dispatches an `act` or `act_and_observe` call, optionally running `expect` wait and `ui_tree`.
pub(in crate::mobile_session) async fn execute_act(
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
pub(in crate::mobile_session) async fn execute_device_control(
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
pub(in crate::mobile_session) async fn execute_batch(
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

pub(in crate::mobile_session) fn virtual_display_dry_run(
    grant: &MobileSessionGrant,
    planned_args: Vec<String>,
) -> Value {
    dry_run_reply(grant, "virtual_display", vec![planned_args])
}
