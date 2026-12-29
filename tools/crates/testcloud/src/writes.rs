//! Mutating HTTP handlers for machines and captures in `sw-testcloud`.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};
use sw_tools_core::ToolsError;
use sw_tools_core::atomic::ensure_dir;
use sw_tools_core::process::{CommandSpec, run_captured_outcome};

use crate::api::{
    AppState, check_existing_op, fail_state, fail_val, handle_write, prepare_write, query_first,
    record_and_save_op,
};
use crate::state::{Capture, Machine, copy_tree, resolve_machine_dir, valid_name};

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

pub(crate) async fn create_machine(
    AxumState(state): AxumState<AppState>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_write(state, "POST", uri, headers, body, |cloud, bytes| {
        let Ok(input) = serde_json::from_slice::<CreateBody>(bytes) else {
            return fail_val(
                StatusCode::BAD_REQUEST,
                "bad_request",
                r#"a create takes {"name": a-z, 0-9, ., _ and -, "labels": {}}"#,
            );
        };
        if !valid_name(&input.name) {
            return fail_val(
                StatusCode::BAD_REQUEST,
                "bad_request",
                r#"a create takes {"name": a-z, 0-9, ., _ and -, "labels": {}}"#,
            );
        }
        if cloud.state.machines.contains_key(&input.name) {
            return fail_val(
                StatusCode::CONFLICT,
                "name_taken",
                format!("{} is already a machine", input.name),
            );
        }
        let id = cloud.next_id("m-");
        let generation = cloud.changed();
        let disk = cloud.disks.join(&id);
        if let Err(e) = ensure_dir(&disk, 0o700) {
            return fail_val(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
        }
        let machine = Machine {
            id,
            name: input.name.clone(),
            state: "stopped".to_owned(),
            generation,
            labels: input.labels,
            created_at: (cloud.now)(),
        };
        let value = serde_json::to_value(&machine).unwrap_or(Value::Null);
        cloud.state.machines.insert(input.name, machine);
        (StatusCode::CREATED, value)
    })
    .await
}

pub(crate) async fn remove_machine(
    AxumState(state): AxumState<AppState>,
    AxumPath(name): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let gen_filter = query_first(&uri, "generation");
    handle_write(state, "DELETE", uri, headers, body, |cloud, _| {
        let Some(machine) = cloud.state.machines.get(&name).cloned() else {
            return fail_val(
                StatusCode::NOT_FOUND,
                "machine_absent",
                format!("no machine is named {name}"),
            );
        };
        if let Some(g) = gen_filter.as_deref()
            && !g.is_empty()
            && g != machine.generation.to_string()
        {
            return fail_state(
                StatusCode::CONFLICT,
                "generation_changed",
                format!("{} is at generation {}", machine.name, machine.generation),
                &machine.state,
            );
        }
        if machine.state == "running" {
            return fail_state(
                StatusCode::CONFLICT,
                "machine_running",
                format!("{} is running; stop it first", machine.name),
                &machine.state,
            );
        }
        cloud.changed();
        cloud.state.machines.remove(&machine.name);
        let _ = fs::remove_dir_all(cloud.disks.join(&machine.id));
        (
            StatusCode::OK,
            serde_json::to_value(&machine).unwrap_or(Value::Null),
        )
    })
    .await
}

pub(crate) async fn start_machine(
    AxumState(state): AxumState<AppState>,
    AxumPath(name): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    transition_machine(state, name, "running", uri, headers, body).await
}

pub(crate) async fn stop_machine(
    AxumState(state): AxumState<AppState>,
    AxumPath(name): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    transition_machine(state, name, "stopped", uri, headers, body).await
}

async fn transition_machine(
    state: AppState,
    name: String,
    to: &'static str,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_write(state, "POST", uri, headers, body, |cloud, _| {
        let Some(existing_state) = cloud.state.machines.get(&name).map(|m| m.state.clone()) else {
            return fail_val(
                StatusCode::NOT_FOUND,
                "machine_absent",
                format!("no machine is named {name}"),
            );
        };
        let changed = existing_state != to;
        let next_gen = if changed { Some(cloud.changed()) } else { None };
        let Some(machine) = cloud.state.machines.get_mut(&name) else {
            return fail_val(
                StatusCode::NOT_FOUND,
                "machine_absent",
                format!("no machine is named {name}"),
            );
        };
        if let Some(g) = next_gen {
            machine.state = to.to_owned();
            machine.generation = g;
        }
        (
            StatusCode::OK,
            json!({ "machine": machine, "changed": changed }),
        )
    })
    .await
}

#[derive(Deserialize)]
struct RunBody {
    argv: Vec<String>,
    #[serde(default)]
    dir: String,
    #[serde(default)]
    timeout_seconds: i64,
}

pub(crate) async fn run_command(
    AxumState(state): AxumState<AppState>,
    AxumPath(name): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let req = match prepare_write("POST", uri, headers, body).await {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let spec = {
        let mut cloud = state.cloud.lock().await;
        if let Some(resp) = check_existing_op(&mut cloud, &req) {
            return resp;
        }
        let Ok(input) = serde_json::from_slice::<RunBody>(&req.body) else {
            let (status, answer) = fail_val(
                StatusCode::BAD_REQUEST,
                "bad_request",
                r#"a run takes {"argv": [...], "dir": a relative directory, "timeout_seconds": n}"#,
            );
            return record_and_save_op(&mut cloud, "POST", req, status, answer);
        };
        if input.argv.is_empty() {
            let (status, answer) = fail_val(
                StatusCode::BAD_REQUEST,
                "bad_request",
                r#"a run takes {"argv": [...], "dir": a relative directory, "timeout_seconds": n}"#,
            );
            return record_and_save_op(&mut cloud, "POST", req, status, answer);
        }
        let Some(machine) = cloud.state.machines.get(&name) else {
            let (status, answer) = fail_val(
                StatusCode::NOT_FOUND,
                "machine_absent",
                format!("no machine is named {name}"),
            );
            return record_and_save_op(&mut cloud, "POST", req, status, answer);
        };
        if machine.state != "running" {
            let (status, answer) = fail_state(
                StatusCode::CONFLICT,
                "not_running",
                format!("{} is {}; nothing ran", machine.name, machine.state),
                &machine.state,
            );
            return record_and_save_op(&mut cloud, "POST", req, status, answer);
        }
        let home = cloud.disks.join(&machine.id);
        let cwd = resolve_machine_dir(&home, &input.dir);
        if let Err(e) = ensure_dir(&cwd, 0o700) {
            let (status, answer) =
                fail_val(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
            return record_and_save_op(&mut cloud, "POST", req, status, answer);
        }
        let timeout_secs = if input.timeout_seconds <= 0 || input.timeout_seconds > 600 {
            60
        } else {
            input.timeout_seconds
        };
        let timeout = Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(60));
        CommandSpec::new(&input.argv[0])
            .args(&input.argv[1..])
            .cwd(cwd)
            .env_clear()
            .env("HOME", home)
            .env("PATH", "/usr/bin:/bin")
            .timeout(timeout)
            .cancel(Arc::clone(&state.shutdown_cancel))
    };

    let result = match tokio::runtime::Handle::current().runtime_flavor() {
        tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| run_captured_outcome(&spec, None))
        }
        _ => run_captured_outcome(&spec, None),
    };
    let (status, answer) = match result {
        Ok(outcome) => {
            let code = if (outcome.timed_out || outcome.cancelled) && outcome.output.code == 0 {
                -1
            } else {
                outcome.output.code
            };
            (
                StatusCode::OK,
                json!({
                    "status": code,
                    "stdout": String::from_utf8_lossy(&outcome.output.stdout),
                    "stderr": String::from_utf8_lossy(&outcome.output.stderr),
                }),
            )
        }
        Err(e @ ToolsError::Spawn { .. }) => {
            fail_val(StatusCode::BAD_REQUEST, "not_started", e.to_string())
        }
        Err(e) => fail_val(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string()),
    };

    let mut cloud = state.cloud.lock().await;
    if let Some(resp) = check_existing_op(&mut cloud, &req) {
        return resp;
    }
    record_and_save_op(&mut cloud, "POST", req, status, answer)
}

pub(crate) async fn create_capture(
    AxumState(state): AxumState<AppState>,
    AxumPath(name): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_write(state, "POST", uri, headers, body, |cloud, _| {
        let Some(machine) = cloud.state.machines.get(&name).cloned() else {
            return fail_val(
                StatusCode::NOT_FOUND,
                "machine_absent",
                format!("no machine is named {name}"),
            );
        };
        if machine.state == "running" {
            return fail_state(
                StatusCode::CONFLICT,
                "machine_running",
                format!(
                    "{} is running; a capture takes a stopped machine",
                    machine.name
                ),
                &machine.state,
            );
        }
        let id = cloud.next_id("c-");
        if let Err(e) = copy_tree(&cloud.disks.join(&machine.id), &cloud.disks.join(&id)) {
            return fail_val(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
        }
        cloud.changed();
        let capture = Capture {
            id: id.clone(),
            machine: machine.name,
            labels: machine.labels,
            created_at: (cloud.now)(),
        };
        let value = serde_json::to_value(&capture).unwrap_or(Value::Null);
        cloud.state.captures.insert(id, capture);
        (StatusCode::CREATED, value)
    })
    .await
}

#[derive(Deserialize)]
struct RestoreBody {
    name: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    in_place: bool,
    generation: Option<u64>,
}

pub(crate) async fn restore_capture(
    AxumState(state): AxumState<AppState>,
    AxumPath(id): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_write(state, "POST", uri, headers, body, |cloud, bytes| {
        let Ok(input) = serde_json::from_slice::<RestoreBody>(bytes) else {
            return fail_val(
                StatusCode::BAD_REQUEST,
                "bad_request",
                r#"a restore takes {"name": ..., "labels": {}} or {"name": ..., "in_place": true, "generation": n}"#,
            );
        };
        if !valid_name(&input.name) {
            return fail_val(
                StatusCode::BAD_REQUEST,
                "bad_request",
                r#"a restore takes {"name": ..., "labels": {}} or {"name": ..., "in_place": true, "generation": n}"#,
            );
        }
        if !cloud.state.captures.contains_key(&id) {
            return fail_val(
                StatusCode::NOT_FOUND,
                "capture_absent",
                format!("no capture is {id}"),
            );
        }
        let capture_dir = cloud.disks.join(&id);
        if input.in_place {
            let Some(existing) = cloud.state.machines.get(&input.name).cloned() else {
                return fail_val(
                    StatusCode::NOT_FOUND,
                    "machine_absent",
                    format!("no machine is named {}", input.name),
                );
            };
            if let Some(expected) = input.generation
                && expected != existing.generation
            {
                return fail_state(
                    StatusCode::CONFLICT,
                    "generation_changed",
                    format!(
                        "{} is at generation {}",
                        existing.name, existing.generation
                    ),
                    &existing.state,
                );
            }
            if existing.state == "running" {
                return fail_state(
                    StatusCode::CONFLICT,
                    "machine_running",
                    format!(
                        "{} is running; a restore in place takes a stopped machine",
                        existing.name
                    ),
                    &existing.state,
                );
            }
            if let Err(e) = copy_tree(&capture_dir, &cloud.disks.join(&existing.id)) {
                return fail_val(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
            }
            let next_gen = cloud.changed();
            let Some(machine) = cloud.state.machines.get_mut(&input.name) else {
                return fail_val(
                    StatusCode::NOT_FOUND,
                    "machine_absent",
                    format!("no machine is named {}", input.name),
                );
            };
            machine.generation = next_gen;
            return (
                StatusCode::OK,
                serde_json::to_value(machine).unwrap_or(Value::Null),
            );
        }
        if cloud.state.machines.contains_key(&input.name) {
            return fail_val(
                StatusCode::CONFLICT,
                "name_taken",
                format!("{} is already a machine", input.name),
            );
        }
        let machine_id = cloud.next_id("m-");
        if let Err(e) = copy_tree(&capture_dir, &cloud.disks.join(&machine_id)) {
            return fail_val(StatusCode::INTERNAL_SERVER_ERROR, "internal", e.to_string());
        }
        let generation = cloud.changed();
        let machine = Machine {
            id: machine_id,
            name: input.name.clone(),
            state: "stopped".to_owned(),
            generation,
            labels: input.labels,
            created_at: (cloud.now)(),
        };
        let value = serde_json::to_value(&machine).unwrap_or(Value::Null);
        cloud.state.machines.insert(input.name, machine);
        (StatusCode::CREATED, value)
    })
    .await
}

pub(crate) async fn retire_capture(
    AxumState(state): AxumState<AppState>,
    AxumPath(id): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    handle_write(state, "DELETE", uri, headers, body, |cloud, _| {
        let Some(capture) = cloud.state.captures.remove(&id) else {
            return fail_val(
                StatusCode::NOT_FOUND,
                "capture_absent",
                format!("no capture is {id}"),
            );
        };
        cloud.changed();
        let _ = fs::remove_dir_all(cloud.disks.join(&capture.id));
        (
            StatusCode::OK,
            serde_json::to_value(&capture).unwrap_or(Value::Null),
        )
    })
    .await
}
