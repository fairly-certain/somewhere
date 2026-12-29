//! Paired machine suspend and resume routes.

use std::path::Path as StdPath;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde_json::Value;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::wire::{
    DiskGenerationRecord, LaunchAttempt, LaunchProcess, ResumeRecord, StartRequest,
    SuspensionRecord, VolumeCheckpoint,
};
use sw_machined_drivers::DEFAULT_STORAGE_POOL;
use sw_machined_store::{DiskGenerationMemberRow, LaunchBindings, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::machines::{build_launch_plan, ensure_host_identity_for_machine};
use crate::routes::network::ensure_network_lease_for_machine;
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/machine-suspensions", get(list_suspensions))
        .route("/v1/machines/{id}/suspend", post(suspend_machine))
        .route(
            "/v1/machine-suspensions/{id}/abandon",
            post(abandon_suspension),
        )
        .route("/v1/machine-resumes", get(list_resumes))
        .route("/v1/machines/{id}/resume", post(resume_machine))
}

async fn list_suspensions(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<SuspensionRecord> = state.list_table_records("machine_suspensions", "id")?;
    json_ok(&items)
}

async fn suspend_machine(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StartRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-suspension-request",
        "expected a typed suspend request",
    )?;
    let susp = run_blocking(move || run_suspend(&state, &id, &req.request_id, actor)).await?;
    json_ok(&susp)
}

fn run_suspend(
    state: &AppState,
    id: &str,
    request_id: &str,
    actor: u32,
) -> ServerResult<SuspensionRecord> {
    require_id_or_404(id, "machine-not-found", "no such machine")?;
    if !is_hex_id(request_id) {
        return Err(ServerError::bad_request(
            "invalid-suspension-request",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let machine = state
        .store
        .get_machine(id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let attempt = state
        .store
        .latest_launch_for_machine(id)?
        .ok_or_else(|| ServerError::conflict("machine-not-running", "no launch to suspend"))?;
    if matches!(attempt.stage.as_str(), "stopped" | "exited" | "failed") {
        return Err(ServerError::conflict(
            "machine-not-running",
            "machine must be running to suspend",
        ));
    }
    let layout = attempt
        .plan
        .as_ref()
        .and_then(|p| p.storage_layout.as_deref().cloned())
        .or(state.store.get_machine_storage_head(id)?)
        .ok_or_else(|| {
            ServerError::conflict("storage-unavailable", "machine has no bound storage layout")
        })?;
    let pool = state.store.get_storage_pool()?.ok_or_else(|| {
        ServerError::conflict("storage-unavailable", "storage pool not initialized")
    })?;
    let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);

    let susp_id = random_hex_id();
    let capture_id = random_hex_id();
    let checkpoint_request_id = random_hex_id();
    let now = state.clock.now();

    // Journal at 'capturing' BEFORE pausing the VM.
    let mut susp = SuspensionRecord {
        id: susp_id.clone(),
        machine: machine.clone(),
        source: attempt.clone(),
        actor_uid: actor,
        request_id: request_id.to_owned(),
        stage: "capturing".to_owned(),
        capture_id: capture_id.clone(),
        checkpoint_request_id: checkpoint_request_id.clone(),
        generation: None,
        error_code: None,
        error_detail: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_suspension(&susp, Some("held"))?;

    let artifacts = match (|| -> ServerResult<_> {
        state.drivers.snapshots.pause_vm(&attempt)?;
        Ok(state
            .drivers
            .snapshots
            .create_snapshot(&attempt, &capture_id, &susp_id)?)
    })() {
        Ok(a) => a,
        Err(err) => {
            susp.stage = "abandoned".to_owned();
            susp.error_code = Some(err.body.code.clone());
            susp.error_detail = Some(err.body.message.clone());
            susp.updated_at = state.clock.now();
            let _ = state.store.upsert_suspension(&susp, Some("released"));
            return Err(err);
        }
    };

    let artifacts_json = serde_json::to_value(&artifacts).unwrap_or_default();
    state
        .store
        .upsert_memory_capture(&capture_id, &susp_id, id, "ready", &artifacts_json)?;

    susp.stage = "captured".to_owned();
    susp.updated_at = state.clock.now();
    state.store.upsert_suspension(&susp, Some("held"))?;

    susp.stage = "checkpointing".to_owned();
    susp.updated_at = state.clock.now();
    state.store.upsert_suspension(&susp, Some("held"))?;

    let gen_id = random_hex_id();
    let mut disk_gen = DiskGenerationRecord {
        seal_id: None,
        suspension_id: Some(susp_id.clone()),
        id: gen_id.clone(),
        machine,
        layout: layout.clone(),
        actor_uid: actor,
        request_id: checkpoint_request_id,
        stage: "planned".to_owned(),
        snapshots: Vec::new(),
        error_code: None,
        created_at: now,
        updated_at: state.clock.now(),
    };
    state.store.upsert_disk_generation(&disk_gen, &[])?;

    let members_src = state.store.list_layout_members(&layout.id)?;
    let mut members = Vec::with_capacity(members_src.len());
    let mut snapshots = Vec::with_capacity(members_src.len());
    for m in &members_src {
        let vol_id = m.root_id.as_deref().or(m.data_id.as_deref()).unwrap_or("");
        let snap_id = random_hex_id();
        let ds = format!("{pool_name}/machines/{vol_id}");
        let guid = state
            .drivers
            .storage
            .snapshot_zvol(pool_name, &ds, &snap_id)?;
        members.push(DiskGenerationMemberRow {
            id: snap_id.clone(),
            generation_id: gen_id.clone(),
            machine_id: id.to_owned(),
            layout_id: layout.id.clone(),
            position: m.position,
            snapshot_guid: Some(guid.clone()),
        });
        snapshots.push(VolumeCheckpoint {
            id: snap_id,
            guid: Some(guid),
        });
    }

    disk_gen.snapshots = snapshots;
    disk_gen.stage = "ready".to_owned();
    disk_gen.updated_at = state.clock.now();
    state.store.upsert_disk_generation(&disk_gen, &members)?;

    let saved_json = serde_json::json!({
        "id": susp_id,
        "machine_id": id,
        "disk_generation_id": gen_id,
        "capture_id": capture_id,
        "memory": artifacts_json,
        "disk_generation": disk_gen,
    });
    state.store.insert_saved_generation(
        &susp_id,
        id,
        None,
        Some(&gen_id),
        &capture_id,
        &saved_json,
    )?;

    susp.stage = "ready".to_owned();
    susp.generation = Some(saved_json);
    susp.updated_at = state.clock.now();
    state.store.upsert_suspension(&susp, Some("held"))?;

    // Stop the paused source VMM so one_active_launch is free for resume.
    state.drivers.launcher.stop_attempt(&attempt, true)?;
    let obs = state.drivers.launcher.observe_attempt(&attempt)?;
    if !obs.inactive {
        return Err(ServerError::conflict(
            "stop-still-active",
            "suspended machine process remained active after capture",
        ));
    }
    let mut stopped_attempt = attempt;
    stopped_attempt.process = obs;
    stopped_attempt.desired = "stopped".to_owned();
    stopped_attempt.stage = "stopped".to_owned();
    stopped_attempt.forced_stop = true;
    stopped_attempt.stop_actor_uid = Some(actor);
    stopped_attempt.updated_at = state.clock.now();
    state.store.update_launch_attempt(&stopped_attempt, None)?;
    Ok(susp)
}

async fn abandon_suspension(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "suspension-not-found", "suspension not found")?;
    let mut susp = state
        .store
        .get_suspension(&id)?
        .ok_or_else(|| ServerError::not_found("suspension-not-found", "suspension not found"))?;
    susp.stage = "abandoned".to_owned();
    susp.updated_at = state.clock.now();
    state.store.upsert_suspension(&susp, Some("released"))?;
    json_ok(&susp)
}

async fn list_resumes(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<ResumeRecord> = state.list_table_records("machine_resumes", "id")?;
    json_ok(&items)
}

async fn resume_machine(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StartRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-resume-request",
        "expected a typed resume request",
    )?;
    let state_after = state.clone();
    let resume = run_blocking(move || run_resume(&state, &id, &req.request_id, actor)).await?;
    let _ = state_after.sync_broker_relays();
    json_ok(&resume)
}

fn run_resume(
    state: &AppState,
    id: &str,
    request_id: &str,
    actor: u32,
) -> ServerResult<ResumeRecord> {
    require_id_or_404(id, "machine-not-found", "no such machine")?;
    if !is_hex_id(request_id) {
        return Err(ServerError::bad_request(
            "invalid-resume-request",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let machine = state
        .store
        .get_machine(id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    if state.store.is_machine_retired(id)? {
        return Err(ServerError::conflict(
            "machine-retired",
            "cannot resume a retired machine",
        ));
    }
    let Some((saved_id, capture_id, saved_record)) = state.store.with_reader(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, capture_id, record FROM saved_generations WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        match rows.next() {
            Some(Ok((sid, cid, raw))) => {
                let val: Value = serde_json::from_slice(&raw)?;
                Ok(Some((sid, cid, val)))
            }
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    })?
    else {
        return Err(ServerError::conflict(
            "no-saved-generation",
            "machine has no saved generation to resume",
        ));
    };

    let mem_capture = state.store.get_memory_capture(&capture_id)?;
    let mem_path = mem_capture
        .as_ref()
        .or_else(|| saved_record.get("memory"))
        .and_then(|v| v.get("memory"))
        .and_then(|m| m.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state_path = mem_capture
        .as_ref()
        .or_else(|| saved_record.get("memory"))
        .and_then(|v| v.get("state"))
        .and_then(|s| s.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let identity = ensure_host_identity_for_machine(state, id, actor)?;
    let root = state
        .store
        .get_root_disk_for_machine(id)?
        .ok_or_else(|| ServerError::conflict("storage-unavailable", "machine has no root disk"))?;
    let layout = state.store.get_machine_storage_head(id)?.ok_or_else(|| {
        ServerError::conflict("storage-unavailable", "machine has no storage layout")
    })?;
    let lease = ensure_network_lease_for_machine(state, id, actor)?;

    let attempt_id = random_hex_id();
    let now = state.clock.now();
    let layout_sha = sha256_hex(&serde_json::to_vec(&layout).unwrap_or_default());
    let plan = build_launch_plan(
        state,
        &machine,
        &attempt_id,
        Some(root.clone()),
        Some(layout.clone()),
        Some(identity),
        lease.clone(),
        Vec::new(),
    )?;
    let mut attempt = LaunchAttempt {
        resume_generation_id: Some(saved_id.clone()),
        id: attempt_id.clone(),
        machine_id: id.to_owned(),
        request_id: request_id.to_owned(),
        actor_uid: actor,
        mode: "resume".to_owned(),
        stage: "planned".to_owned(),
        desired: "running".to_owned(),
        host_boot_id: state.host_boot_id(),
        plan: Some(plan),
        process: LaunchProcess::default(),
        forced_stop: false,
        stop_actor_uid: None,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    let bindings = LaunchBindings {
        root_id: Some(root.id),
        network_lease_id: lease.map(|l| l.id),
        storage_layout_id: Some(layout.id),
        storage_layout_sha256: Some(layout_sha),
    };
    let (created, _) = state.store.create_launch_attempt(&attempt, &bindings)?;
    attempt = created;

    let mut resume = ResumeRecord {
        clock_required: true,
        clock: None,
        id: random_hex_id(),
        machine_id: id.to_owned(),
        generation_id: saved_id.clone(),
        attempt_id: attempt.id.clone(),
        actor_uid: actor,
        request_id: request_id.to_owned(),
        stage: "planned".to_owned(),
        files: mem_capture.clone(),
        result: None,
        error_code: None,
        error_detail: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_resume(&resume)?;

    state.drivers.launcher.prepare_attempt(&attempt)?;
    attempt.stage = "prepared".to_owned();
    attempt.updated_at = state.clock.now();
    state.store.update_launch_attempt(&attempt, None)?;
    resume.stage = "prepared".to_owned();
    resume.updated_at = state.clock.now();
    state.store.upsert_resume(&resume)?;

    resume.stage = "loading".to_owned();
    resume.updated_at = state.clock.now();
    state.store.upsert_resume(&resume)?;
    state.drivers.snapshots.load_snapshot(
        &attempt,
        &saved_id,
        StdPath::new(&mem_path),
        StdPath::new(&state_path),
    )?;
    resume.stage = "loaded".to_owned();
    resume.updated_at = state.clock.now();
    state.store.upsert_resume(&resume)?;

    resume.stage = "executing".to_owned();
    resume.updated_at = state.clock.now();
    state.store.upsert_resume(&resume)?;
    state.drivers.snapshots.resume_vm(&attempt)?;
    state.drivers.snapshots.sync_guest_clock(&attempt)?;

    let proc_obs = state.drivers.launcher.observe_attempt(&attempt)?;
    attempt.process = proc_obs.clone();
    attempt.stage = if proc_obs.control_ready {
        "running".to_owned()
    } else {
        "starting".to_owned()
    };
    attempt.updated_at = state.clock.now();
    state.store.update_launch_attempt(&attempt, None)?;

    let proc_json = serde_json::to_value(&proc_obs).unwrap_or_default();
    state
        .store
        .put_resume_authority(&saved_id, &resume.id, &attempt.id, &proc_json)?;

    resume.clock = Some(serde_json::json!({
        "synced": true,
        "synced_at": state.clock.now().to_string(),
    }));
    resume.result = Some(attempt);
    resume.stage = "ready".to_owned();
    resume.updated_at = state.clock.now();
    state.store.upsert_resume(&resume)?;
    Ok(resume)
}
