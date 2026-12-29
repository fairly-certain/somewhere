//! Machine start, stop, canary, and destroy lifecycle routes.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::post;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::wire::{
    DestroyRequest, DestructionReservationRecord, LaunchAttempt, LaunchProcess,
    MachineDestructionReceipt, MachineRetirement, StartRequest, StopReceipt, StopRequest,
};
use sw_machined_store::{LaunchBindings, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::cleanup::{
    cleanup_machine_account, cleanup_machine_files, cleanup_machine_network,
    cleanup_machine_storage, make_cleanup_record, retire_machine_processes,
};
use crate::routes::machines::{build_launch_plan, ensure_host_identity_for_machine};
use crate::routes::network::ensure_network_lease_for_machine;
use crate::routes::storage::ensure_root_disk_and_layout;
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

const START_OBSERVE_ATTEMPTS: usize = 3;
const START_OBSERVE_BACKOFF: jiff::SignedDuration = jiff::SignedDuration::from_millis(50);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/machines/{id}/start", post(start_machine))
        .route("/v1/machines/{id}/stop", post(stop_machine))
        .route("/v1/machines/{id}/canary-start", post(canary_start))
        .route("/v1/machines/{id}/canary-stop", post(canary_stop))
        .route("/v1/machines/{id}/destroy", post(destroy_machine))
}

async fn start_machine(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StartRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-cold-machine-request",
        "expected a typed start request",
    )?;
    let state_after = state.clone();
    let attempt = run_start(&state, &id, &req.request_id, actor, "machine").await?;
    let _ = state_after.sync_broker_relays();
    json_ok(&attempt)
}

async fn canary_start(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StartRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-launch-request",
        "expected a typed canary start request",
    )?;
    let attempt = run_start(&state, &id, &req.request_id, actor, "canary").await?;
    json_ok(&attempt)
}

fn fail_attempt(state: &AppState, attempt: &mut LaunchAttempt, error_code: String) {
    attempt.stage = "failed".to_owned();
    attempt.error_code = Some(error_code);
    attempt.updated_at = state.clock.now();
    let _ = state.store.update_launch_attempt(attempt, None);
}

pub(crate) async fn run_start(
    state: &AppState,
    machine_id: &str,
    request_id: &str,
    actor: u32,
    mode: &str,
) -> ServerResult<LaunchAttempt> {
    let st = state.clone();
    let mid = machine_id.to_owned();
    let rid = request_id.to_owned();
    let m = mode.to_owned();
    let (mut attempt, settled) =
        run_blocking(move || start_attempt_phase(&st, &mid, &rid, actor, &m)).await?;
    if settled {
        return Ok(attempt);
    }

    let mut last_obs = None;
    for idx in 0..START_OBSERVE_ATTEMPTS {
        let st_obs = state.clone();
        let att_obs = attempt.clone();
        let obs_res =
            run_blocking(move || Ok(st_obs.drivers.launcher.observe_attempt(&att_obs))).await?;
        match obs_res {
            Ok(obs) => {
                if obs.inactive {
                    attempt.process = obs;
                    let st_f = state.clone();
                    let mut att_f = attempt.clone();
                    let _ = run_blocking(move || {
                        fail_attempt(&st_f, &mut att_f, "launch-inactive".to_owned());
                        Ok(())
                    })
                    .await;
                    return Err(ServerError::conflict(
                        "launch-inactive",
                        "machine process exited before becoming ready",
                    ));
                }
                if obs.control_ready {
                    attempt.process = obs;
                    attempt.stage = "running".to_owned();
                    attempt.updated_at = state.clock.now();
                    let st_u = state.clone();
                    let att_u = attempt.clone();
                    run_blocking(move || {
                        st_u.store.update_launch_attempt(&att_u, None)?;
                        Ok(())
                    })
                    .await?;
                    return Ok(attempt);
                }
                last_obs = Some(obs);
            }
            Err(err) => {
                if idx + 1 == START_OBSERVE_ATTEMPTS {
                    let srv_err = ServerError::from(err);
                    let code = srv_err.body.code.clone();
                    let st_f = state.clone();
                    let mut att_f = attempt.clone();
                    let _ = run_blocking(move || {
                        fail_attempt(&st_f, &mut att_f, code);
                        Ok(())
                    })
                    .await;
                    return Err(srv_err);
                }
            }
        }
        if idx + 1 < START_OBSERVE_ATTEMPTS {
            state.clock.sleep(START_OBSERVE_BACKOFF).await;
        }
    }

    if let Some(obs) = last_obs {
        attempt.process = obs;
    }
    let st_f = state.clone();
    let mut att_f = attempt.clone();
    let _ = run_blocking(move || {
        fail_attempt(&st_f, &mut att_f, "guest-control-not-ready".to_owned());
        Ok(())
    })
    .await;
    Err(ServerError::conflict(
        "guest-control-not-ready",
        "machine started but guest control did not become ready",
    ))
}

fn start_attempt_phase(
    state: &AppState,
    machine_id: &str,
    request_id: &str,
    actor: u32,
    mode: &str,
) -> ServerResult<(LaunchAttempt, bool)> {
    require_id_or_404(machine_id, "machine-not-found", "no such machine")?;
    if !is_hex_id(request_id) {
        return Err(ServerError::bad_request(
            "invalid-launch-request",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let machine = state
        .store
        .get_machine(machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    if state.store.is_machine_retired(machine_id)? {
        return Err(ServerError::conflict(
            "machine-retired",
            "cannot start a retired machine",
        ));
    }
    if let Some(existing) = state
        .store
        .get_launch_attempt_by_request(actor, request_id)?
    {
        if existing.machine_id != machine_id {
            return Err(ServerError::conflict(
                "launch-conflict",
                "request_id already used for another machine",
            ));
        }
        return Ok((existing, true));
    }
    if let Some(latest) = state.store.latest_launch_for_machine(machine_id)?
        && matches!(latest.stage.as_str(), "starting" | "running" | "prepared")
        && let Ok(proc_obs) = state.drivers.launcher.observe_attempt(&latest)
        && !proc_obs.inactive
    {
        return Ok((latest, true));
    }

    let identity = ensure_host_identity_for_machine(state, machine_id, actor)?;
    let (root, layout) = ensure_root_disk_and_layout(state, &machine, actor)?;
    let lease = ensure_network_lease_for_machine(state, machine_id, actor)?;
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
        resume_generation_id: None,
        id: attempt_id,
        machine_id: machine_id.to_owned(),
        request_id: request_id.to_owned(),
        actor_uid: actor,
        mode: mode.to_owned(),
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
    let (created, already) = state.store.create_launch_attempt(&attempt, &bindings)?;
    if already {
        return Ok((created, true));
    }
    attempt = created;

    if let Err(err) = state.drivers.launcher.prepare_attempt(&attempt) {
        let srv_err = ServerError::from(err);
        fail_attempt(state, &mut attempt, srv_err.body.code.clone());
        return Err(srv_err);
    }
    attempt.stage = "prepared".to_owned();
    attempt.updated_at = state.clock.now();
    if let Err(err) = state.store.update_launch_attempt(&attempt, None) {
        let srv_err = ServerError::from(err);
        fail_attempt(state, &mut attempt, srv_err.body.code.clone());
        return Err(srv_err);
    }

    if let Err(err) = state.drivers.launcher.start_attempt(&attempt) {
        let srv_err = ServerError::from(err);
        fail_attempt(state, &mut attempt, srv_err.body.code.clone());
        return Err(srv_err);
    }
    attempt.stage = "starting".to_owned();
    attempt.updated_at = state.clock.now();
    let _ = state.store.update_launch_attempt(&attempt, None);
    Ok((attempt, false))
}

async fn stop_machine(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StopRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-cold-machine-request",
        "expected a typed stop request",
    )?;
    let state_after = state.clone();
    let receipt = run_blocking(move || run_stop(&state, &id, req.force, actor)).await?;
    let _ = state_after.sync_broker_relays();
    json_ok(&receipt)
}

async fn canary_stop(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StopRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-launch-request",
        "expected a typed canary stop request",
    )?;
    let receipt = run_blocking(move || run_stop(&state, &id, req.force, actor)).await?;
    json_ok(&receipt)
}

pub(crate) fn run_stop(
    state: &AppState,
    machine_id: &str,
    force: bool,
    actor: u32,
) -> ServerResult<StopReceipt> {
    require_id_or_404(machine_id, "machine-not-found", "no such machine")?;
    let _ = state
        .store
        .get_machine(machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let Some(mut attempt) = state.store.latest_launch_for_machine(machine_id)? else {
        return Ok(StopReceipt {
            machine_id: machine_id.to_owned(),
            launch: None,
        });
    };
    if matches!(attempt.stage.as_str(), "stopped" | "exited" | "failed") {
        return Ok(StopReceipt {
            machine_id: machine_id.to_owned(),
            launch: None,
        });
    }
    state.drivers.launcher.stop_attempt(&attempt, force)?;
    let proc_obs = state.drivers.launcher.observe_attempt(&attempt)?;
    if !proc_obs.inactive {
        return Err(ServerError::conflict(
            "stop-still-active",
            "machine process is still active after stop",
        ));
    }
    attempt.process = proc_obs;
    attempt.desired = "stopped".to_owned();
    attempt.stage = "stopped".to_owned();
    attempt.forced_stop = force;
    attempt.stop_actor_uid = Some(actor);
    attempt.updated_at = state.clock.now();
    state.store.update_launch_attempt(&attempt, None)?;
    Ok(StopReceipt {
        machine_id: machine_id.to_owned(),
        launch: Some(attempt),
    })
}

async fn destroy_machine(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: DestroyRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "machine-destruction-invalid",
        "expected a typed destruction request",
    )?;
    let receipt = run_blocking(move || run_destroy(&state, &id, req, actor)).await?;
    json_ok(&receipt)
}

fn run_destroy(
    state: &AppState,
    id: &str,
    req: DestroyRequest,
    actor: u32,
) -> ServerResult<MachineDestructionReceipt> {
    require_id_or_404(id, "machine-not-found", "no such machine")?;
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "machine-destruction-invalid",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let machine = state
        .store
        .get_machine(id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    if let Some(existing) = state.store.get_machine_retirement(id)? {
        return Ok(MachineDestructionReceipt {
            retirement: existing,
            force: req.force,
        });
    }
    if req.force {
        let _ = run_stop(state, id, true, actor)?;
    } else if let Some(latest) = state.store.latest_launch_for_machine(id)?
        && !matches!(latest.stage.as_str(), "stopped" | "exited" | "failed")
    {
        return Err(ServerError::conflict(
            "machine-running",
            "stop the machine before destroying it or pass force=true",
        ));
    }

    let now = state.clock.now();
    let res = DestructionReservationRecord {
        disk_generations: state.store.list_disk_generations(Some(id))?,
        data_volumes: state.store.list_data_volumes(Some(id))?,
        id: random_hex_id(),
        request_id: req.request_id.clone(),
        actor_uid: actor,
        machine: machine.clone(),
        root: state.store.get_root_disk_for_machine(id)?,
        identity: state.store.get_host_identity(id)?,
        lease: state.store.get_network_lease_for_machine(id)?,
        attempt_ids: state
            .store
            .list_launches(Some(id))?
            .into_iter()
            .map(|a| a.id)
            .collect(),
        stage: "held".to_owned(),
        abandon_actor_uid: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_destruction_reservation(&res)?;

    retire_machine_processes(state, id, req.force, actor)?;
    let proc_ret = make_cleanup_record(state, id, actor, &req.request_id, "inactive");
    state.store.upsert_process_retirement(&proc_ret, &res.id)?;

    cleanup_machine_files(state, id)?;
    let files = make_cleanup_record(state, id, actor, &req.request_id, "ready");
    state.store.upsert_file_cleanup(&files, &proc_ret.id)?;

    cleanup_machine_network(state, id)?;
    let net = make_cleanup_record(state, id, actor, &req.request_id, "ready");
    state.store.upsert_network_cleanup(&net, &files.id)?;

    cleanup_machine_storage(state, id)?;
    let storage = make_cleanup_record(state, id, actor, &req.request_id, "ready");
    state.store.upsert_storage_cleanup(&storage, &net.id)?;

    cleanup_machine_account(state, id)?;
    let account = make_cleanup_record(state, id, actor, &req.request_id, "ready");
    state.store.upsert_account_cleanup(&account, &storage.id)?;

    let _ = state.store.clear_broker_channel(id);
    let _ = state.sync_broker_relays();

    let retirement = MachineRetirement {
        id: random_hex_id(),
        account_cleanup_id: account.id,
        reservation_id: res.id,
        machine,
        actor_uid: actor,
        request_id: req.request_id,
        retired_at: Some(now),
    };
    state.store.insert_machine_retirement(&retirement)?;
    Ok(MachineDestructionReceipt {
        retirement,
        force: req.force,
    })
}
