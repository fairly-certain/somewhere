//! Machine destruction reservation and staged cleanup/retirement routes.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{CleanupRecord, DestructionReservationRecord, MachineRetirement};
use sw_machined_drivers::DEFAULT_STORAGE_POOL;
use sw_machined_store::is_hex_id;

use crate::error::{ServerError, ServerResult};
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/machine-destruction-reservations",
            get(list_destruction_reservations),
        )
        .route(
            "/v1/machines/{id}/destruction-reservations",
            post(create_destruction_reservation),
        )
        .route(
            "/v1/machine-destruction-reservations/{id}/abandon",
            post(abandon_destruction_reservation),
        )
        .route(
            "/v1/machine-destruction-reservations/{id}/retire-processes",
            post(retire_processes),
        )
        .route(
            "/v1/machine-process-retirements",
            get(list_process_retirements),
        )
        .route(
            "/v1/machine-process-retirements/{id}/file-cleanup",
            post(file_cleanup),
        )
        .route("/v1/machine-file-cleanups", get(list_file_cleanups))
        .route(
            "/v1/machine-file-cleanups/{id}/network-cleanup",
            post(network_cleanup),
        )
        .route("/v1/machine-network-cleanups", get(list_network_cleanups))
        .route(
            "/v1/machine-network-cleanups/{id}/storage-cleanup",
            post(storage_cleanup),
        )
        .route("/v1/machine-storage-cleanups", get(list_storage_cleanups))
        .route(
            "/v1/machine-storage-cleanups/{id}/account-cleanup",
            post(account_cleanup),
        )
        .route("/v1/machine-account-cleanups", get(list_account_cleanups))
        .route(
            "/v1/machine-account-cleanups/{id}/retirement",
            post(complete_retirement),
        )
        .route("/v1/machine-memory-cleanups", get(list_memory_cleanups))
        .route("/v1/machine-retirements", get(list_machine_retirements))
}

#[derive(Debug, Deserialize)]
struct StageReq {
    request_id: String,
    #[serde(default)]
    force: bool,
}

fn parse_stage_req(body: &Bytes) -> ServerResult<StageReq> {
    let req: StageReq = strict_json(
        body,
        SMALL_JSON_LIMIT,
        "machine-destruction-invalid",
        "expected a valid cleanup stage request",
    )?;
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "machine-destruction-invalid",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    Ok(req)
}

pub(crate) fn make_cleanup_record(
    state: &AppState,
    machine_id: &str,
    actor: u32,
    request_id: &str,
    stage: &str,
) -> CleanupRecord {
    let now = state.clock.now();
    CleanupRecord {
        id: random_hex_id(),
        machine_id: machine_id.to_owned(),
        actor_uid: actor,
        request_id: request_id.to_owned(),
        stage: stage.to_owned(),
        store: None,
        detail: None,
        error_code: None,
        created_at: now,
        updated_at: now,
    }
}

/// Stops any active launch attempts for `machine_id` and verifies they are inactive.
pub(crate) fn retire_machine_processes(
    state: &AppState,
    machine_id: &str,
    force: bool,
    actor: u32,
) -> ServerResult<()> {
    for mut attempt in state.store.list_launches(Some(machine_id))? {
        if matches!(attempt.stage.as_str(), "stopped" | "exited" | "failed") {
            continue;
        }
        if !force {
            let obs = state.drivers.launcher.observe_attempt(&attempt)?;
            if !obs.inactive {
                return Err(ServerError::conflict(
                    "machine-running",
                    "stop the machine before retiring processes or pass force=true",
                ));
            }
            attempt.process = obs;
            attempt.stage = "stopped".to_owned();
            attempt.desired = "stopped".to_owned();
            attempt.updated_at = state.clock.now();
            state.store.update_launch_attempt(&attempt, None)?;
            continue;
        }
        state.drivers.launcher.stop_attempt(&attempt, true)?;
        let obs = state.drivers.launcher.observe_attempt(&attempt)?;
        if !obs.inactive {
            return Err(ServerError::conflict(
                "stop-still-active",
                "machine process remained active after forced stop",
            ));
        }
        attempt.process = obs;
        attempt.desired = "stopped".to_owned();
        attempt.stage = "stopped".to_owned();
        attempt.forced_stop = true;
        attempt.stop_actor_uid = Some(actor);
        attempt.updated_at = state.clock.now();
        state.store.update_launch_attempt(&attempt, None)?;
    }
    Ok(())
}

/// Removes attempt files and jail directories for all launch attempts of `machine_id`.
pub(crate) fn cleanup_machine_files(state: &AppState, machine_id: &str) -> ServerResult<()> {
    for attempt in state.store.list_launches(Some(machine_id))? {
        state.drivers.launcher.cleanup_attempt(&attempt)?;
    }
    Ok(())
}

/// Detaches the TAP interface and releases the network lease allocation for `machine_id`.
pub(crate) fn cleanup_machine_network(state: &AppState, machine_id: &str) -> ServerResult<()> {
    if let Some(lease) = state.store.get_network_lease_for_machine(machine_id)? {
        if let Some(topo) = state.store.get_network_topology()? {
            state.drivers.network.detach_tap(&topo, &lease)?;
        }
        state.store.set_network_lease_state(&lease.id, "released")?;
    }
    Ok(())
}

/// Destroys root disk, data volumes, and memory captures for `machine_id`.
pub(crate) fn cleanup_machine_storage(state: &AppState, machine_id: &str) -> ServerResult<()> {
    let pool_name = state
        .store
        .get_storage_pool()?
        .and_then(|p| p.pool_name)
        .unwrap_or_else(|| DEFAULT_STORAGE_POOL.to_owned());
    for dv in state.store.list_data_volumes(Some(machine_id))? {
        let ds = format!("{pool_name}/machines/{}", dv.id);
        state.drivers.storage.destroy_dataset(&pool_name, &ds)?;
    }
    if let Some(root) = state.store.get_root_disk_for_machine(machine_id)? {
        let ds = format!("{pool_name}/machines/{}", root.id);
        state.drivers.storage.destroy_dataset(&pool_name, &ds)?;
    }
    let captures: Vec<String> = state.store.with_reader(|conn| {
        let mut stmt = conn.prepare("SELECT id FROM memory_captures WHERE machine_id=?1")?;
        let rows = stmt.query_map([machine_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    })?;
    for cap_id in captures {
        state
            .drivers
            .snapshots
            .remove_memory_capture(&cap_id, None)?;
    }
    Ok(())
}

/// Reviews, removes the host OS account, and releases the identity allocation for `machine_id`.
pub(crate) fn cleanup_machine_account(state: &AppState, machine_id: &str) -> ServerResult<()> {
    if let Some(identity) = state.store.get_host_identity(machine_id)? {
        let ev = state.drivers.identities.review_cleanup(&identity)?;
        state.drivers.identities.remove_identity(&identity, &ev)?;
        state.store.release_host_identity(machine_id)?;
    }
    Ok(())
}

fn lookup_machine_id_by_record_id(
    state: &AppState,
    table: &'static str,
    id: &str,
) -> ServerResult<String> {
    let sql = format!("SELECT machine_id FROM {table} WHERE id=?1");
    state
        .store
        .with_reader(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query_map([id], |r| r.get::<_, String>(0))?;
            match rows.next() {
                Some(Ok(v)) => Ok(v),
                Some(Err(e)) => Err(e.into()),
                None => Err(sw_machined_store::StoreError::not_found(table, id)),
            }
        })
        .map_err(ServerError::from)
}

async fn list_destruction_reservations(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<DestructionReservationRecord> =
        state.list_table_records("machine_destruction_reservations", "id")?;
    json_ok(&items)
}

async fn create_destruction_reservation(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let now = state.clock.now();
    let res = DestructionReservationRecord {
        disk_generations: state.store.list_disk_generations(Some(&id))?,
        data_volumes: state.store.list_data_volumes(Some(&id))?,
        id: random_hex_id(),
        request_id: req.request_id,
        actor_uid: actor,
        machine,
        root: state.store.get_root_disk_for_machine(&id)?,
        identity: state.store.get_host_identity(&id)?,
        lease: state.store.get_network_lease_for_machine(&id)?,
        attempt_ids: state
            .store
            .list_launches(Some(&id))?
            .into_iter()
            .map(|a| a.id)
            .collect(),
        stage: "held".to_owned(),
        abandon_actor_uid: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_destruction_reservation(&res)?;
    json_ok(&res)
}

async fn abandon_destruction_reservation(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "reservation-not-found",
        "destruction reservation not found",
    )?;
    let mut res = state
        .store
        .get_destruction_reservation(&id)?
        .ok_or_else(|| {
            ServerError::not_found("reservation-not-found", "destruction reservation not found")
        })?;
    res.stage = "abandoned".to_owned();
    res.abandon_actor_uid = Some(actor);
    res.updated_at = state.clock.now();
    state.store.upsert_destruction_reservation(&res)?;
    json_ok(&res)
}

async fn retire_processes(
    State(state): State<AppState>,
    ext: Extensions,
    Path(res_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(
        &res_id,
        "reservation-not-found",
        "destruction reservation not found",
    )?;
    let rec = run_blocking(move || -> ServerResult<_> {
        let res = state
            .store
            .get_destruction_reservation(&res_id)?
            .ok_or_else(|| {
                ServerError::not_found("reservation-not-found", "destruction reservation not found")
            })?;
        retire_machine_processes(&state, &res.machine.id, req.force, actor)?;
        let rec = make_cleanup_record(&state, &res.machine.id, actor, &req.request_id, "inactive");
        state.store.upsert_process_retirement(&rec, &res_id)?;
        Ok(rec)
    })
    .await?;
    json_ok(&rec)
}

async fn list_process_retirements(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<CleanupRecord> =
        state.list_table_records("machine_process_retirements", "id")?;
    json_ok(&items)
}

async fn file_cleanup(
    State(state): State<AppState>,
    ext: Extensions,
    Path(ret_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(
        &ret_id,
        "process-retirement-not-found",
        "process retirement not found",
    )?;
    let rec = run_blocking(move || -> ServerResult<_> {
        let machine_id =
            lookup_machine_id_by_record_id(&state, "machine_process_retirements", &ret_id)?;
        cleanup_machine_files(&state, &machine_id)?;
        let rec = make_cleanup_record(&state, &machine_id, actor, &req.request_id, "ready");
        state.store.upsert_file_cleanup(&rec, &ret_id)?;
        Ok(rec)
    })
    .await?;
    json_ok(&rec)
}

async fn list_file_cleanups(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<CleanupRecord> = state.list_table_records("machine_file_cleanups", "id")?;
    json_ok(&items)
}

async fn network_cleanup(
    State(state): State<AppState>,
    ext: Extensions,
    Path(file_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(&file_id, "file-cleanup-not-found", "file cleanup not found")?;
    let rec = run_blocking(move || -> ServerResult<_> {
        let machine_id = lookup_machine_id_by_record_id(&state, "machine_file_cleanups", &file_id)?;
        cleanup_machine_network(&state, &machine_id)?;
        let rec = make_cleanup_record(&state, &machine_id, actor, &req.request_id, "ready");
        state.store.upsert_network_cleanup(&rec, &file_id)?;
        Ok(rec)
    })
    .await?;
    json_ok(&rec)
}

async fn list_network_cleanups(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<CleanupRecord> = state.list_table_records("machine_network_cleanups", "id")?;
    json_ok(&items)
}

async fn storage_cleanup(
    State(state): State<AppState>,
    ext: Extensions,
    Path(net_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(
        &net_id,
        "network-cleanup-not-found",
        "network cleanup not found",
    )?;
    let rec = run_blocking(move || -> ServerResult<_> {
        let machine_id =
            lookup_machine_id_by_record_id(&state, "machine_network_cleanups", &net_id)?;
        cleanup_machine_storage(&state, &machine_id)?;
        let rec = make_cleanup_record(&state, &machine_id, actor, &req.request_id, "ready");
        state.store.upsert_storage_cleanup(&rec, &net_id)?;
        Ok(rec)
    })
    .await?;
    json_ok(&rec)
}

async fn list_storage_cleanups(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<CleanupRecord> = state.list_table_records("machine_storage_cleanups", "id")?;
    json_ok(&items)
}

async fn account_cleanup(
    State(state): State<AppState>,
    ext: Extensions,
    Path(storage_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(
        &storage_id,
        "storage-cleanup-not-found",
        "storage cleanup not found",
    )?;
    let rec = run_blocking(move || -> ServerResult<_> {
        let machine_id =
            lookup_machine_id_by_record_id(&state, "machine_storage_cleanups", &storage_id)?;
        cleanup_machine_account(&state, &machine_id)?;
        let rec = make_cleanup_record(&state, &machine_id, actor, &req.request_id, "ready");
        state.store.upsert_account_cleanup(&rec, &storage_id)?;
        Ok(rec)
    })
    .await?;
    json_ok(&rec)
}

async fn list_account_cleanups(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<CleanupRecord> = state.list_table_records("machine_account_cleanups", "id")?;
    json_ok(&items)
}

async fn complete_retirement(
    State(state): State<AppState>,
    ext: Extensions,
    Path(account_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req = parse_stage_req(&body)?;
    require_id_or_404(
        &account_id,
        "account-cleanup-not-found",
        "account cleanup not found",
    )?;
    let machine_id =
        lookup_machine_id_by_record_id(&state, "machine_account_cleanups", &account_id)?;
    let machine = state
        .store
        .get_machine(&machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let res_id = state
        .latest_machine_record::<DestructionReservationRecord>(
            "machine_destruction_reservations",
            &machine_id,
        )?
        .map(|r| r.id)
        .unwrap_or_default();
    let retirement = MachineRetirement {
        id: random_hex_id(),
        account_cleanup_id: account_id,
        reservation_id: res_id,
        machine,
        actor_uid: actor,
        request_id: req.request_id,
        retired_at: Some(state.clock.now()),
    };
    state.store.insert_machine_retirement(&retirement)?;
    json_ok(&retirement)
}

async fn list_memory_cleanups(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<CleanupRecord> = state.list_table_records("machine_memory_cleanups", "id")?;
    json_ok(&items)
}

async fn list_machine_retirements(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_machine_retirements()?;
    json_ok(&items)
}
