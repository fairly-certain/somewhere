//! Machine captures, in-place capture restores, capture retirement, and broker channels.

use std::path::Path;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post, put};
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{
    CaptureRequest, CaptureRestore, ChannelRequest, MachineCapture, RestoreRequest, RetireRequest,
};
use sw_machined_drivers::{DEFAULT_STORAGE_POOL, check_channel_directory, normalize_snapshot_tag};
use sw_machined_store::is_hex_id;

use crate::error::{ServerError, ServerResult};
use crate::routes::generations::{create_ready_disk_generation, retire_disk_generation};
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/captures", get(list_captures))
        .route("/v1/capture-restores", get(list_capture_restores))
        .route("/v1/machines/{id}/captures", post(create_capture))
        .route("/v1/captures/{id}/restores", post(restore_capture))
        .route("/v1/captures/{id}/retirement", post(retire_capture))
        .route("/v1/machines/{id}/broker-channel", put(set_broker_channel))
}

async fn list_captures(State(state): State<AppState>, ext: Extensions) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let items = state.store.list_machine_captures(Some(actor), None)?;
    json_ok(&items)
}

async fn list_capture_restores(
    State(state): State<AppState>,
    ext: Extensions,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let items = state.store.list_capture_restores(Some(actor))?;
    json_ok(&items)
}

fn finish_planned_capture(
    state: &AppState,
    mut capture: MachineCapture,
    actor: u32,
) -> ServerResult<MachineCapture> {
    let generation =
        create_ready_disk_generation(state, &capture.machine_id, &capture.request_id, actor)?;
    capture.layout_id = Some(generation.layout.id.clone());
    capture.generation_id = Some(generation.id);
    capture.snapshots = generation.snapshots;
    capture.stage = "ready".to_owned();
    capture.updated_at = state.clock.now();
    state.store.upsert_machine_capture(&capture)?;
    Ok(capture)
}

async fn create_capture(
    State(state): State<AppState>,
    ext: Extensions,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: CaptureRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "capture-invalid",
        "expected one typed capture request",
    )?;
    let capture = run_blocking(move || -> ServerResult<MachineCapture> {
        if !is_hex_id(&id) || !is_hex_id(&req.request_id) || req.name.trim().is_empty() {
            return Err(ServerError::bad_request(
                "capture-invalid",
                "capture requires 32-hex machine/request IDs and a non-empty name",
            ));
        }
        if let Some(existing) = state
            .store
            .get_machine_capture_by_request(actor, &req.request_id)?
        {
            if existing.machine_id != id || existing.name != req.name {
                return Err(ServerError::conflict(
                    "request-mismatch",
                    "request_id already used for a different capture",
                ));
            }
            if existing.stage == "planned" {
                return finish_planned_capture(&state, existing, actor);
            }
            return Ok(existing);
        }
        let _ = state
            .store
            .get_machine(&id)?
            .ok_or_else(|| ServerError::not_found("capture-unknown-machine", "no such machine"))?;
        if state.store.is_machine_retired(&id)? {
            return Err(ServerError::conflict(
                "capture-machine-retired",
                "cannot capture a retired machine",
            ));
        }
        if let Some(latest) = state.store.latest_launch_for_machine(&id)?
            && !matches!(latest.stage.as_str(), "stopped" | "exited" | "failed")
        {
            return Err(ServerError::conflict(
                "capture-machine-running",
                "stop the machine before taking a capture",
            ));
        }

        let now = state.clock.now();
        let capture = MachineCapture {
            id: random_hex_id(),
            request_id: req.request_id.clone(),
            actor_uid: actor,
            name: req.name,
            machine_id: id.clone(),
            layout_id: None,
            generation_id: None,
            snapshots: Vec::new(),
            stage: "planned".to_owned(),
            retire_request_id: None,
            review_sha256: None,
            error_code: None,
            created_at: now,
            updated_at: now,
        };
        state.store.upsert_machine_capture(&capture)?;
        finish_planned_capture(&state, capture, actor)
    })
    .await?;
    json_ok(&capture)
}

async fn restore_capture(
    State(state): State<AppState>,
    ext: Extensions,
    AxumPath(capture_id): AxumPath<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: RestoreRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "capture-invalid",
        "expected one typed capture restore request",
    )?;
    let restore = run_blocking(move || -> ServerResult<CaptureRestore> {
        if !is_hex_id(&capture_id) || !is_hex_id(&req.request_id) || !is_hex_id(&req.machine_id) {
            return Err(ServerError::bad_request(
                "capture-invalid",
                "restore requires 32-hex capture, request, and machine IDs",
            ));
        }
        if let Some(existing) = state
            .store
            .list_capture_restores(Some(actor))?
            .into_iter()
            .find(|r| r.request_id == req.request_id)
        {
            if existing.capture_id != capture_id || existing.machine_id != req.machine_id {
                return Err(ServerError::conflict(
                    "request-mismatch",
                    "request_id already used for a different capture restore",
                ));
            }
            return Ok(existing);
        }
        let capture = state
            .store
            .get_machine_capture(&capture_id)?
            .ok_or_else(|| ServerError::not_found("capture-unknown", "capture not found"))?;
        if capture.stage != "ready" {
            return Err(ServerError::conflict(
                "capture-not-ready",
                "capture must be ready to restore",
            ));
        }
        if capture.machine_id != req.machine_id {
            return Err(ServerError::conflict(
                "capture-machine-mismatch",
                "capture belongs to a different machine",
            ));
        }
        if let Some(latest) = state.store.latest_launch_for_machine(&req.machine_id)?
            && !matches!(latest.stage.as_str(), "stopped" | "exited" | "failed")
        {
            return Err(ServerError::conflict(
                "capture-machine-running",
                "stop the machine before restoring a capture",
            ));
        }

        let current_head = state.store.get_machine_storage_head(&req.machine_id)?;
        let current_layout_id = current_head.as_ref().map(|h| h.id.as_str());
        if capture.layout_id.as_deref() != current_layout_id {
            return Err(ServerError::conflict(
                "capture-layout-changed",
                "machine storage layout has changed since this capture was taken",
            ));
        }

        let gen_id = capture
            .generation_id
            .clone()
            .ok_or_else(|| ServerError::conflict("capture-no-generation", "capture has no generation"))?;
        let pool = state.store.get_storage_pool()?.ok_or_else(|| {
            ServerError::conflict("storage-unavailable", "storage pool not initialized")
        })?;
        let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
        let members = state.store.list_disk_generation_members(&gen_id)?;
        let layout_members = match &capture.layout_id {
            Some(lid) => state.store.list_layout_members(lid)?,
            None => Vec::new(),
        };

        // Verify via registry rowid order that no newer ready disk generation exists for this machine
        // (covers non-ordered fake storage drivers as well as ZFS).
        let newer_gen_exists: bool = state.store.with_reader(|conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM disk_generations g \
                 WHERE g.machine_id=?1 AND g.stage='ready' \
                 AND g.rowid > (SELECT rowid FROM disk_generations WHERE id=?2)",
                (&req.machine_id, &gen_id),
                |r| r.get(0),
            )?;
            Ok(count > 0)
        })?;
        if newer_gen_exists {
            return Err(ServerError::conflict(
                "capture-superseded",
                "a newer capture exists for this machine; only the newest capture can be restored in place",
            ));
        }

        // Verify every member snapshot exists on its dataset (and is newest when driver preserves order).
        let mut targets = Vec::with_capacity(members.len());
        for m in &members {
            let lm = layout_members
                .iter()
                .find(|l| l.position == m.position)
                .ok_or_else(|| {
                    ServerError::conflict(
                        "capture-layout-changed",
                        "capture member has no matching volume in current layout",
                    )
                })?;
            let vol_id = lm.root_id.as_deref().or(lm.data_id.as_deref()).unwrap_or("");
            if vol_id.is_empty() {
                return Err(ServerError::conflict(
                    "capture-layout-changed",
                    "layout member missing volume ID",
                ));
            }
            let ds = format!("{pool_name}/machines/{vol_id}");
            let target_snap = format!("{ds}@{}", normalize_snapshot_tag(&m.id));
            let snaps = state.drivers.storage.list_snapshots(pool_name, &ds)?;
            if !snaps.iter().any(|s| s == &target_snap) {
                return Err(ServerError::conflict(
                    "capture-snapshot-missing",
                    format!("capture snapshot missing on {ds}"),
                ));
            }
            let any_unknown_newer = snaps.iter().any(|s| {
                let tag = s.rsplit_once('@').map(|(_, t)| t).unwrap_or("");
                let snap_id = tag.strip_prefix("forge-").unwrap_or(tag);
                snap_id != m.id
                    && state
                        .store
                        .with_reader(|conn| {
                            let exists: i64 = conn.query_row(
                                "SELECT COUNT(*) FROM disk_generation_members WHERE id=?1",
                                [snap_id],
                                |r| r.get(0),
                            )?;
                            Ok(exists == 0)
                        })
                        .unwrap_or(false)
            });
            if any_unknown_newer && snaps.last().map(String::as_str) != Some(target_snap.as_str()) {
                return Err(ServerError::conflict(
                    "capture-superseded",
                    format!("a newer snapshot exists on {ds}; only the newest capture can be restored in place"),
                ));
            }
            targets.push((ds, m.id.clone()));
        }

        for (ds, snap_id) in &targets {
            state
                .drivers
                .storage
                .rollback_zvol(pool_name, ds, snap_id)?;
        }

        let now = state.clock.now();
        let restore = CaptureRestore {
            id: random_hex_id(),
            request_id: req.request_id,
            actor_uid: actor,
            capture_id,
            machine_id: req.machine_id,
            generation_id: gen_id,
            stage: "ready".to_owned(),
            rolled_back: i32::try_from(targets.len()).unwrap_or(0),
            error_code: None,
            created_at: now,
            updated_at: now,
        };
        state.store.upsert_capture_restore(&restore)?;
        Ok(restore)
    })
    .await?;
    json_ok(&restore)
}

async fn retire_capture(
    State(state): State<AppState>,
    ext: Extensions,
    AxumPath(capture_id): AxumPath<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: RetireRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "capture-invalid",
        "expected one typed capture retirement request",
    )?;
    let capture = run_blocking(move || -> ServerResult<MachineCapture> {
        if !is_hex_id(&capture_id) || !is_hex_id(&req.request_id) {
            return Err(ServerError::bad_request(
                "capture-invalid",
                "retirement requires 32-hex capture and request IDs",
            ));
        }
        let mut capture = state
            .store
            .get_machine_capture(&capture_id)?
            .ok_or_else(|| ServerError::not_found("capture-unknown", "capture not found"))?;
        if capture.stage == "retired" {
            return Ok(capture);
        }
        let gen_id = capture.generation_id.clone().ok_or_else(|| {
            ServerError::conflict("capture-no-generation", "capture has no generation")
        })?;
        let (_, review_sha256) =
            retire_disk_generation(&state, &gen_id, &req.request_id, actor, true)?;

        capture.stage = "retiring".to_owned();
        capture.retire_request_id = Some(req.request_id);
        capture.review_sha256 = Some(review_sha256);
        capture.updated_at = state.clock.now();
        state.store.upsert_machine_capture(&capture)?;

        capture.stage = "retired".to_owned();
        capture.updated_at = state.clock.now();
        state.store.upsert_machine_capture(&capture)?;
        Ok(capture)
    })
    .await?;
    json_ok(&capture)
}

async fn set_broker_channel(
    State(state): State<AppState>,
    ext: Extensions,
    AxumPath(id): AxumPath<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: ChannelRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "capture-invalid",
        "expected one typed broker channel request",
    )?;
    require_id_or_404(&id, "capture-unknown-machine", "no such machine")?;
    let _ = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("capture-unknown-machine", "no such machine"))?;
    check_channel_directory(Path::new(&req.directory), actor)
        .map_err(|err| ServerError::bad_request("capture-invalid", err.to_string()))?;
    let record = state
        .store
        .upsert_broker_channel(&id, actor, &req.directory)?;
    if let Err(err) = state.sync_broker_relays() {
        return Err(ServerError::conflict(
            "broker-channel-relay",
            "the channel is bound and its relay did not open",
        )
        .with_detail(err.to_string()));
    }
    json_ok(&record)
}
