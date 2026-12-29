//! Root checkpoints and root restore routes.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{CleanRootRecord, RootCheckpointRecord, RootRestoreRecord};
use sw_machined_drivers::{DEFAULT_STORAGE_POOL, normalize_snapshot_tag};
use sw_machined_store::is_hex_id;

use crate::error::{ServerError, ServerResult};
use crate::routes::storage::ensure_root_disk_and_layout;
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/root-checkpoints", get(list_root_checkpoints))
        .route(
            "/v1/machines/{id}/root-checkpoints",
            post(create_root_checkpoint),
        )
        .route("/v1/root-restores", get(list_root_restores))
        .route(
            "/v1/machines/{id}/root-restore-review/{checkpoint}",
            get(review_root_restore),
        )
        .route("/v1/machines/{id}/root-restores", post(create_root_restore))
        .route("/v1/root-restores/{id}/abandon", post(abandon_root_restore))
}

#[derive(Debug, Deserialize)]
struct RequestIdBody {
    request_id: String,
}

#[derive(Debug, Deserialize)]
struct RootRestoreReq {
    request_id: String,
    checkpoint_id: String,
}

async fn list_root_checkpoints(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    let mid = query
        .get("machine")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let items = state.store.list_root_checkpoints(mid)?;
    json_ok(&items)
}

async fn create_root_checkpoint(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let req: RequestIdBody = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "checkpoint-invalid",
        "expected a valid root checkpoint request",
    )?;
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "checkpoint-invalid",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let cp = run_blocking(move || -> ServerResult<RootCheckpointRecord> {
        let machine = state
            .store
            .get_machine(&id)?
            .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
        let (root, _) = ensure_root_disk_and_layout(&state, &machine, actor)?;
        let pool = state.store.get_storage_pool()?.ok_or_else(|| {
            ServerError::conflict("storage-unavailable", "storage pool not initialized")
        })?;
        let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
        let cp_id = random_hex_id();
        let guid = state.drivers.storage.snapshot_zvol(
            pool_name,
            &format!("{pool_name}/machines/{}", root.id),
            &cp_id,
        )?;
        let now = state.clock.now();
        let cp = RootCheckpointRecord {
            id: cp_id,
            request_id: req.request_id,
            actor_uid: actor,
            machine,
            root,
            stage: "ready".to_owned(),
            snapshot_guid: Some(guid),
            created_at: now,
            updated_at: now,
            error_code: None,
        };
        state.store.upsert_root_checkpoint(&cp)?;
        Ok(cp)
    })
    .await?;
    json_ok(&cp)
}

async fn list_root_restores(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_root_restores()?;
    json_ok(&items)
}

async fn review_root_restore(
    State(state): State<AppState>,
    Path((id, checkpoint)): Path<(String, String)>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    require_id_or_404(&checkpoint, "checkpoint-not-found", "checkpoint not found")?;
    let cp = state
        .store
        .get_root_checkpoint(&checkpoint)?
        .ok_or_else(|| ServerError::not_found("checkpoint-not-found", "checkpoint not found"))?;
    json_ok(&serde_json::json!({
        "machine_id": id,
        "checkpoint": cp,
        "ready": cp.stage == "ready",
    }))
}

async fn create_root_restore(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let req: RootRestoreReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "root-restore-invalid",
        "expected a valid root restore request",
    )?;
    if !is_hex_id(&req.request_id) || !is_hex_id(&req.checkpoint_id) {
        return Err(ServerError::bad_request(
            "root-restore-invalid",
            "request_id and checkpoint_id must be 32 lowercase hex characters",
        ));
    }
    let restore = run_blocking(move || -> ServerResult<RootRestoreRecord> {
        let machine = state
            .store
            .get_machine(&id)?
            .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
        if state.store.is_machine_retired(&id)? {
            return Err(ServerError::conflict(
                "machine-retired",
                "cannot restore a retired machine",
            ));
        }
        if let Some(latest) = state.store.latest_launch_for_machine(&id)?
            && !matches!(latest.stage.as_str(), "stopped" | "exited" | "failed")
        {
            return Err(ServerError::conflict(
                "machine-running",
                "stop the machine before restoring its root disk",
            ));
        }
        let cp = state
            .store
            .get_root_checkpoint(&req.checkpoint_id)?
            .ok_or_else(|| {
                ServerError::not_found("checkpoint-not-found", "checkpoint not found")
            })?;
        if cp.machine.id != id {
            return Err(ServerError::conflict(
                "checkpoint-machine-mismatch",
                "checkpoint belongs to a different machine",
            ));
        }
        if cp.stage != "ready" {
            return Err(ServerError::conflict(
                "checkpoint-not-ready",
                "source checkpoint must be ready to restore",
            ));
        }
        let (root, _) = ensure_root_disk_and_layout(&state, &machine, actor)?;
        let pool = state.store.get_storage_pool()?.ok_or_else(|| {
            ServerError::conflict("storage-unavailable", "storage pool not initialized")
        })?;
        let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
        let root_ds = format!("{pool_name}/machines/{}", root.id);

        // Always create a DISTINCT preservation checkpoint row FIRST (FK target for root_restores).
        let preservation_id = random_hex_id();
        let now = state.clock.now();
        let pres_guid =
            state
                .drivers
                .storage
                .snapshot_zvol(pool_name, &root_ds, &preservation_id)?;
        let pres_cp = RootCheckpointRecord {
            id: preservation_id.clone(),
            request_id: random_hex_id(),
            actor_uid: actor,
            machine: machine.clone(),
            root: root.clone(),
            stage: "ready".to_owned(),
            snapshot_guid: Some(pres_guid),
            created_at: now,
            updated_at: state.clock.now(),
            error_code: None,
        };
        state.store.upsert_root_checkpoint(&pres_cp)?;

        let mut restore = RootRestoreRecord {
            id: random_hex_id(),
            request_id: req.request_id,
            actor_uid: actor,
            machine,
            root: root.clone(),
            source: cp.clone(),
            preservation_checkpoint_id: preservation_id,
            stage: "preserving".to_owned(),
            scratch_guid: None,
            source_filesystem: CleanRootRecord::default(),
            copy: serde_json::json!({}),
            created_at: now,
            updated_at: now,
            error_code: None,
        };
        state.store.upsert_root_restore(&restore)?;

        restore.stage = "preparing".to_owned();
        restore.updated_at = state.clock.now();
        state.store.upsert_root_restore(&restore)?;

        // Clone source checkpoint snapshot into a scratch zvol to verify and stage restore data.
        let scratch_id = random_hex_id();
        let src_snap = format!(
            "{pool_name}/machines/{}@{}",
            cp.root.id,
            normalize_snapshot_tag(&cp.id)
        );
        let bytes = u64::try_from(cp.root.capacity_bytes).unwrap_or(0);
        let scratch = state.drivers.storage.clone_snapshot(
            pool_name,
            &src_snap,
            &pool.id,
            &id,
            &scratch_id,
            "scratch",
            bytes,
        )?;
        restore.scratch_guid = Some(scratch.guid.clone());
        restore.stage = "copying".to_owned();
        restore.copy = serde_json::json!({
            "source_snapshot": src_snap,
            "scratch_dataset": scratch.dataset,
            "scratch_guid": scratch.guid,
            "bytes": scratch.bytes,
        });
        restore.updated_at = state.clock.now();
        state.store.upsert_root_restore(&restore)?;

        restore.stage = "cleanup".to_owned();
        restore.updated_at = state.clock.now();
        state.store.upsert_root_restore(&restore)?;
        state
            .drivers
            .storage
            .destroy_dataset(pool_name, &scratch.dataset)?;

        restore.stage = "ready".to_owned();
        restore.updated_at = state.clock.now();
        state.store.upsert_root_restore(&restore)?;
        Ok(restore)
    })
    .await?;
    json_ok(&restore)
}

async fn abandon_root_restore(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "root-restore-not-found", "root restore not found")?;
    let mut restore = state.store.get_root_restore(&id)?.ok_or_else(|| {
        ServerError::not_found("root-restore-not-found", "root restore not found")
    })?;
    restore.stage = "abandoned".to_owned();
    restore.updated_at = state.clock.now();
    state.store.upsert_root_restore(&restore)?;
    json_ok(&restore)
}
