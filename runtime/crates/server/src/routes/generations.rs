//! Disk generations, liveness, and retirement routes.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::wire::{DiskGenerationRecord, GenerationRetirementRecord, VolumeCheckpoint};
use sw_machined_drivers::DEFAULT_STORAGE_POOL;
use sw_machined_store::{DiskGenerationMemberRow, StoreError, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::storage::ensure_root_disk_and_layout;
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/disk-generations", get(list_disk_generations))
        .route(
            "/v1/machines/{id}/disk-generations",
            post(create_disk_generation),
        )
        .route(
            "/v1/disk-generation-liveness",
            get(get_disk_generation_liveness),
        )
        .route(
            "/v1/generation-retirements",
            get(list_generation_retirements),
        )
        .route(
            "/v1/disk-generations/{id}/retirement-review",
            get(review_generation_retirement),
        )
        .route(
            "/v1/disk-generations/{id}/retirement",
            post(retire_generation),
        )
        .route(
            "/v1/generation-retirements/{id}/cancel",
            post(cancel_generation_retirement),
        )
}

#[derive(Debug, Deserialize)]
struct RequestIdBody {
    request_id: String,
}

async fn list_disk_generations(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    let mid = query
        .get("machine")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let items = state.store.list_disk_generations(mid)?;
    json_ok(&items)
}

pub(crate) fn create_ready_disk_generation(
    state: &AppState,
    machine_id: &str,
    request_id: &str,
    actor: u32,
) -> ServerResult<DiskGenerationRecord> {
    let machine = state
        .store
        .get_machine(machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let (_, layout) = ensure_root_disk_and_layout(state, &machine, actor)?;
    let pool = state.store.get_storage_pool()?.ok_or_else(|| {
        ServerError::conflict("storage-unavailable", "storage pool not initialized")
    })?;
    let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
    let gen_id = random_hex_id();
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
            machine_id: machine_id.to_owned(),
            layout_id: layout.id.clone(),
            position: m.position,
            snapshot_guid: Some(guid.clone()),
        });
        snapshots.push(VolumeCheckpoint {
            id: snap_id,
            guid: Some(guid),
        });
    }
    let now = state.clock.now();
    let generation = DiskGenerationRecord {
        seal_id: None,
        suspension_id: None,
        id: gen_id,
        machine,
        layout,
        actor_uid: actor,
        request_id: request_id.to_owned(),
        stage: "ready".to_owned(),
        snapshots,
        error_code: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_disk_generation(&generation, &members)?;
    Ok(generation)
}

async fn create_disk_generation(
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
        "disk-generation-invalid",
        "expected a valid disk generation request",
    )?;
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "disk-generation-invalid",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let generation =
        run_blocking(move || create_ready_disk_generation(&state, &id, &req.request_id, actor))
            .await?;
    json_ok(&generation)
}

async fn get_disk_generation_liveness(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    if let Some(gid) = query
        .get("generation")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    {
        let item = state.store.disk_generation_liveness(gid)?;
        return json_ok(&item);
    }
    let gens = state.store.list_disk_generations(None)?;
    let mut items = Vec::with_capacity(gens.len());
    for g in gens {
        if let Some(live) = state.store.disk_generation_liveness(&g.id)? {
            items.push(live);
        }
    }
    json_ok(&items)
}

async fn list_generation_retirements(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_generation_retirements()?;
    json_ok(&items)
}

fn build_retirement_review_json(
    gen_id: &str,
    machine_id: &str,
    members: &[DiskGenerationMemberRow],
    retirable: bool,
    reason: Option<String>,
) -> (serde_json::Value, String) {
    let review = serde_json::json!({
        "generation_id": gen_id,
        "machine_id": machine_id,
        "members": members.iter().map(|m| serde_json::json!({
            "position": m.position,
            "snapshot_id": m.id,
            "snapshot_guid": m.snapshot_guid,
        })).collect::<Vec<_>>(),
        "retirable": retirable,
        "reason": reason,
    });
    let sha = sha256_hex(&serde_json::to_vec(&review).unwrap_or_default());
    (review, sha)
}

async fn review_generation_retirement(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "generation-not-found", "disk generation not found")?;
    let generation = state.store.get_disk_generation(&id)?.ok_or_else(|| {
        ServerError::not_found("generation-not-found", "disk generation not found")
    })?;
    let members = state.store.list_disk_generation_members(&id)?;
    let retained = state
        .store
        .check_generation_retirement_references(&id)
        .err();
    let (mut review, review_sha256) = build_retirement_review_json(
        &id,
        &generation.machine.id,
        &members,
        retained.is_none(),
        retained.map(|e| e.to_string()),
    );
    review["review_sha256"] = serde_json::json!(review_sha256);
    json_ok(&review)
}

/// Retires a disk generation after checking references and destroying every member snapshot.
///
/// Returns `(retirement_record, review_sha256)`.
pub(crate) fn retire_disk_generation(
    state: &AppState,
    gen_id: &str,
    request_id: &str,
    actor: u32,
    capture_context: bool,
) -> ServerResult<(GenerationRetirementRecord, String)> {
    let generation = state.store.get_disk_generation(gen_id)?.ok_or_else(|| {
        ServerError::not_found("generation-not-found", "disk generation not found")
    })?;
    if let Err(err) = state.store.check_generation_retirement_references(gen_id) {
        if capture_context && matches!(err, StoreError::GenerationRetained(_)) {
            return Err(ServerError::conflict(
                "capture-retained",
                format!("capture generation is still referenced: {gen_id}"),
            ));
        }
        return Err(err.into());
    }

    let members = state.store.list_disk_generation_members(gen_id)?;
    let layout_members = state.store.list_layout_members(&generation.layout.id)?;
    let (review_json, review_sha256) =
        build_retirement_review_json(gen_id, &generation.machine.id, &members, true, None);
    let pool_name = state
        .store
        .get_storage_pool()?
        .and_then(|p| p.pool_name)
        .unwrap_or_else(|| DEFAULT_STORAGE_POOL.to_owned());

    let now = state.clock.now();
    let mut ret = GenerationRetirementRecord {
        cancel_request_id: None,
        id: random_hex_id(),
        actor_uid: actor,
        request: serde_json::json!({
            "generation_id": gen_id,
            "request_id": request_id,
            "review_sha256": review_sha256,
        }),
        plan: review_json,
        stage: "reviewing".to_owned(),
        error_code: None,
        created_at: now,
        updated_at: now,
    };
    state
        .store
        .upsert_generation_retirement(&ret, gen_id, &generation.machine.id, request_id)?;

    ret.stage = "removing".to_owned();
    ret.updated_at = state.clock.now();
    state
        .store
        .upsert_generation_retirement(&ret, gen_id, &generation.machine.id, request_id)?;

    for m in &members {
        if let Some(lm) = layout_members.iter().find(|l| l.position == m.position) {
            let vol_id = lm
                .root_id
                .as_deref()
                .or(lm.data_id.as_deref())
                .unwrap_or("");
            if !vol_id.is_empty() {
                let ds = format!("{pool_name}/machines/{vol_id}");
                state
                    .drivers
                    .storage
                    .destroy_snapshot(&pool_name, &ds, &m.id)?;
            }
        }
    }

    ret.stage = "ready".to_owned();
    ret.updated_at = state.clock.now();
    state
        .store
        .upsert_generation_retirement(&ret, gen_id, &generation.machine.id, request_id)?;
    Ok((ret, review_sha256))
}

async fn retire_generation(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "generation-not-found", "disk generation not found")?;
    let req: RequestIdBody = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "generation-retirement-invalid",
        "expected a valid retirement request",
    )?;
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "generation-retirement-invalid",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let (ret, _) =
        run_blocking(move || retire_disk_generation(&state, &id, &req.request_id, actor, false))
            .await?;
    json_ok(&ret)
}

async fn cancel_generation_retirement(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    require_id_or_404(
        &id,
        "retirement-not-found",
        "generation retirement not found",
    )?;
    let req: RequestIdBody = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "generation-retirement-invalid",
        "expected a valid cancel request",
    )?;
    let mut ret = state.store.get_generation_retirement(&id)?.ok_or_else(|| {
        ServerError::not_found("retirement-not-found", "generation retirement not found")
    })?;
    let gen_id = ret
        .request
        .get("generation_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let generation = state.store.get_disk_generation(&gen_id)?.ok_or_else(|| {
        ServerError::not_found("generation-not-found", "disk generation not found")
    })?;
    ret.cancel_request_id = Some(req.request_id.clone());
    ret.stage = "cancelled".to_owned();
    ret.updated_at = state.clock.now();
    state.store.upsert_generation_retirement(
        &ret,
        &gen_id,
        &generation.machine.id,
        &req.request_id,
    )?;
    json_ok(&ret)
}
