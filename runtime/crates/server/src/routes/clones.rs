//! Multi-volume generation clone routes.

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::get;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{
    CloneEcho, CloneRequest, DataVolumeRecord, DefineMachineRequest, GenerationClone, MachineSpec,
    RootDiskRecord, VolumeCloneOriginRecord,
};
use sw_machined_drivers::{DEFAULT_STORAGE_POOL, normalize_snapshot_tag};
use sw_machined_store::{GenerationCloneMemberRow, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::machines::{ensure_host_identity_for_machine, validate_and_define_machine};
use crate::routes::network::ensure_network_lease_for_machine;
use crate::routes::storage::publish_layout_for_machine;
use crate::routes::{SMALL_JSON_LIMIT, extract_peer_uid, json_ok, run_blocking, strict_json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new().route(
        "/v1/generation-clones",
        get(list_generation_clones).post(clone_generation),
    )
}

async fn list_generation_clones(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_generation_clones()?;
    json_ok(&items)
}

pub(crate) fn run_clone_generation(
    state: &AppState,
    req: &CloneRequest,
    actor: u32,
    publication_id: Option<String>,
    candidate_id: Option<String>,
) -> ServerResult<GenerationClone> {
    if !is_hex_id(&req.request_id) || !is_hex_id(&req.generation_id) {
        return Err(ServerError::conflict(
            "generation-clone-incomplete",
            "generation clone did not finish",
        )
        .with_step("request", "request_id and generation_id must be 32-hex"));
    }
    // Check idempotency by (actor, request_id) and validate all fields match.
    if let Some(existing) = state.store.list_generation_clones()?.into_iter().find(|c| {
        c.actor_uid == actor
            && c.request
                .as_ref()
                .is_some_and(|r| r.request_id == req.request_id)
    }) {
        let r = existing.request.as_ref();
        let matches = r.is_some_and(|echo| {
            echo.generation_id == req.generation_id
                && echo.name == req.name
                && echo.cpus == req.cpus
                && echo.memory_mib == req.memory_mib
        }) && existing.publication_id == publication_id;
        if !matches {
            return Err(ServerError::conflict(
                "request-mismatch",
                "request_id already used for a different generation clone request",
            ));
        }
        return Ok(existing);
    }

    let source = state
        .store
        .get_disk_generation(&req.generation_id)?
        .ok_or_else(|| {
            ServerError::conflict("generation-clone-incomplete", "source generation not found")
                .with_step("source", "disk generation missing")
        })?;
    let pool = state.store.get_storage_pool()?.ok_or_else(|| {
        ServerError::conflict("storage-unavailable", "storage pool not initialized")
    })?;
    let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
    let gen_members = state.store.list_disk_generation_members(&source.id)?;
    if gen_members.is_empty() {
        return Err(ServerError::conflict(
            "generation-clone-incomplete",
            "source generation has no member snapshots",
        ));
    }
    let src_layout_members = state.store.list_layout_members(&source.layout.id)?;

    let def_req = DefineMachineRequest {
        request_id: req.request_id.clone(),
        spec: MachineSpec {
            guest_identity: None,
            generation_id: None,
            purpose: "generation-clone".to_owned(),
            name: req.name.clone(),
            cpus: req.cpus,
            memory_mib: req.memory_mib,
            disk_gib: source.machine.spec.disk_gib,
            image_sha256: source.machine.spec.image_sha256.clone(),
            kernel_sha256: source.machine.spec.kernel_sha256.clone(),
            vmm_sha256: source.machine.spec.vmm_sha256.clone(),
        },
    };
    let receipt = validate_and_define_machine(state, def_req, actor, Some("generation-clone"))?;
    let clone_machine = receipt.machine;
    let clone_id = random_hex_id();
    let now = state.clock.now();

    let mut cloned_root: Option<RootDiskRecord> = None;
    let mut cloned_data: Vec<DataVolumeRecord> = Vec::new();
    let mut clone_members: Vec<GenerationCloneMemberRow> = Vec::with_capacity(gen_members.len());
    let mut volume_ids: Vec<String> = Vec::with_capacity(gen_members.len());

    for gm in &gen_members {
        let lm = src_layout_members
            .iter()
            .find(|l| l.position == gm.position)
            .ok_or_else(|| {
                ServerError::conflict(
                    "generation-clone-incomplete",
                    format!("source layout missing member at position {}", gm.position),
                )
            })?;
        let src_vol_id = lm
            .root_id
            .as_deref()
            .or(lm.data_id.as_deref())
            .unwrap_or("");
        let role = if gm.position == 0 { "root" } else { "data" };
        let dst_vol_id = random_hex_id();
        let snap_tag = normalize_snapshot_tag(&gm.id);
        let source_snap = format!("{pool_name}/machines/{src_vol_id}@{snap_tag}");
        let bytes = u64::try_from(lm.capacity_bytes).unwrap_or(0);
        let info = state.drivers.storage.clone_snapshot(
            pool_name,
            &source_snap,
            &pool.id,
            &clone_machine.id,
            &dst_vol_id,
            role,
            bytes,
        )?;
        let origin = VolumeCloneOriginRecord {
            generation_id: source.id.clone(),
            machine_id: source.machine.id.clone(),
            layout_id: source.layout.id.clone(),
            position: gm.position,
            volume_id: src_vol_id.to_owned(),
            volume_guid: lm.guid.clone(),
            snapshot_id: gm.id.clone(),
            snapshot_guid: gm.snapshot_guid.clone().unwrap_or_default(),
            bytes: lm.capacity_bytes,
        };
        if gm.position == 0 {
            let source_template_id = state
                .store
                .get_root_disk_for_machine(&source.machine.id)?
                .map(|r| r.template_id)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    ServerError::conflict(
                        "generation-clone-incomplete",
                        "source root disk has no template_id",
                    )
                })?;
            let disk = RootDiskRecord {
                clone_source: Some(origin.clone()),
                id: dst_vol_id.clone(),
                machine_id: clone_machine.id.clone(),
                store_id: pool.id.clone(),
                generation_id: candidate_id.clone(),
                template_id: source_template_id,
                capacity_bytes: lm.capacity_bytes,
                stage: "ready".to_owned(),
                guid: Some(info.guid),
                origin_guid: info.origin_guid,
                actor_uid: actor,
                created_at: now,
                updated_at: now,
                error_code: None,
            };
            state.store.upsert_root_disk(&disk)?;
            cloned_root = Some(disk);
        } else {
            let dv = DataVolumeRecord {
                clone_source: Some(origin.clone()),
                id: dst_vol_id.clone(),
                machine_id: clone_machine.id.clone(),
                store_id: pool.id.clone(),
                key: lm.volume_key.clone(),
                capacity_bytes: lm.capacity_bytes,
                guid: Some(info.guid),
                stage: "ready".to_owned(),
                actor_uid: actor,
                request_id: random_hex_id(),
                created_at: now,
                updated_at: now,
                error_code: None,
            };
            state.store.upsert_data_volume(&dv)?;
            cloned_data.push(dv);
        }
        volume_ids.push(dst_vol_id.clone());
        clone_members.push(GenerationCloneMemberRow {
            clone_id: clone_id.clone(),
            position: gm.position,
            destination_id: dst_vol_id,
            source_snapshot_id: gm.id.clone(),
            origin,
        });
    }

    let root = cloned_root.ok_or_else(|| {
        ServerError::conflict(
            "generation-clone-incomplete",
            "source generation missing root at position 0",
        )
    })?;
    let layout =
        publish_layout_for_machine(state, &clone_machine.id, &root, &req.request_id, actor)?;

    let mut clone = GenerationClone {
        id: clone_id,
        actor_uid: actor,
        stage: "preparing".to_owned(),
        publication_id,
        candidate_id,
        source_filesystems: Vec::new(),
        filesystems: Vec::new(),
        volume_ids,
        layout_id: layout.id.clone(),
        filesystem: None,
        root: Some(root),
        data: cloned_data,
        layout: Some(layout),
        recipe_sha256: String::new(),
        preparation: None,
        first_attempt_id: None,
        second_attempt_id: None,
        identity: None,
        storage_check: None,
        source,
        machine: clone_machine.clone(),
        request: Some(CloneEcho {
            request_id: req.request_id.clone(),
            generation_id: req.generation_id.clone(),
            name: req.name.clone(),
            cpus: req.cpus,
            memory_mib: req.memory_mib,
        }),
        created_at: Some(now),
        updated_at: Some(now),
        error_code: None,
    };
    state
        .store
        .upsert_generation_clone(&clone, &req.request_id, &clone_members)?;

    clone.stage = "identity-preparing".to_owned();
    clone.updated_at = Some(state.clock.now());
    state
        .store
        .upsert_generation_clone(&clone, &req.request_id, &[])?;
    let _identity = ensure_host_identity_for_machine(state, &clone_machine.id, actor)?;
    let _ = ensure_network_lease_for_machine(state, &clone_machine.id, actor)?;
    clone.stage = "ready".to_owned();
    clone.updated_at = Some(state.clock.now());
    state
        .store
        .upsert_generation_clone(&clone, &req.request_id, &[])?;
    Ok(clone)
}

async fn clone_generation(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: CloneRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "generation-clone-incomplete",
        "expected one typed clone request",
    )?;
    let clone = run_blocking(move || run_clone_generation(&state, &req, actor, None, None)).await?;
    json_ok(&clone)
}
