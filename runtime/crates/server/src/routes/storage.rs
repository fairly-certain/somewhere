//! Storage pool, image templates, root disks, data volumes, and storage layouts routes.

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{
    BackingIdentity, DataVolumeRecord, ImageTemplateRecord, Machine, PersistentStorageRecord,
    PersistentVolumeRecord, RootDiskRecord, StorageLayoutRecord, StoragePoolRecord, StorageRequest,
};
use sw_machined_drivers::{DEFAULT_STORAGE_POOL, TEMPLATE_SNAPSHOT_NAME};
use sw_machined_store::{LayoutMemberRow, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::{SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, strict_json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/storage", get(get_storage))
        .route("/v1/storage/plan", post(plan_storage))
        .route("/v1/storage/initialise", post(init_storage))
        .route("/v1/disks", get(list_disks))
        .route("/v1/machines/{id}/root-disk", post(create_root_disk))
        .route("/v1/data-volumes", get(list_data_volumes))
        .route("/v1/machines/{id}/data-volumes", post(create_data_volume))
        .route("/v1/storage-layouts", get(list_storage_layouts))
        .route(
            "/v1/machines/{id}/storage-layouts",
            post(publish_storage_layout),
        )
        .route("/v1/machines/{id}/storage-head", get(get_storage_head))
}

#[derive(Debug, Deserialize)]
struct DataVolumeReq {
    request_id: String,
    key: String,
    #[serde(default)]
    capacity_gib: u32,
}

#[derive(Debug, Deserialize)]
struct PublishLayoutReq {
    request_id: String,
}

pub(crate) fn ensure_storage_pool(state: &AppState, actor: u32) -> ServerResult<StoragePoolRecord> {
    if let Some(pool) = state.store.get_storage_pool()? {
        return Ok(pool);
    }
    let req = StorageRequest {
        capacity_gib: 64,
        state_quota_gib: 8,
    };
    init_storage_pool(state, req, actor)
}

fn init_storage_pool(
    state: &AppState,
    req: StorageRequest,
    actor: u32,
) -> ServerResult<StoragePoolRecord> {
    if let Some(existing) = state.store.get_storage_pool()? {
        return Ok(existing);
    }
    let now = state.clock.now();
    let pool_name = DEFAULT_STORAGE_POOL.to_owned();
    let mut pool = StoragePoolRecord {
        pool_name: Some(pool_name.clone()),
        id: random_hex_id(),
        request: req.clone(),
        stage: "preparing".to_owned(),
        backing: BackingIdentity {
            device: 0,
            inode: 0,
            bytes: u64::from(req.capacity_gib) << 30,
        },
        guid: None,
        datasets: BTreeMap::new(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    state.store.upsert_storage_pool(&pool)?;
    let obs = state.drivers.storage.init_pool(&pool_name, &pool)?;
    let datasets = state.drivers.storage.ensure_datasets(&pool_name, &pool)?;
    pool.guid = Some(obs.guid);
    pool.datasets = datasets;
    pool.stage = "ready".to_owned();
    pool.updated_at = state.clock.now();
    state.store.upsert_storage_pool(&pool)?;
    Ok(pool)
}

fn resolve_image_path(state: &AppState, image_sha256: &str) -> ServerResult<PathBuf> {
    let dir = crate::routes::artifacts::artifact_dir(&state.state_dir, "image", image_sha256);
    if let Some(artifact) = state.store.get_artifact("image", image_sha256)? {
        for f in &artifact.description.files {
            let p = dir.join(&f.path);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    for name in ["rootfs.ext4", "image.ext4", "manifest.json"] {
        let p = dir.join(name);
        if p.is_file() {
            return Ok(p);
        }
    }
    Ok(dir.join("rootfs.ext4"))
}

pub(crate) fn ensure_root_disk_and_layout(
    state: &AppState,
    machine: &Machine,
    actor: u32,
) -> ServerResult<(RootDiskRecord, StorageLayoutRecord)> {
    let pool = ensure_storage_pool(state, actor)?;
    let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);

    let root = if let Some(existing) = state.store.get_root_disk_for_machine(&machine.id)? {
        existing
    } else {
        let template = match state
            .store
            .get_image_template_by_digest(&pool.id, &machine.spec.image_sha256)?
        {
            Some(t) => t,
            None => {
                let tpl_id = random_hex_id();
                let bytes = (u64::from(machine.spec.disk_gib.max(8))) << 30;
                let image_path = resolve_image_path(state, &machine.spec.image_sha256)?;
                let info = state.drivers.storage.create_template(
                    pool_name,
                    &pool.id,
                    &tpl_id,
                    &machine.spec.image_sha256,
                    &image_path,
                    bytes,
                )?;
                let now = state.clock.now();
                let tpl = ImageTemplateRecord {
                    id: tpl_id,
                    store_id: pool.id.clone(),
                    image_sha256: machine.spec.image_sha256.clone(),
                    source: sw_machined_core::wire::ArtifactFileRecord {
                        path: "rootfs.ext4".to_owned(),
                        sha256: machine.spec.image_sha256.clone(),
                        bytes: i64::try_from(bytes).unwrap_or(i64::MAX),
                    },
                    capacity_bytes: i64::try_from(bytes).unwrap_or(i64::MAX),
                    stage: "ready".to_owned(),
                    guid: Some(info.guid),
                    snapshot_guid: info.snapshot_guid,
                    actor_uid: actor,
                    created_at: now,
                    updated_at: now,
                    error_code: None,
                };
                state.store.upsert_image_template(&tpl)?;
                tpl
            }
        };
        let disk_id = random_hex_id();
        let bytes = (u64::from(machine.spec.disk_gib.max(8))) << 30;
        let snap = format!(
            "{pool_name}/images/{}@{TEMPLATE_SNAPSHOT_NAME}",
            template.id
        );
        let info = state.drivers.storage.clone_snapshot(
            pool_name,
            &snap,
            &pool.id,
            &machine.id,
            &disk_id,
            "root",
            bytes,
        )?;
        let now = state.clock.now();
        let disk = RootDiskRecord {
            clone_source: None,
            id: disk_id,
            machine_id: machine.id.clone(),
            store_id: pool.id.clone(),
            generation_id: None,
            template_id: template.id,
            capacity_bytes: i64::try_from(bytes).unwrap_or(i64::MAX),
            stage: "ready".to_owned(),
            guid: Some(info.guid),
            origin_guid: info.origin_guid,
            actor_uid: actor,
            created_at: now,
            updated_at: now,
            error_code: None,
        };
        state.store.upsert_root_disk(&disk)?;
        disk
    };

    let layout = if let Some(head) = state.store.get_machine_storage_head(&machine.id)? {
        head
    } else {
        publish_layout_for_machine(state, &machine.id, &root, &random_hex_id(), actor)?
    };
    Ok((root, layout))
}

pub(crate) fn publish_layout_for_machine(
    state: &AppState,
    machine_id: &str,
    root: &RootDiskRecord,
    request_id: &str,
    actor: u32,
) -> ServerResult<StorageLayoutRecord> {
    let previous = state.store.get_machine_storage_head(machine_id)?;
    let data_vols = state.store.list_data_volumes(Some(machine_id))?;
    let mut volumes = vec![PersistentVolumeRecord {
        key: None,
        id: root.id.clone(),
        role: "root".to_owned(),
        store_id: root.store_id.clone(),
        guid: root.guid.clone().unwrap_or_default(),
        bytes: root.capacity_bytes,
    }];
    let mut members = vec![LayoutMemberRow {
        position: 0,
        root_id: Some(root.id.clone()),
        data_id: None,
        store_id: root.store_id.clone(),
        guid: root.guid.clone().unwrap_or_default(),
        capacity_bytes: root.capacity_bytes,
        volume_key: String::new(),
    }];
    for (idx, dv) in data_vols.into_iter().enumerate() {
        let pos = i32::try_from(idx + 1).unwrap_or(15);
        volumes.push(PersistentVolumeRecord {
            key: Some(dv.key.clone()),
            id: dv.id.clone(),
            role: "data".to_owned(),
            store_id: dv.store_id.clone(),
            guid: dv.guid.clone().unwrap_or_default(),
            bytes: dv.capacity_bytes,
        });
        members.push(LayoutMemberRow {
            position: pos,
            root_id: None,
            data_id: Some(dv.id),
            store_id: dv.store_id,
            guid: dv.guid.unwrap_or_default(),
            capacity_bytes: dv.capacity_bytes,
            volume_key: dv.key,
        });
    }
    let layout = StorageLayoutRecord {
        id: random_hex_id(),
        machine_id: machine_id.to_owned(),
        previous_layout_id: previous.map(|p| p.id),
        actor_uid: actor,
        request_id: request_id.to_owned(),
        storage: PersistentStorageRecord {
            layout: if members.len() > 1 { 2 } else { 1 },
            machine_id: machine_id.to_owned(),
            volumes,
        },
        published_at: state.clock.now(),
    };
    state.store.publish_storage_layout(&layout, &members)?;
    Ok(layout)
}

async fn get_storage(State(state): State<AppState>) -> ServerResult<Response> {
    let pool = state.store.get_storage_pool()?;
    let templates = state.store.list_image_templates()?;
    let disks = state.store.list_root_disks()?;
    json_ok(&serde_json::json!({
        "pool": pool,
        "templates": templates,
        "disks": disks,
    }))
}

async fn plan_storage(body: Bytes) -> ServerResult<Response> {
    let req: StorageRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "storage-request-invalid",
        "expected a valid storage request",
    )?;
    json_ok(&serde_json::json!({
        "pool": DEFAULT_STORAGE_POOL,
        "capacity_gib": req.capacity_gib,
        "state_quota_gib": req.state_quota_gib,
    }))
}

async fn init_storage(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: StorageRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "storage-request-invalid",
        "expected a valid storage request",
    )?;
    let pool = init_storage_pool(&state, req, actor)?;
    json_ok(&pool)
}

async fn list_disks(State(state): State<AppState>) -> ServerResult<Response> {
    let disks = state.store.list_root_disks()?;
    json_ok(&disks)
}

async fn create_root_disk(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let (disk, _) = ensure_root_disk_and_layout(&state, &machine, actor)?;
    json_ok(&disk)
}

async fn list_data_volumes(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    let mid = query
        .get("machine")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let vols = state.store.list_data_volumes(mid)?;
    json_ok(&vols)
}

async fn create_data_volume(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let req: DataVolumeReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "data-volume-invalid",
        "expected a valid data volume request",
    )?;
    if !is_hex_id(&req.request_id) || req.key.trim().is_empty() {
        return Err(ServerError::bad_request(
            "data-volume-invalid",
            "request_id must be 32-hex and key must be non-empty",
        ));
    }
    let _ = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let pool = ensure_storage_pool(&state, actor)?;
    let pool_name = pool.pool_name.as_deref().unwrap_or(DEFAULT_STORAGE_POOL);
    let vol_id = random_hex_id();
    let bytes = (u64::from(req.capacity_gib.max(1))) << 30;
    let info = state
        .drivers
        .storage
        .create_zvol(pool_name, &pool.id, &id, &vol_id, "data", bytes)?;
    let now = state.clock.now();
    let vol = DataVolumeRecord {
        clone_source: None,
        id: vol_id,
        machine_id: id,
        store_id: pool.id,
        key: req.key,
        capacity_bytes: i64::try_from(bytes).unwrap_or(i64::MAX),
        guid: Some(info.guid),
        stage: "ready".to_owned(),
        actor_uid: actor,
        request_id: req.request_id,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    state.store.upsert_data_volume(&vol)?;
    json_ok(&vol)
}

async fn list_storage_layouts(
    State(state): State<AppState>,
    Query(query): Query<BTreeMap<String, String>>,
) -> ServerResult<Response> {
    let mid = query
        .get("machine")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let layouts = state.store.list_storage_layouts(mid)?;
    json_ok(&layouts)
}

async fn publish_storage_layout(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let req: PublishLayoutReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "storage-layout-invalid",
        "expected a valid storage layout request",
    )?;
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "storage-layout-invalid",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let (root, _) = ensure_root_disk_and_layout(&state, &machine, actor)?;
    let layout = publish_layout_for_machine(&state, &id, &root, &req.request_id, actor)?;
    json_ok(&layout)
}

async fn get_storage_head(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let head = state.store.get_machine_storage_head(&id)?;
    json_ok(&head)
}
