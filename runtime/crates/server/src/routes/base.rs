//! Builder storage, seal reservations/preparations/captures, base generations,
//! verifications, inspections, probes, releases, and campaigns routes.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::Value;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::wire::{
    BaseGenerationRecord, BuilderSealCaptureRecord, BuilderSealPreparationRecord,
    BuilderSealReservationRecord, BuilderStorageRecord, DiskGenerationRecord, ExitStatusRecord,
    VolumeCheckpoint,
};
use sw_machined_drivers::DEFAULT_STORAGE_POOL;
use sw_machined_store::{DiskGenerationMemberRow, is_hex_id};

use crate::error::{ServerError, ServerResult};
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/builder-storage",
            get(list_builder_storage).post(create_builder_storage),
        )
        .route("/v1/builder-seal-reservations", get(list_seal_reservations))
        .route(
            "/v1/base-builders/{id}/seal-reservations",
            post(create_seal_reservation),
        )
        .route(
            "/v1/builder-seal-reservations/{id}/abandon",
            post(abandon_seal_reservation),
        )
        .route("/v1/builder-seal-preparations", get(list_seal_preparations))
        .route(
            "/v1/builder-seal-reservations/{id}/prepare",
            post(prepare_seal),
        )
        .route(
            "/v1/builder-seal-reservations/{id}/prepare-application",
            post(prepare_seal_application),
        )
        .route("/v1/builder-seal-captures", get(list_seal_captures))
        .route(
            "/v1/builder-seal-reservations/{id}/capture",
            post(capture_seal),
        )
        .route(
            "/v1/base-generations",
            get(list_base_generations).post(create_base_generation),
        )
        .route(
            "/v1/base-generations/{id}/verification-clones",
            post(create_verification_clones),
        )
}

#[derive(Debug, Deserialize)]
struct MachineReq {
    request_id: String,
    machine_id: String,
}

#[derive(Debug, Deserialize)]
struct ReqIdOnly {
    request_id: String,
}

#[derive(Debug, Deserialize)]
struct BaseGenReq {
    request_id: String,
    capture_id: String,
    #[serde(default)]
    checkpoint_id: Option<String>,
    #[serde(default)]
    disk_generation_id: Option<String>,
}

async fn list_builder_storage(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BuilderStorageRecord> = state.list_table_records("builder_storage", "id")?;
    json_ok(&items)
}

async fn create_builder_storage(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: MachineReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "builder-storage-invalid",
        "expected a valid builder storage request",
    )?;
    if !is_hex_id(&req.request_id) || !is_hex_id(&req.machine_id) {
        return Err(ServerError::bad_request(
            "builder-storage-invalid",
            "request_id and machine_id must be 32-hex",
        ));
    }
    let machine = state
        .store
        .get_machine(&req.machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let (root, layout) =
        crate::routes::storage::ensure_root_disk_and_layout(&state, &machine, actor)?;
    let now = state.clock.now();
    let rec = BuilderStorageRecord {
        id: random_hex_id(),
        machine,
        store_id: root.store_id.clone(),
        actor_uid: actor,
        request_id: req.request_id,
        request: None,
        volume_ids: vec![root.id.clone()],
        filesystems: Vec::new(),
        root: Some(root),
        data: Vec::new(),
        layout: Some(layout.clone()),
        boots: Vec::new(),
        recipe_sha256: sha256_hex(b"builder-storage-v1"),
        stage: "ready".to_owned(),
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    state
        .store
        .upsert_builder_storage(&rec, &layout.id, &rec.recipe_sha256, &[])?;
    json_ok(&rec)
}

async fn list_seal_reservations(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BuilderSealReservationRecord> =
        state.list_table_records("builder_seal_reservations", "id")?;
    json_ok(&items)
}

async fn create_seal_reservation(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let req: ReqIdOnly = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "builder-seal-invalid",
        "expected a valid seal reservation request",
    )?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let (root, _) = crate::routes::storage::ensure_root_disk_and_layout(&state, &machine, actor)?;
    let attempt = state.store.latest_launch_for_machine(&id)?.ok_or_else(|| {
        ServerError::conflict("builder-not-booted", "builder has no launch attempt")
    })?;
    let now = state.clock.now();
    let res = BuilderSealReservationRecord {
        storage: None,
        id: random_hex_id(),
        request_id: req.request_id,
        actor_uid: actor,
        machine,
        root,
        attempt_id: attempt.id.clone(),
        host_boot_id: attempt.host_boot_id,
        guest_boot_id: attempt.process.guest_boot_id.unwrap_or_default(),
        invocation_id: attempt.process.invocation_id.unwrap_or(attempt.id),
        stage: "held".to_owned(),
        abandon_actor_uid: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_builder_seal_reservation(&res)?;
    let builder_row: Option<(String, String)> = state.store.with_reader(|conn| {
        let mut stmt = conn.prepare(
            "SELECT id, layout_id FROM builder_storage WHERE machine_id=?1 ORDER BY rowid DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map([&id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        match rows.next() {
            Some(Ok(pair)) => Ok(Some(pair)),
            Some(Err(e)) => Err(e.into()),
            None => Ok(None),
        }
    })?;
    if let Some((builder_id, layout_id)) = builder_row {
        state.store.insert_builder_seal_storage(
            &res.id,
            &builder_id,
            &layout_id,
            &serde_json::json!({
                "builder_id": builder_id,
                "layout_id": layout_id,
            }),
        )?;
    }
    json_ok(&res)
}

async fn abandon_seal_reservation(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "seal-reservation-not-found",
        "seal reservation not found",
    )?;
    let mut res: BuilderSealReservationRecord = state.store.with_reader(|conn| {
        let mut stmt = conn.prepare("SELECT record FROM builder_seal_reservations WHERE id=?1")?;
        let mut rows = stmt.query_map([&id], |r| r.get::<_, Vec<u8>>(0))?;
        let b = match rows.next() {
            Some(Ok(v)) => v,
            Some(Err(e)) => return Err(e.into()),
            None => {
                return Err(sw_machined_store::StoreError::not_found(
                    "builder_seal_reservations",
                    &id,
                ));
            }
        };
        Ok(serde_json::from_slice(&b)?)
    })?;
    res.stage = "abandoned".to_owned();
    res.abandon_actor_uid = Some(actor);
    res.updated_at = state.clock.now();
    state.store.upsert_builder_seal_reservation(&res)?;
    json_ok(&res)
}

async fn list_seal_preparations(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BuilderSealPreparationRecord> =
        state.list_table_records("builder_seal_preparations", "reservation_id")?;
    json_ok(&items)
}

async fn do_prepare_seal(
    state: &AppState,
    id: &str,
    actor: u32,
    application: Option<Value>,
) -> ServerResult<BuilderSealPreparationRecord> {
    require_id_or_404(
        id,
        "seal-reservation-not-found",
        "seal reservation not found",
    )?;
    let now = state.clock.now();
    let prep = BuilderSealPreparationRecord {
        storage: None,
        application,
        reservation_id: id.to_owned(),
        binding: serde_json::json!({}),
        actor_uid: actor,
        stage: "prepared".to_owned(),
        receipt: None,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    state.store.upsert_builder_seal_preparation(&prep)?;
    Ok(prep)
}

async fn prepare_seal(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let prep = do_prepare_seal(&state, &id, actor, None).await?;
    json_ok(&prep)
}

async fn prepare_seal_application(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let app: Value = if body.is_empty() {
        serde_json::json!({})
    } else {
        strict_json(
            &body,
            SMALL_JSON_LIMIT,
            "builder-seal-invalid",
            "expected valid application preparation payload",
        )?
    };
    let prep = do_prepare_seal(&state, &id, actor, Some(app)).await?;
    json_ok(&prep)
}

async fn list_seal_captures(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BuilderSealCaptureRecord> =
        state.list_table_records("builder_seal_captures", "reservation_id")?;
    json_ok(&items)
}

async fn capture_seal(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "seal-reservation-not-found",
        "seal reservation not found",
    )?;
    let capture = run_blocking(move || -> ServerResult<BuilderSealCaptureRecord> {
        let res: BuilderSealReservationRecord = state.store.with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT record FROM builder_seal_reservations WHERE id=?1")?;
            let mut rows = stmt.query_map([&id], |r| r.get::<_, Vec<u8>>(0))?;
            let b = match rows.next() {
                Some(Ok(v)) => v,
                Some(Err(e)) => return Err(e.into()),
                None => {
                    return Err(sw_machined_store::StoreError::not_found(
                        "builder_seal_reservations",
                        &id,
                    ));
                }
            };
            Ok(serde_json::from_slice(&b)?)
        })?;
        let layout_id_opt: Option<String> = state.store.with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT layout_id FROM builder_seal_storage WHERE reservation_id=?1")?;
            let mut rows = stmt.query_map([&id], |r| r.get::<_, String>(0))?;
            match rows.next() {
                Some(Ok(v)) => Ok(Some(v)),
                Some(Err(e)) => Err(e.into()),
                None => Ok(None),
            }
        })?;
        let layout = match layout_id_opt {
            Some(lid) => state
                .store
                .list_storage_layouts(Some(&res.machine.id))?
                .into_iter()
                .find(|l| l.id == lid),
            None => state.store.get_machine_storage_head(&res.machine.id)?,
        }
        .ok_or_else(|| {
            ServerError::conflict("storage-unavailable", "builder seal has no storage layout")
        })?;
        let pool_name = state
            .store
            .get_storage_pool()?
            .and_then(|p| p.pool_name)
            .unwrap_or_else(|| DEFAULT_STORAGE_POOL.to_owned());

        let now = state.clock.now();
        let gen_id = random_hex_id();
        // Insert planned disk_generation FIRST so builder_capture_complete_insert trigger passes.
        let mut disk_gen = DiskGenerationRecord {
            seal_id: Some(id.clone()),
            suspension_id: None,
            id: gen_id.clone(),
            machine: res.machine.clone(),
            layout: layout.clone(),
            actor_uid: actor,
            request_id: random_hex_id(),
            stage: "planned".to_owned(),
            snapshots: Vec::new(),
            error_code: None,
            created_at: now,
            updated_at: now,
        };
        state.store.upsert_disk_generation(&disk_gen, &[])?;

        let mut capture = BuilderSealCaptureRecord {
            complete: None,
            reservation_id: id.clone(),
            checkpoint_id: None,
            binding: serde_json::json!({
                "reservation_id": id,
                "layout_id": layout.id,
                "disk_generation_id": gen_id,
            }),
            exit: ExitStatusRecord {
                attempt_id: res.attempt_id,
                machine_id: res.machine.id.clone(),
                available: false,
                host_boot_id: Some(res.host_boot_id),
                invocation_id: Some(res.invocation_id),
                result: None,
                code: None,
                status: None,
            },
            filesystem: None,
            actor_uid: actor,
            stage: "planned".to_owned(),
            created_at: now,
            updated_at: now,
        };
        state
            .store
            .upsert_builder_seal_capture(&capture, Some(&gen_id))?;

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
                .snapshot_zvol(&pool_name, &ds, &snap_id)?;
            members.push(DiskGenerationMemberRow {
                id: snap_id.clone(),
                generation_id: gen_id.clone(),
                machine_id: res.machine.id.clone(),
                layout_id: layout.id.clone(),
                position: m.position,
                snapshot_guid: Some(guid.clone()),
            });
            snapshots.push(VolumeCheckpoint {
                id: snap_id,
                guid: Some(guid),
            });
        }

        // Transition disk_generation to 'ready' BEFORE updating capture to 'captured'.
        disk_gen.snapshots = snapshots;
        disk_gen.stage = "ready".to_owned();
        disk_gen.updated_at = state.clock.now();
        state.store.upsert_disk_generation(&disk_gen, &members)?;

        capture.stage = "captured".to_owned();
        capture.complete = Some(serde_json::json!({
            "disk_generation_id": gen_id,
            "layout_id": layout.id,
        }));
        capture.updated_at = state.clock.now();
        state
            .store
            .upsert_builder_seal_capture(&capture, Some(&gen_id))?;
        Ok(capture)
    })
    .await?;
    json_ok(&capture)
}

async fn list_base_generations(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_base_generations()?;
    json_ok(&items)
}

async fn create_base_generation(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: BaseGenReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "base-generation-invalid",
        "expected a valid base generation request",
    )?;
    let generation = BaseGenerationRecord {
        disk_generation_id: req.disk_generation_id,
        storage_sha256: None,
        snapshot_set_sha256: None,
        id: random_hex_id(),
        capture_id: req.capture_id,
        checkpoint_id: req.checkpoint_id,
        snapshot_guid: None,
        actor_uid: actor,
        request_id: req.request_id,
        created_at: state.clock.now(),
    };
    state.store.insert_base_generation(&generation)?;
    json_ok(&generation)
}

async fn create_verification_clones(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(
        &id,
        "base-generation-not-found",
        "base generation not found",
    )?;
    let generation = state.store.get_base_generation(&id)?.ok_or_else(|| {
        ServerError::not_found("base-generation-not-found", "base generation not found")
    })?;
    json_ok(&generation)
}
