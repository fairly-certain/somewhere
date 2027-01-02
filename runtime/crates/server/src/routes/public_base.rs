//! Application base publications, published clones, public base builds, and public base data.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{Extensions, HeaderMap};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::Value;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::wire::{
    BasePublication, BasePublicationRequest, CloneRequest, PublicBaseBuildRecord,
    PublicBaseDataRecord, PublicationCloneRequest,
};
use sw_machined_store::PublicBaseBuildFileRow;

use crate::error::{ServerError, ServerResult};
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/application-base", get(get_application_base))
        .route(
            "/v1/application-bases",
            get(list_application_bases).post(publish_application_base),
        )
        .route("/v1/application-bases/{id}/clones", post(clone_publication))
        .route(
            "/v1/public-base-builds",
            get(list_public_builds).post(create_public_build),
        )
        .route(
            "/v1/public-base-builds/{id}/files",
            get(list_public_build_files),
        )
        .route(
            "/v1/public-base-builds/{id}/files/{position}",
            post(upload_public_build_file),
        )
        .route("/v1/public-base-builds/{id}/run", post(run_public_build))
        .route("/v1/public-base-builds/{id}/pin", post(pin_public_build))
        .route(
            "/v1/reusable-builders/{id}/inspect",
            post(inspect_reusable_builder),
        )
        .route(
            "/v1/reusable-builders/{id}/facts",
            post(reusable_builder_facts),
        )
        .route(
            "/v1/public-base-data",
            get(list_public_data).post(create_public_data),
        )
        .route("/v1/public-base-data/{id}/run", post(run_public_data))
}

#[derive(Debug, Deserialize)]
struct PublicBuildReq {
    request_id: String,
    builder_id: String,
    layout_id: String,
    #[serde(default)]
    inputs: Value,
}

#[derive(Debug, Deserialize)]
struct PublicDataReq {
    request_id: String,
    build_id: String,
    #[serde(default)]
    inputs: Value,
}

async fn get_application_base(State(state): State<AppState>) -> ServerResult<Response> {
    let head = state.store.current_application_base()?;
    json_ok(&head)
}

async fn list_application_bases(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_base_publications()?;
    json_ok(&items)
}

async fn publish_application_base(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: BasePublicationRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "base-publication-invalid",
        "expected a valid application base publication request",
    )?;
    let campaign = state
        .store
        .get_base_campaign(&req.campaign_id)?
        .ok_or_else(|| ServerError::not_found("base-campaign-not-found", "campaign not found"))?;
    let head = state.store.current_application_base()?;
    let prev_id = head.publication.as_ref().map(|p| p.id.as_str());
    if let Some(expected) = req.expected_publication_id.as_deref()
        && prev_id != Some(expected)
    {
        return Err(ServerError::conflict(
            "base-publication-head-mismatch",
            "expected publication head does not match current head",
        ));
    }
    let pub_rec = BasePublication {
        gate: campaign.gate,
        id: random_hex_id(),
        request: Some(req.clone()),
        policy: "complete-campaign-v1".to_owned(),
        actor_uid: actor,
        published_at: Some(state.clock.now()),
    };
    state.store.publish_application_base(
        &pub_rec,
        &req.candidate_id,
        &req.campaign_id,
        prev_id,
        &req.request_id,
    )?;
    json_ok(&pub_rec)
}

async fn clone_publication(
    State(state): State<AppState>,
    ext: Extensions,
    Path(pub_id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &pub_id,
        "publication-not-found",
        "application base publication not found",
    )?;
    let req: PublicationCloneRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "published-clone-incomplete",
        "expected a valid publication clone request",
    )?;
    if req.publication_id != pub_id {
        return Err(ServerError::bad_request(
            "published-clone-incomplete",
            "request publication_id does not match URL path",
        ));
    }
    let clone = run_blocking(move || {
        let publication = state.store.get_base_publication(&pub_id)?.ok_or_else(|| {
            ServerError::not_found(
                "publication-not-found",
                "application base publication not found",
            )
        })?;
        let candidate_id = publication
            .request
            .as_ref()
            .map(|r| r.candidate_id.clone())
            .ok_or_else(|| {
                ServerError::conflict("published-clone-incomplete", "publication has no candidate")
            })?;
        let candidate = state
            .store
            .get_base_generation(&candidate_id)?
            .ok_or_else(|| {
                ServerError::conflict(
                    "published-clone-incomplete",
                    "candidate generation not found",
                )
            })?;
        let gen_id = candidate.disk_generation_id.ok_or_else(|| {
            ServerError::conflict(
                "published-clone-incomplete",
                "candidate has no disk generation",
            )
        })?;
        let clone_req = CloneRequest {
            request_id: req.request_id,
            generation_id: gen_id,
            name: req.name,
            cpus: req.cpus,
            memory_mib: req.memory_mib,
        };
        crate::routes::clones::run_clone_generation(
            &state,
            &clone_req,
            actor,
            Some(pub_id),
            Some(candidate_id),
        )
    })
    .await?;
    json_ok(&clone)
}

async fn list_public_builds(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_public_base_builds()?;
    json_ok(&items)
}

async fn create_public_build(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: PublicBuildReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "public-build-invalid",
        "expected a valid public base build request",
    )?;
    let builder = state
        .store
        .get_builder_storage(&req.builder_id)?
        .ok_or_else(|| {
            ServerError::not_found("builder-storage-not-found", "builder storage not found")
        })?;
    let inputs_sha = sha256_hex(&serde_json::to_vec(&req.inputs).unwrap_or_default());
    let now = state.clock.now();
    let rec = PublicBaseBuildRecord {
        id: random_hex_id(),
        builder_id: req.builder_id,
        layout_id: req.layout_id.clone(),
        layout_sha256: sha256_hex(req.layout_id.as_bytes()),
        actor_uid: actor,
        request_id: req.request_id,
        inputs: req.inputs,
        review: serde_json::json!({}),
        stage: "planned".to_owned(),
        result: None,
        created_at: now,
        updated_at: now,
    };
    state
        .store
        .upsert_public_base_build(&rec, &builder.machine.id, &inputs_sha)?;
    json_ok(&rec)
}

async fn list_public_build_files(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "public-build-not-found", "public base build not found")?;
    let files: Vec<Value> = state
        .store
        .with_reader(|conn| {
            let mut stmt = conn.prepare(
                "SELECT position, name, sha256, bytes FROM public_base_build_files WHERE build_id=?1 ORDER BY position",
            )?;
            let rows = stmt.query_map([&id], |r| {
                Ok(serde_json::json!({
                    "position": r.get::<_, i32>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "sha256": r.get::<_, String>(2)?,
                    "bytes": r.get::<_, i64>(3)?,
                }))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;
    json_ok(&files)
}

fn resolve_boot_binding(
    state: &AppState,
    machine_id: &str,
    query: &BTreeMap<String, String>,
    headers: &HeaderMap,
) -> ServerResult<(String, String)> {
    let q_attempt = query
        .get("attempt_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let h_attempt = headers
        .get("x-sw-attempt-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());
    let q_boot = query
        .get("guest_boot_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    let h_boot = headers
        .get("x-sw-guest-boot-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty());

    if let (Some(a), Some(b)) = (q_attempt.or(h_attempt), q_boot.or(h_boot)) {
        return Ok((a.to_owned(), b.to_owned()));
    }
    let attempt = state
        .store
        .latest_launch_for_machine(machine_id)?
        .ok_or_else(|| {
            ServerError::bad_request(
                "public-build-file-unbound",
                "public base build file requires attempt_id and guest_boot_id",
            )
        })?;
    let boot_id = attempt
        .process
        .guest_boot_id
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ServerError::bad_request(
                "public-build-file-unbound",
                "active launch attempt has no guest_boot_id; supply attempt_id and guest_boot_id",
            )
        })?;
    Ok((attempt.id, boot_id))
}

async fn upload_public_build_file(
    State(state): State<AppState>,
    Path((id, position)): Path<(String, i32)>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> ServerResult<Response> {
    require_id_or_404(&id, "public-build-not-found", "public base build not found")?;
    let build = state.store.get_public_base_build(&id)?.ok_or_else(|| {
        ServerError::not_found("public-build-not-found", "public base build not found")
    })?;
    let builder = state
        .store
        .get_builder_storage(&build.builder_id)?
        .ok_or_else(|| {
            ServerError::not_found("builder-storage-not-found", "builder storage not found")
        })?;
    if body.is_empty() {
        return Err(ServerError::bad_request(
            "public-build-file-empty",
            "public base build file body must not be empty",
        ));
    }
    let (attempt_id, guest_boot_id) =
        resolve_boot_binding(&state, &builder.machine.id, &query, &headers)?;
    let checked_at = state.clock.now().to_string();
    let digest = sha256_hex(&body);
    let bytes = i64::try_from(body.len()).unwrap_or(0);
    let row = PublicBaseBuildFileRow {
        build_id: id,
        position,
        name: format!("file-{position}"),
        sha256: digest.clone(),
        bytes,
        attempt_id: Some(attempt_id.clone()),
        guest_boot_id: Some(guest_boot_id.clone()),
        checked_at: Some(checked_at.clone()),
    };
    state.store.insert_public_base_build_file(&row)?;
    json_ok(&serde_json::json!({
        "position": position,
        "sha256": digest,
        "bytes": bytes,
        "attempt_id": attempt_id,
        "guest_boot_id": guest_boot_id,
        "checked_at": checked_at,
    }))
}

async fn run_public_build(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "public-build-not-found", "public base build not found")?;
    let mut build = state.store.get_public_base_build(&id)?.ok_or_else(|| {
        ServerError::not_found("public-build-not-found", "public base build not found")
    })?;
    let builder = state
        .store
        .get_builder_storage(&build.builder_id)?
        .ok_or_else(|| {
            ServerError::not_found("builder-storage-not-found", "builder storage not found")
        })?;
    let attempt = state
        .store
        .latest_launch_for_machine(&builder.machine.id)?
        .ok_or_else(|| {
            ServerError::conflict("builder-not-booted", "builder has no launch attempt to run")
        })?;
    let guest_boot_id = attempt
        .process
        .guest_boot_id
        .unwrap_or_else(|| format!("boot-{}", &attempt.id[..8]));
    let now = state.clock.now();
    state.store.insert_public_base_build_run(
        &build.id,
        &attempt.id,
        &guest_boot_id,
        &now.to_string(),
    )?;
    let inputs_sha = sha256_hex(&serde_json::to_vec(&build.inputs).unwrap_or_default());
    build.stage = "building".to_owned();
    build.updated_at = now;
    state
        .store
        .upsert_public_base_build(&build, &builder.machine.id, &inputs_sha)?;
    json_ok(&build)
}

async fn pin_public_build(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "public-build-not-found", "public base build not found")?;
    let mut build = state.store.get_public_base_build(&id)?.ok_or_else(|| {
        ServerError::not_found("public-build-not-found", "public base build not found")
    })?;
    let builder = state
        .store
        .get_builder_storage(&build.builder_id)?
        .ok_or_else(|| {
            ServerError::not_found("builder-storage-not-found", "builder storage not found")
        })?;
    let (attempt_id, guest_boot_id) = state.store.with_reader(|conn| {
        let mut stmt = conn.prepare(
            "SELECT attempt_id, guest_boot_id FROM public_base_build_runs WHERE build_id=?1 ORDER BY rowid DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map([&build.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        match rows.next() {
            Some(Ok(pair)) => Ok(pair),
            Some(Err(e)) => Err(e.into()),
            None => Err(sw_machined_store::StoreError::not_found(
                "public_base_build_runs",
                &build.id,
            )),
        }
    })?;
    let now = state.clock.now();
    state.store.insert_public_base_build_pin(
        &build.id,
        &attempt_id,
        &guest_boot_id,
        &now.to_string(),
    )?;
    let inputs_sha = sha256_hex(&serde_json::to_vec(&build.inputs).unwrap_or_default());
    build.stage = "ready".to_owned();
    build.updated_at = now;
    state
        .store
        .upsert_public_base_build(&build, &builder.machine.id, &inputs_sha)?;
    json_ok(&build)
}

async fn inspect_reusable_builder(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such reusable builder")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such reusable builder"))?;
    json_ok(&serde_json::json!({"machine_id": machine.id, "purpose": machine.spec.purpose}))
}

async fn reusable_builder_facts(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such reusable builder")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such reusable builder"))?;
    json_ok(&serde_json::json!({"machine_id": machine.id, "facts": {}}))
}

async fn list_public_data(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<PublicBaseDataRecord> = state.list_table_records("public_base_data", "id")?;
    json_ok(&items)
}

async fn create_public_data(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: PublicDataReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "public-data-invalid",
        "expected a valid public base data request",
    )?;
    let _ = state
        .store
        .get_public_base_build(&req.build_id)?
        .ok_or_else(|| {
            ServerError::not_found("public-build-not-found", "public base build not found")
        })?;
    let inputs_sha = sha256_hex(&serde_json::to_vec(&req.inputs).unwrap_or_default());
    let now = state.clock.now();
    let rec = PublicBaseDataRecord {
        id: random_hex_id(),
        build_id: req.build_id,
        actor_uid: actor,
        request_id: req.request_id,
        inputs: req.inputs,
        review: serde_json::json!({}),
        stage: "planned".to_owned(),
        result: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_public_base_data(&rec, &inputs_sha)?;
    json_ok(&rec)
}

async fn run_public_data(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "public-data-not-found", "public base data not found")?;
    let mut data = state.store.get_public_base_data(&id)?.ok_or_else(|| {
        ServerError::not_found("public-data-not-found", "public base data not found")
    })?;
    let build = state
        .store
        .get_public_base_build(&data.build_id)?
        .ok_or_else(|| {
            ServerError::not_found("public-build-not-found", "public base build not found")
        })?;
    let builder = state
        .store
        .get_builder_storage(&build.builder_id)?
        .ok_or_else(|| {
            ServerError::not_found("builder-storage-not-found", "builder storage not found")
        })?;
    let attempt = state
        .store
        .latest_launch_for_machine(&builder.machine.id)?
        .ok_or_else(|| {
            ServerError::conflict("builder-not-booted", "builder has no launch attempt to run")
        })?;
    let guest_boot_id = attempt
        .process
        .guest_boot_id
        .unwrap_or_else(|| format!("boot-{}", &attempt.id[..8]));
    let now = state.clock.now();
    state.store.insert_public_base_data_run(
        &data.id,
        &attempt.id,
        &guest_boot_id,
        &now.to_string(),
    )?;
    let inputs_sha = sha256_hex(&serde_json::to_vec(&data.inputs).unwrap_or_default());
    data.stage = "building".to_owned();
    data.updated_at = now;
    state.store.upsert_public_base_data(&data, &inputs_sha)?;
    json_ok(&data)
}
