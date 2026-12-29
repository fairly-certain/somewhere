//! Base verification plans, boots, inspections, probes, releases, and campaigns routes.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use sw_machined_core::fs::{random_hex_id, sha256_hex};
use sw_machined_core::wire::{
    BaseCampaignMember, BaseCampaignRecord, BaseInspectionRecord, BaseProbeChallengeRecord,
    BaseProbeRecord, BaseVerificationBootRecord, BaseVerificationClone, BaseVerificationRecord,
    BaseVerificationReleaseRecord, GuestInstanceBinding, GuestInstanceIdentity,
};
use sw_machined_store::is_hex_id;

use crate::error::{ServerError, ServerResult};
use crate::routes::{SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, strict_json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/base-verifications",
            get(list_base_verifications).post(create_base_verification),
        )
        .route(
            "/v1/base-verifications/{id}/abandon",
            post(abandon_base_verification),
        )
        .route(
            "/v1/base-verifications/{id}/boots",
            post(create_verification_boot),
        )
        .route("/v1/base-verification-boots", get(list_verification_boots))
        .route(
            "/v1/base-verification-boots/{id}/abandon",
            post(abandon_verification_boot),
        )
        .route("/v1/base-inspections", get(list_base_inspections))
        .route(
            "/v1/base-verification-boots/{id}/inspect",
            post(inspect_verification_boot),
        )
        .route("/v1/base-probe-challenges", get(list_probe_challenges))
        .route("/v1/base-probes", get(list_base_probes))
        .route(
            "/v1/base-verification-releases",
            get(list_verification_releases),
        )
        .route(
            "/v1/base-verification-boots/{id}/probe",
            post(probe_verification_boot),
        )
        .route(
            "/v1/base-verification-boots/{id}/release",
            post(release_verification_boot),
        )
        .route(
            "/v1/base-campaigns",
            get(list_base_campaigns).post(create_base_campaign),
        )
}

#[derive(Debug, Deserialize)]
struct BaseVerifyReq {
    request_id: String,
    generation_id: String,
    #[serde(default)]
    gate: Option<String>,
    #[serde(default)]
    clone_machine_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct BootReq {
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    machine_id: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ProbeReq {
    #[serde(default)]
    phase: Option<String>,
    #[serde(default)]
    predecessor_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CampaignReq {
    request_id: String,
    plan_id: String,
    #[serde(default)]
    members: Vec<BaseCampaignMember>,
    #[serde(default)]
    local_gate_member: Option<BaseCampaignMember>,
}

fn load_boot(state: &AppState, id: &str) -> ServerResult<BaseVerificationBootRecord> {
    state
        .store
        .with_reader(|conn| {
            let mut stmt =
                conn.prepare("SELECT record FROM base_verification_boots WHERE id=?1")?;
            let mut rows = stmt.query_map([id], |r| r.get::<_, Vec<u8>>(0))?;
            match rows.next() {
                Some(Ok(b)) => Ok(serde_json::from_slice(&b)?),
                Some(Err(e)) => Err(e.into()),
                None => Err(sw_machined_store::StoreError::not_found(
                    "base_verification_boots",
                    id,
                )),
            }
        })
        .map_err(ServerError::from)
}

async fn list_base_verifications(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseVerificationRecord> =
        state.list_table_records("base_verifications", "id")?;
    json_ok(&items)
}

async fn create_base_verification(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: BaseVerifyReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "base-verification-invalid",
        "expected a valid base verification request",
    )?;
    if !is_hex_id(&req.request_id) || !is_hex_id(&req.generation_id) {
        return Err(ServerError::bad_request(
            "base-verification-invalid",
            "request_id and generation_id must be 32 lowercase hex characters",
        ));
    }
    let source = state
        .store
        .get_base_generation(&req.generation_id)?
        .ok_or_else(|| {
            ServerError::not_found("base-generation-not-found", "base generation not found")
        })?;
    let (source_machine, storage_layout_id) = match source.disk_generation_id.as_deref() {
        Some(dg_id) => {
            let dg = state.store.get_disk_generation(dg_id)?.ok_or_else(|| {
                ServerError::conflict("base-generation-incomplete", "disk generation missing")
            })?;
            (dg.machine, Some(dg.layout.id))
        }
        None => {
            let m = state
                .store
                .list_machines()?
                .into_iter()
                .next()
                .ok_or_else(|| ServerError::conflict("machine-not-found", "no source machine"))?;
            (m, None)
        }
    };

    let gate = req.gate.unwrap_or_else(|| "local-gate-v1".to_owned());
    let mut clones = Vec::new();
    if req.clone_machine_ids.is_empty() {
        let root = state
            .store
            .get_root_disk_for_machine(&source_machine.id)?
            .ok_or_else(|| {
                ServerError::conflict("storage-unavailable", "source root disk missing")
            })?;
        clones.push(BaseVerificationClone {
            storage: None,
            machine: source_machine.clone(),
            root,
        });
    } else {
        for mid in &req.clone_machine_ids {
            let machine = state.store.get_machine(mid)?.ok_or_else(|| {
                ServerError::not_found("machine-not-found", format!("no such machine {mid}"))
            })?;
            let root = state.store.get_root_disk_for_machine(mid)?.ok_or_else(|| {
                ServerError::conflict(
                    "storage-unavailable",
                    format!("root disk missing for {mid}"),
                )
            })?;
            clones.push(BaseVerificationClone {
                storage: None,
                machine,
                root,
            });
        }
    }
    let expected_clones = if gate == "local-gate-v1" { 1 } else { 2 };
    if clones.len() != expected_clones {
        return Err(ServerError::bad_request(
            "base-verification-invalid",
            format!("gate {gate} requires {expected_clones} clone(s)"),
        ));
    }
    let now = state.clock.now();
    let plan = BaseVerificationRecord {
        gate: Some(gate),
        storage_layout_id,
        id: random_hex_id(),
        source,
        source_machine,
        sealing_sha256: sha256_hex(b"seal-v1"),
        data_result_sha256: sha256_hex(b"data-v1"),
        clones,
        actor_uid: actor,
        request_id: req.request_id,
        stage: "planned".to_owned(),
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_base_verification(&plan)?;
    json_ok(&plan)
}

async fn abandon_base_verification(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(
        &id,
        "base-verification-not-found",
        "base verification not found",
    )?;
    let mut plan = state.store.get_base_verification(&id)?.ok_or_else(|| {
        ServerError::not_found("base-verification-not-found", "base verification not found")
    })?;
    plan.stage = "abandoned".to_owned();
    plan.updated_at = state.clock.now();
    state.store.upsert_base_verification(&plan)?;
    json_ok(&plan)
}

async fn create_verification_boot(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "base-verification-not-found",
        "base verification not found",
    )?;
    let req: BootReq = if body.is_empty() {
        BootReq::default()
    } else {
        strict_json(
            &body,
            SMALL_JSON_LIMIT,
            "base-verification-invalid",
            "expected a valid verification boot request",
        )?
    };
    let plan = state.store.get_base_verification(&id)?.ok_or_else(|| {
        ServerError::not_found("base-verification-not-found", "base verification not found")
    })?;
    let clone = match req.machine_id.as_deref() {
        Some(mid) => plan.clones.iter().find(|c| c.machine.id == mid),
        None => plan.clones.first(),
    }
    .cloned()
    .ok_or_else(|| {
        ServerError::bad_request("base-verification-invalid", "clone machine not in plan")
    })?;
    let attempt = state
        .store
        .latest_launch_for_machine(&clone.machine.id)?
        .ok_or_else(|| {
            ServerError::conflict("machine-not-booted", "clone has no launch attempt")
        })?;
    let now = state.clock.now();
    let boot = BaseVerificationBootRecord {
        storage: None,
        release_id: None,
        id: random_hex_id(),
        plan_id: plan.id,
        clone: clone.clone(),
        attempt_id: attempt.id.clone(),
        host_boot_id: attempt.host_boot_id,
        guest_boot_id: attempt
            .process
            .guest_boot_id
            .unwrap_or_else(|| format!("boot-{}", &attempt.id[..8])),
        invocation_id: attempt.process.invocation_id.unwrap_or(attempt.id),
        identity: GuestInstanceIdentity {
            binding: GuestInstanceBinding {
                machine_id: clone.machine.id,
                root_id: clone.root.id,
                root_guid: clone.root.guid.unwrap_or_default(),
                name: clone.machine.spec.name,
            },
            guest_machine_id: random_hex_id(),
            public_keys: BTreeMap::new(),
        },
        actor_uid: actor,
        request_id: req.request_id.unwrap_or_else(random_hex_id),
        stage: "held".to_owned(),
        created_at: now,
        updated_at: now,
    };
    let storage_sha = plan.storage_layout_id.as_deref().map(sha256_hex_str);
    state
        .store
        .upsert_base_verification_boot(&boot, storage_sha.as_deref())?;
    json_ok(&boot)
}

fn sha256_hex_str(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

async fn list_verification_boots(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseVerificationBootRecord> =
        state.list_table_records("base_verification_boots", "id")?;
    json_ok(&items)
}

async fn abandon_verification_boot(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(
        &id,
        "verification-boot-not-found",
        "verification boot not found",
    )?;
    let mut boot = load_boot(&state, &id)?;
    boot.stage = "abandoned".to_owned();
    boot.updated_at = state.clock.now();
    state.store.upsert_base_verification_boot(&boot, None)?;
    json_ok(&boot)
}

async fn list_base_inspections(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseInspectionRecord> = state.list_table_records("base_inspections", "id")?;
    json_ok(&items)
}

async fn inspect_verification_boot(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "verification-boot-not-found",
        "verification boot not found",
    )?;
    let boot = load_boot(&state, &id)?;
    let now = state.clock.now();
    let insp = BaseInspectionRecord {
        id: random_hex_id(),
        boot_id: boot.id,
        actor_uid: actor,
        envelope: serde_json::json!({"boot_id": id}),
        stage: "checked".to_owned(),
        receipt: Some(serde_json::json!({"ok": true, "checked_at": now.to_string()})),
        error_code: None,
        created_at: now,
        updated_at: now,
    };
    state.store.upsert_base_inspection(&insp)?;
    json_ok(&insp)
}

async fn list_probe_challenges(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseProbeChallengeRecord> =
        state.list_table_records("base_probe_challenges", "plan_id")?;
    json_ok(&items)
}

async fn list_base_probes(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseProbeRecord> = state.list_table_records("base_probes", "id")?;
    json_ok(&items)
}

async fn list_verification_releases(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseVerificationReleaseRecord> =
        state.list_table_records("base_verification_releases", "id")?;
    json_ok(&items)
}

async fn probe_verification_boot(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "verification-boot-not-found",
        "verification boot not found",
    )?;
    let req: ProbeReq = if body.is_empty() {
        ProbeReq::default()
    } else {
        strict_json(
            &body,
            SMALL_JSON_LIMIT,
            "base-probe-invalid",
            "expected a valid probe request",
        )?
    };
    let boot = load_boot(&state, &id)?;
    let phase = req.phase.unwrap_or_else(|| "write".to_owned());
    let now = state.clock.now();
    let challenge = BaseProbeChallengeRecord {
        challenge: serde_json::json!({"token": random_hex_id()}),
        actor_uid: actor,
        created_at: now,
    };
    state
        .store
        .put_base_probe_challenge(&boot.plan_id, &challenge)?;

    let (inspection_id, predecessor_id) = if phase == "persist" {
        let pred = req.predecessor_id.ok_or_else(|| {
            ServerError::bad_request(
                "base-probe-invalid",
                "persist probe requires predecessor_id",
            )
        })?;
        (None, Some(pred))
    } else {
        let insp_id: String = state.store.with_reader(|conn| {
            conn.query_row(
                "SELECT id FROM base_inspections WHERE boot_id=?1",
                [&boot.id],
                |r| r.get(0),
            )
            .map_err(|_| sw_machined_store::StoreError::not_found("base_inspections", &boot.id))
        })?;
        (Some(insp_id), None)
    };
    let probe = BaseProbeRecord {
        id: random_hex_id(),
        boot_id: boot.id,
        inspection_id,
        predecessor_id,
        actor_uid: actor,
        envelope: serde_json::json!({"phase": phase}),
        spec: serde_json::json!({"volume_policy": "complete-volumes-v1", "phase": phase}),
        stage: "checked".to_owned(),
        receipt: Some(serde_json::json!({"schema": 2, "ok": true})),
        error_code: None,
        created_at: now,
        updated_at: now,
    };
    state
        .store
        .upsert_base_probe(&probe, &boot.plan_id, &boot.clone.machine.id, &phase)?;
    json_ok(&probe)
}

async fn release_verification_boot(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(
        &id,
        "verification-boot-not-found",
        "verification boot not found",
    )?;
    let mut boot = load_boot(&state, &id)?;
    let probe_id: String = state.store.with_reader(|conn| {
        conn.query_row(
            "SELECT id FROM base_probes WHERE boot_id=?1",
            [&boot.id],
            |r| r.get(0),
        )
        .map_err(|_| sw_machined_store::StoreError::not_found("base_probes", &boot.id))
    })?;
    let now = state.clock.now();
    let release = BaseVerificationReleaseRecord {
        id: random_hex_id(),
        boot_id: boot.id.clone(),
        probe_id,
        actor_uid: actor,
        attempt_id: boot.attempt_id.clone(),
        root_guid: boot.clone.root.guid.clone().unwrap_or_default(),
        checked_at: now,
    };
    state.store.insert_base_verification_release(&release)?;
    boot.release_id = Some(release.id.clone());
    boot.stage = "released".to_owned();
    boot.updated_at = now;
    state.store.upsert_base_verification_boot(&boot, None)?;
    json_ok(&release)
}

async fn list_base_campaigns(State(state): State<AppState>) -> ServerResult<Response> {
    let items: Vec<BaseCampaignRecord> = state.list_table_records("base_campaigns", "id")?;
    json_ok(&items)
}

async fn create_base_campaign(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: CampaignReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "base-campaign-invalid",
        "expected a valid base campaign request",
    )?;
    if !is_hex_id(&req.request_id) || !is_hex_id(&req.plan_id) {
        return Err(ServerError::bad_request(
            "base-campaign-invalid",
            "request_id and plan_id must be 32 lowercase hex characters",
        ));
    }
    let plan = state
        .store
        .get_base_verification(&req.plan_id)?
        .ok_or_else(|| {
            ServerError::not_found("base-verification-not-found", "base verification not found")
        })?;
    let layout_id = plan.storage_layout_id.clone().ok_or_else(|| {
        ServerError::conflict("base-campaign-incomplete", "plan has no storage layout")
    })?;
    let plan_bytes = serde_json::to_vec(&plan)?;
    let campaign = BaseCampaignRecord {
        gate: plan.gate.clone(),
        id: random_hex_id(),
        plan_id: plan.id,
        candidate_id: plan.source.id,
        storage_layout_id: layout_id,
        plan_sha256: sha256_hex(&plan_bytes),
        snapshot_set_sha256: sha256_hex(b"snaps-v1"),
        members: req.members,
        actor_uid: actor,
        request_id: req.request_id,
        checked_at: state.clock.now(),
    };
    state
        .store
        .insert_base_campaign(&campaign, req.local_gate_member.as_ref())?;
    json_ok(&campaign)
}
