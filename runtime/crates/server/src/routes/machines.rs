//! Machine definitions, base builders, host identities, launch review, and persistent storage.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Serialize;
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{
    DefineMachineRequest, HostIdentityRecord, LaunchAttempt, LaunchReviewRecord, Machine,
    MachineReceipt, NetworkLeaseRecord, PersistentStorageRecord, PersistentVolumeRecord,
    RootDiskRecord, StorageLayoutRecord,
};
use sw_machined_drivers::{
    DEFAULT_STORAGE_POOL, FirecrackerLaunchDriver, SUPERVISOR_DIRECTORY, jail_api_socket_path,
    jail_root_path, jail_vsock_socket_path, vm_unit_name,
};
use sw_machined_store::{MachineInputs, is_hex_id, is_sha256_hex};

/// Cold machine creation receipt matching Go `machined.MachineBootReceipt`.
#[derive(Debug, Clone, Serialize)]
struct MachineBootReceipt {
    machine: Machine,
    launch: LaunchAttempt,
    already_present: bool,
}

use crate::error::{ServerError, ServerResult};
use crate::routes::{
    SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, run_blocking, strict_json,
};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/machines", get(list_machines).post(define_machine))
        .route("/v1/machines/create", post(create_machine))
        .route("/v1/machines/{id}", get(get_machine))
        .route("/v1/base-builders", post(define_base_builder))
        .route("/v1/identities", get(list_identities))
        .route("/v1/machines/{id}/identity", post(ensure_identity))
        .route("/v1/machines/{id}/launch-review", get(get_launch_review))
        .route(
            "/v1/machines/{id}/persistent-storage",
            get(get_persistent_storage),
        )
}

async fn list_machines(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_machines()?;
    json_ok(&items)
}

async fn get_machine(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    json_ok(&machine)
}

pub(crate) fn validate_and_define_machine(
    state: &AppState,
    mut req: DefineMachineRequest,
    actor: u32,
    force_purpose: Option<&str>,
) -> ServerResult<MachineReceipt> {
    if !is_hex_id(&req.request_id) {
        return Err(ServerError::bad_request(
            "invalid-definition",
            "request_id must be 32 lowercase hex characters",
        ));
    }
    if req.spec.name.trim().is_empty() || req.spec.name.len() > 63 {
        return Err(ServerError::bad_request(
            "invalid-definition",
            "machine name must be 1..=63 characters",
        ));
    }
    if !is_sha256_hex(&req.spec.image_sha256)
        || !is_sha256_hex(&req.spec.kernel_sha256)
        || !is_sha256_hex(&req.spec.vmm_sha256)
    {
        return Err(ServerError::bad_request(
            "invalid-definition",
            "image, kernel, and vmm digests must be 64 lowercase hex characters",
        ));
    }
    if let Some(p) = force_purpose {
        req.spec.purpose = p.to_owned();
    }
    let image = state
        .store
        .get_artifact("image", &req.spec.image_sha256)?
        .ok_or_else(|| {
            ServerError::conflict(
                "definition-artifacts-missing",
                "image artifact is not imported",
            )
        })?;
    let kernel = state
        .store
        .get_artifact("kernel", &req.spec.kernel_sha256)?
        .ok_or_else(|| {
            ServerError::conflict(
                "definition-artifacts-missing",
                "kernel artifact is not imported",
            )
        })?;
    let vmm = state
        .store
        .get_artifact("vmm", &req.spec.vmm_sha256)?
        .ok_or_else(|| {
            ServerError::conflict(
                "definition-artifacts-missing",
                "vmm artifact is not imported",
            )
        })?;
    let inputs = MachineInputs {
        architecture: image.description.architecture,
        guest_user: image.description.guest_user,
        guest_protocol: 1,
        runtime_version: vmm.description.runtime_version.unwrap_or_default(),
        kernel_release: kernel.description.kernel_release.unwrap_or_default(),
    };
    Ok(state.store.define_machine(&req, actor, &inputs)?)
}

async fn define_machine(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: DefineMachineRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-definition",
        "expected a valid machine definition request",
    )?;
    let receipt = validate_and_define_machine(&state, req, actor, None)?;
    json_ok(&receipt)
}

async fn define_base_builder(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: DefineMachineRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-definition",
        "expected a valid base builder definition request",
    )?;
    let receipt = validate_and_define_machine(&state, req, actor, Some("base-builder"))?;
    json_ok(&receipt)
}

async fn create_machine(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: DefineMachineRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-cold-machine-request",
        "expected a typed cold machine request",
    )?;
    let req_id = req.request_id.clone();
    let state_def = state.clone();
    let receipt =
        run_blocking(move || validate_and_define_machine(&state_def, req, actor, None)).await?;
    let launch =
        crate::routes::lifecycle::run_start(&state, &receipt.machine.id, &req_id, actor, "machine")
            .await?;
    let _ = state.sync_broker_relays();
    json_ok(&MachineBootReceipt {
        machine: receipt.machine,
        launch,
        already_present: receipt.already_present,
    })
}

async fn list_identities(State(state): State<AppState>) -> ServerResult<Response> {
    let items = state.store.list_host_identities()?;
    json_ok(&items)
}

pub(crate) fn ensure_host_identity_for_machine(
    state: &AppState,
    machine_id: &str,
    actor: u32,
) -> ServerResult<HostIdentityRecord> {
    if let Some(existing) = state.store.get_host_identity(machine_id)? {
        return Ok(existing);
    }
    let machine = state
        .store
        .get_machine(machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let (name, uid, gid) = state
        .drivers
        .identities
        .allocate_identity(machine_id, machine.spec.guest_identity)?;
    let now = state.clock.now();
    let record = HostIdentityRecord {
        machine_id: machine_id.to_owned(),
        name,
        uid,
        gid,
        stage: "ready".to_owned(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    state.drivers.identities.ensure_identity(&record)?;
    state.store.upsert_host_identity(&record, true)?;
    Ok(record)
}

async fn ensure_identity(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let record = ensure_host_identity_for_machine(&state, &id, actor)?;
    json_ok(&record)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_launch_plan(
    state: &AppState,
    machine: &Machine,
    attempt_id: &str,
    root: Option<RootDiskRecord>,
    layout: Option<StorageLayoutRecord>,
    identity: Option<HostIdentityRecord>,
    lease: Option<NetworkLeaseRecord>,
    outstanding: Vec<String>,
) -> ServerResult<LaunchReviewRecord> {
    let pool_name = state
        .store
        .get_storage_pool()?
        .and_then(|p| p.pool_name)
        .unwrap_or_else(|| DEFAULT_STORAGE_POOL.to_owned());
    let kernel = state
        .store
        .get_artifact("kernel", &machine.spec.kernel_sha256)?
        .map(|a| a.description);
    let vmm = state
        .store
        .get_artifact("vmm", &machine.spec.vmm_sha256)?
        .map(|a| a.description);
    let jail = jail_root_path(&state.state_dir, attempt_id);
    let api_socket = jail_api_socket_path(&state.state_dir, attempt_id);
    let vsock_socket = jail_vsock_socket_path(&state.state_dir, attempt_id);
    let supervisor = format!("{SUPERVISOR_DIRECTORY}/bin/sw-machined");
    let (unit_name, unit) = match FirecrackerLaunchDriver::render_unit_for_spec(
        &state.state_dir,
        &supervisor,
        &machine.id,
        machine.spec.cpus,
        machine.spec.memory_mib,
        attempt_id,
    ) {
        Ok((name, body)) => (name, Some(body)),
        Err(_) => (vm_unit_name(&machine.id, attempt_id), None),
    };
    let root_id = root.as_ref().map(|r| r.id.as_str()).unwrap_or("");
    let root_guid = root.as_ref().and_then(|r| r.guid.as_deref()).unwrap_or("");
    let mut boot_config = FirecrackerLaunchDriver::build_boot_config(machine, root_id, root_guid);
    if let Some(ref lay) = layout
        && let Some(drives) = boot_config.get_mut("drives").and_then(|d| d.as_array_mut())
    {
        let mut idx = 0u8;
        for vol in &lay.storage.volumes {
            if vol.role == "root" {
                continue;
            }
            let letter = (b'b' + idx) as char;
            idx = idx.saturating_add(1);
            drives.push(serde_json::json!({
                "drive_id": format!("data_{}", vol.id),
                "path_on_host": format!("/vd{letter}"),
                "is_root_device": false,
                "is_read_only": false,
            }));
        }
    }
    let network = lease.as_ref().and_then(|l| serde_json::to_value(l).ok());
    if let Some(ref l) = lease {
        boot_config["network-interfaces"] = serde_json::json!([{
            "iface_id": "eth0",
            "host_dev_name": l.tap,
            "guest_mac": l.mac,
        }]);
    }
    Ok(LaunchReviewRecord {
        pool_name: Some(pool_name),
        storage_layout: layout.map(Box::new),
        network,
        machine_id: machine.id.clone(),
        review_id: attempt_id.to_owned(),
        identity,
        spec: machine.spec.clone(),
        root,
        kernel,
        vmm,
        jail_root: Some(jail.display().to_string()),
        api_socket: Some(api_socket.display().to_string()),
        vsock_socket: Some(vsock_socket.display().to_string()),
        unit_name: Some(unit_name),
        unit,
        boot_config: Some(boot_config),
        outstanding,
    })
}

async fn get_launch_review(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let pool = state.store.get_storage_pool()?;
    let layout = state.store.get_machine_storage_head(&id)?;
    let root = state.store.get_root_disk_for_machine(&id)?;
    let identity = state.store.get_host_identity(&id)?;
    let lease = state.store.get_network_lease_for_machine(&id)?;
    let mut outstanding = Vec::new();
    if pool.is_none() {
        outstanding.push("storage-pool".to_owned());
    }
    if root.is_none() {
        outstanding.push("root-disk".to_owned());
    }
    if identity.is_none() {
        outstanding.push("host-identity".to_owned());
    }
    let review_id = random_hex_id();
    let review = build_launch_plan(
        &state,
        &machine,
        &review_id,
        root,
        layout,
        identity,
        lease,
        outstanding,
    )?;
    json_ok(&review)
}

async fn get_persistent_storage(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let _ = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let mut volumes = Vec::new();
    if let Some(root) = state.store.get_root_disk_for_machine(&id)? {
        volumes.push(PersistentVolumeRecord {
            key: None,
            id: root.id,
            role: "root".to_owned(),
            store_id: root.store_id,
            guid: root.guid.unwrap_or_default(),
            bytes: root.capacity_bytes,
        });
    }
    for dv in state.store.list_data_volumes(Some(&id))? {
        volumes.push(PersistentVolumeRecord {
            key: Some(dv.key),
            id: dv.id,
            role: "data".to_owned(),
            store_id: dv.store_id,
            guid: dv.guid.unwrap_or_default(),
            bytes: dv.capacity_bytes,
        });
    }
    json_ok(&PersistentStorageRecord {
        layout: if volumes.len() > 1 { 2 } else { 1 },
        machine_id: id,
        volumes,
    })
}
