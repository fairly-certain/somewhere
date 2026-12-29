//! Network topology, services, firewall, resolver, and per-machine lease routes.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::Extensions;
use axum::response::Response;
use axum::routing::{get, post};
use sw_machined_core::fs::random_hex_id;
use sw_machined_core::wire::{
    NetworkFirewallRecord, NetworkLeaseRecord, NetworkRequest, NetworkResolverRecord,
    NetworkServicesRecord, NetworkTopologyRecord,
};

use crate::error::{ServerError, ServerResult};
use crate::routes::{SMALL_JSON_LIMIT, extract_peer_uid, json_ok, require_id_or_404, strict_json};
use crate::state::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/network", get(get_network))
        .route("/v1/network/plan", post(plan_network))
        .route("/v1/network/initialise", post(init_network))
        .route("/v1/network/services/plan", get(plan_services))
        .route("/v1/network/services", post(apply_services))
        .route("/v1/network/firewall/plan", get(plan_firewall))
        .route("/v1/network/firewall", post(apply_firewall))
        .route("/v1/network/resolver/plan", get(plan_resolver))
        .route("/v1/network/resolver", post(apply_resolver))
        .route("/v1/machines/{id}/network-lease", post(allocate_lease))
}

async fn get_network(State(state): State<AppState>) -> ServerResult<Response> {
    let inv = state.store.network_inventory()?;
    json_ok(&inv)
}

async fn plan_network(State(state): State<AppState>, body: Bytes) -> ServerResult<Response> {
    let req: NetworkRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "network-request-invalid",
        "expected a valid network request",
    )?;
    let existing = state.store.get_network_topology()?;
    let snap = state.drivers.network.snapshot_network()?;
    let plan = state
        .drivers
        .network
        .plan_bridge(&req, existing.as_ref(), &snap)?;
    json_ok(&plan)
}

async fn init_network(
    State(state): State<AppState>,
    ext: Extensions,
    body: Bytes,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let req: NetworkRequest = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "network-request-invalid",
        "expected a valid network request",
    )?;
    if let Some(existing) = state.store.get_network_topology()? {
        return json_ok(&existing);
    }
    let snap = state.drivers.network.snapshot_network()?;
    let plan = state.drivers.network.plan_bridge(&req, None, &snap)?;
    let now = state.clock.now();
    let mut topo = NetworkTopologyRecord {
        id: random_hex_id(),
        spec: req,
        gateway: plan.gateway,
        bridge: "swbr0".to_owned(),
        bridge_mac: "02:fc:00:00:00:01".to_owned(),
        bridge_index: 0,
        carrier_index: 0,
        host_boot_id: plan.host_boot_id,
        stage: "ready".to_owned(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    let idx = state.drivers.network.init_bridge(&topo, &[])?;
    topo.bridge_index = idx;
    state.store.upsert_network_topology(&topo)?;
    json_ok(&topo)
}

fn require_topology(state: &AppState) -> ServerResult<NetworkTopologyRecord> {
    state.store.get_network_topology()?.ok_or_else(|| {
        ServerError::conflict("network-unavailable", "network topology not initialized")
    })
}

async fn plan_services(State(state): State<AppState>) -> ServerResult<Response> {
    let topo = require_topology(&state)?;
    let leases = state.store.list_network_leases(true)?;
    let plan = state
        .drivers
        .network
        .plan_dnsmasq(&topo, &leases, &random_hex_id())?;
    json_ok(&plan)
}

async fn apply_services(State(state): State<AppState>, ext: Extensions) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let topo = require_topology(&state)?;
    let leases = state.store.list_network_leases(true)?;
    let plan = state
        .drivers
        .network
        .plan_dnsmasq(&topo, &leases, &random_hex_id())?;
    let obs = state.drivers.network.sync_dnsmasq(&plan)?;
    let now = state.clock.now();
    let rec = NetworkServicesRecord {
        network_id: topo.id,
        host_boot_id: topo.host_boot_id,
        config_sha256: plan.config_sha256,
        stage: "ready".to_owned(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        observation: obs,
        error_code: None,
    };
    state.store.upsert_network_services(&rec)?;
    json_ok(&rec)
}

async fn plan_firewall(State(state): State<AppState>) -> ServerResult<Response> {
    let topo = require_topology(&state)?;
    let leases = state.store.list_network_leases(true)?;
    let plan = state.drivers.network.plan_firewall(&topo, &leases)?;
    json_ok(&plan)
}

async fn apply_firewall(State(state): State<AppState>, ext: Extensions) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let topo = require_topology(&state)?;
    let leases = state.store.list_network_leases(true)?;
    let plan = state.drivers.network.plan_firewall(&topo, &leases)?;
    state.store.put_firewall_generation(
        &topo.id,
        &plan.policy_sha256,
        &serde_json::to_value(&plan).unwrap_or_default(),
    )?;
    let observed = state
        .drivers
        .network
        .apply_firewall(&plan, std::slice::from_ref(&plan))?;
    let now = state.clock.now();
    let rec = NetworkFirewallRecord {
        network_id: topo.id,
        host_boot_id: topo.host_boot_id,
        desired_sha256: plan.policy_sha256,
        observed_sha256: observed,
        stage: "ready".to_owned(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    state.store.upsert_network_firewall(&rec)?;
    json_ok(&rec)
}

async fn plan_resolver(State(state): State<AppState>) -> ServerResult<Response> {
    let topo = require_topology(&state)?;
    let leases = state.store.list_network_leases(true)?;
    let dns = state
        .drivers
        .network
        .plan_dnsmasq(&topo, &leases, &random_hex_id())?;
    let plan = state.drivers.network.plan_resolver(&topo, &dns)?;
    json_ok(&plan)
}

async fn apply_resolver(State(state): State<AppState>, ext: Extensions) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    let topo = require_topology(&state)?;
    let leases = state.store.list_network_leases(true)?;
    let dns = state
        .drivers
        .network
        .plan_dnsmasq(&topo, &leases, &random_hex_id())?;
    let plan = state.drivers.network.plan_resolver(&topo, &dns)?;
    let obs = state.drivers.network.sync_resolver(&plan, &topo, &leases)?;
    let now = state.clock.now();
    let rec = NetworkResolverRecord {
        plan,
        stage: "ready".to_owned(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        observation: obs,
        error_code: None,
    };
    state.store.upsert_network_resolver(&rec)?;
    json_ok(&rec)
}

pub(crate) fn ensure_network_lease_for_machine(
    state: &AppState,
    machine_id: &str,
    actor: u32,
) -> ServerResult<Option<NetworkLeaseRecord>> {
    if let Some(existing) = state.store.get_network_lease_for_machine(machine_id)? {
        return Ok(Some(existing));
    }
    let Some(topo) = state.store.get_network_topology()? else {
        return Ok(None);
    };
    let machine = state
        .store
        .get_machine(machine_id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let identity =
        crate::routes::machines::ensure_host_identity_for_machine(state, machine_id, actor)?;
    let slot = state.store.allocate_network_slot()?;
    let prefix = topo
        .gateway
        .rsplit_once('.')
        .map(|(p, _)| p)
        .unwrap_or("10.77.0");
    let now = state.clock.now();
    let mut lease = NetworkLeaseRecord {
        id: random_hex_id(),
        network_id: topo.id.clone(),
        machine_id: machine_id.to_owned(),
        name: machine.spec.name,
        address: format!("{prefix}.{slot}"),
        mac: machine.mac,
        tap: format!("swtap{}", &machine_id[..8]),
        tap_index: 0,
        uid: identity.uid,
        gid: identity.gid,
        host_boot_id: topo.host_boot_id.clone(),
        stage: "ready".to_owned(),
        actor_uid: actor,
        created_at: now,
        updated_at: now,
        error_code: None,
    };
    lease.tap_index = state.drivers.network.attach_tap(&topo, &lease)?;
    state.store.create_network_lease(&lease)?;
    Ok(Some(lease))
}

async fn allocate_lease(
    State(state): State<AppState>,
    ext: Extensions,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let actor = extract_peer_uid(&ext)?;
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let _ = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let _ = require_topology(&state)?;
    let lease = ensure_network_lease_for_machine(&state, &id, actor)?.ok_or_else(|| {
        ServerError::conflict("network-unavailable", "network topology not initialized")
    })?;
    json_ok(&lease)
}
