//! Endpoint snapshot building and managed-endpoint selection helpers shared across
//! `ingress_runtime`, `share`, and `grant`.

use sw_family_ingress::{
    Exposure, IngressError, IngressSnapshot, PortConflict, PortPin, ServiceEndpoint,
};

use super::known::{Slot, State};
use super::machines::ReadRoutes;
use super::proxy::WebProxy;

/// Stable fold key for a managed endpoint, fencing recreates by including `machine_generation`
/// when present.
pub(super) fn managed_endpoint_key(
    authority: &str,
    provider_instance: &str,
    machine: &str,
    machine_generation: Option<&str>,
    service: &str,
) -> String {
    match machine_generation.filter(|g| !g.is_empty()) {
        Some(generation) => {
            format!("{authority}/{provider_instance}/{machine}@{generation}/{service}")
        }
        None => format!("{authority}/{provider_instance}/{machine}/{service}"),
    }
}

/// Builds an abstract `IngressSnapshot` from `state` and any attached observed store.
pub(super) fn build_ingress_snapshot(
    proxy: &WebProxy,
    state: &State,
    authority: &str,
) -> IngressSnapshot {
    let (mux_port, mux_conflict) = match (proxy.mux_port_configured(), &state.mux_slot) {
        (Some(port), Some(Slot::Bound)) => (Some(port), None),
        (Some(_), Some(Slot::Conflict(err))) => (None, Some(err.clone())),
        _ => (None, None),
    };
    let pins: Vec<PortPin> = state
        .pins
        .iter()
        .map(|(port, active)| {
            let stale = state
                .find_known(&active.machine)
                .ok()
                .flatten()
                .is_none_or(|k| !k.running || k.generation != active.machine_generation);
            PortPin {
                port: *port,
                machine: active.machine.clone(),
                machine_generation: active.machine_generation.clone(),
                pinned_at: active.pinned_at,
                stale,
            }
        })
        .collect();
    let mut endpoints = Vec::new();
    for ((_provider, machine), known) in &state.known {
        let qualified = format!("{}/{machine}", known.provider_instance);
        for route in known.routes.iter().flatten() {
            let pinned_localhost = pins.iter().any(|p| {
                p.port == route.port
                    && !p.stale
                    && (p.machine == *machine || p.machine == qualified)
            });
            endpoints.push(ServiceEndpoint {
                key: managed_endpoint_key(
                    authority,
                    &known.provider_instance,
                    machine,
                    known.generation.as_deref(),
                    &route.name,
                ),
                authority: authority.to_owned(),
                provider_instance: known.provider_instance.clone(),
                machine: machine.clone(),
                machine_generation: known.generation.clone(),
                realm: known.realm.clone(),
                service: route.name.clone(),
                port: route.port,
                protocol: "http".into(),
                host_rewrite: route.host_rewrite,
                state: known.state.clone(),
                pinned_localhost,
                incarnation: None,
                exposure: Exposure::LocalOnly,
                observed: false,
            });
        }
    }
    if let Some(observed) = proxy.observed.get() {
        endpoints.extend(observed.service_endpoints(authority));
    }
    let ports = state
        .slots
        .iter()
        .filter(|(_, s)| **s == Slot::Bound)
        .map(|(p, _)| *p)
        .collect();
    let conflicts = state
        .slots
        .iter()
        .filter_map(|(port, slot)| match slot {
            Slot::Conflict(error) => Some(PortConflict {
                port: *port,
                error: error.clone(),
            }),
            Slot::Bound => None,
        })
        .collect();
    IngressSnapshot {
        serving: proxy.serving(),
        mux_port,
        mux_conflict,
        ports,
        endpoints,
        pins,
        conflicts,
        unlisted: state.unlisted.clone(),
    }
}

fn matches_machine(ep: &ServiceEndpoint, target: &str) -> bool {
    if let Some((provider, bare)) = target.split_once('/') {
        ep.provider_instance == provider && ep.machine == bare
    } else {
        ep.machine == target
    }
}

fn matches_service_and_port(
    ep: &ServiceEndpoint,
    service: Option<&str>,
    port: Option<u16>,
) -> bool {
    match (service, port) {
        (Some(svc), Some(p)) => ep.service == svc && ep.port == p,
        (Some(svc), None) => ep.service == svc,
        (None, Some(p)) => ep.port == p,
        (None, None) => true,
    }
}

/// True when an attached observed endpoint matches `(machine, service, port)`.
pub(super) fn has_observed_endpoint(
    endpoints: &[ServiceEndpoint],
    machine: &str,
    service: Option<&str>,
    port: Option<u16>,
) -> bool {
    endpoints.iter().any(|ep| {
        ep.observed && matches_machine(ep, machine) && matches_service_and_port(ep, service, port)
    })
}

/// Resolves and validates a managed (non-observed), running endpoint for `share` or `grant`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn resolve_managed_endpoint(
    proxy: &WebProxy,
    authority: &str,
    reader: Option<&dyn ReadRoutes>,
    machine: &str,
    service: Option<&str>,
    port: Option<u16>,
    for_share: bool,
) -> Result<ServiceEndpoint, IngressError> {
    let listed = proxy
        .listed(machine)
        .await
        .map_err(|e| IngressError::Failed(format!("{e:?}")))?;
    let Some(listed) = listed else {
        let snap = proxy.ingress_snapshot(authority);
        if has_observed_endpoint(&snap.endpoints, machine, service, port) {
            return Err(observed_refusal(machine, for_share));
        }
        return Err(IngressError::MachineNotFound(machine.to_owned()));
    };
    if !listed.running {
        return Err(IngressError::MachineNotRunning {
            machine: machine.to_owned(),
            state: listed.state,
        });
    }
    if let Some(r) = reader {
        let _ = proxy.refresh(r, false).await;
    }
    let snap = proxy.ingress_snapshot(authority);
    select_managed_endpoint(
        &snap.endpoints,
        machine,
        service,
        port,
        Some(&listed.provider_instance),
        listed.generation.as_deref(),
        for_share,
    )
}

/// Returns the explicit refusal for attempting to share or grant an observed external listener.
pub(super) fn observed_refusal(machine: &str, for_share: bool) -> IngressError {
    if for_share {
        IngressError::ShareUnsupported(format!(
            "observed external listener {machine} cannot be shared yet; enrol it with sw machine enroll or declare it in a managed machine's routes file"
        ))
    } else {
        IngressError::GrantUnsupported(format!(
            "observed external listener {machine} cannot receive scoped browser grants yet; enrol it with sw machine enroll or declare it in a managed machine's routes file"
        ))
    }
}

/// Selects a non-observed managed endpoint for `share` or `grant`, matching provider (when
/// qualified) and `target_generation`. Refuses observed-only targets explicitly instead of
/// creating broken `410` shares or grants.
pub(super) fn select_managed_endpoint(
    endpoints: &[ServiceEndpoint],
    machine: &str,
    service: Option<&str>,
    port: Option<u16>,
    target_provider: Option<&str>,
    target_generation: Option<&str>,
    for_share: bool,
) -> Result<ServiceEndpoint, IngressError> {
    let managed = endpoints.iter().find(|ep| {
        !ep.observed
            && matches_machine(ep, machine)
            && target_provider.is_none_or(|p| ep.provider_instance == p)
            && target_generation.is_none_or(|g| ep.machine_generation.as_deref() == Some(g))
            && matches_service_and_port(ep, service, port)
    });
    if let Some(ep) = managed {
        return Ok(ep.clone());
    }
    if has_observed_endpoint(endpoints, machine, service, port) {
        return Err(observed_refusal(machine, for_share));
    }
    Err(IngressError::RouteUndeclared {
        machine: machine.to_owned(),
        port: port.unwrap_or(0),
    })
}
