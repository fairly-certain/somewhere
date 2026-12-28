//! Endpoint snapshot building and managed-endpoint selection helpers shared across
//! `ingress_runtime`, `share`, and `grant`.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use sw_family_ingress::{
    Exposure, HostRewrite, IngressError, IngressSnapshot, PortConflict, PortPin, ServiceEndpoint,
};

use super::known::{Slot, State};
use super::machines::ReadRoutes;
use super::proxy::{MuxTarget, Refusal, WebProxy};
use super::routes;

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

/// Idempotently appends (or replaces) the `#<incarnation>` fold suffix on an endpoint key.
pub(super) fn fold_key_with_incarnation(key: &str, incarnation: Option<&str>) -> String {
    let base = key.split_once('#').map_or(key, |(b, _)| b);
    match incarnation.filter(|s| !s.is_empty()) {
        Some(inc) => format!("{base}#{inc}"),
        None => base.to_owned(),
    }
}

/// Metadata collected under `proxy.state()` lock so live incarnation probing runs strictly
/// outside the mutex.
pub(super) type IncarnationCandidates = BTreeMap<String, bool>;

/// Collects `allow_loopback` keyed by managed endpoint fold key while `state` is locked.
pub(super) fn collect_incarnation_candidates(
    state: &State,
    authority: &str,
) -> IncarnationCandidates {
    let mut out = BTreeMap::new();
    for ((_provider, machine), known) in &state.known {
        for route in known.routes.iter().flatten() {
            let key = managed_endpoint_key(
                authority,
                &known.provider_instance,
                machine,
                known.generation.as_deref(),
                &route.name,
            );
            out.insert(key, known.allow_loopback);
        }
    }
    out
}

/// Populates `ServiceEndpoint::incarnation` after `proxy.state()` has been dropped so `/proc`
/// inspection never blocks state readers. Skips non-loopback VMs so a host listener sharing the
/// same port number never stamps an unrelated incarnation onto a guest VM endpoint.
pub(super) fn populate_incarnations(
    endpoints: &mut [ServiceEndpoint],
    candidates: &IncarnationCandidates,
) {
    for ep in endpoints {
        let base_key = ep.key.split_once('#').map_or(ep.key.as_str(), |(b, _)| b);
        let allow_loopback = if ep.observed {
            true
        } else {
            candidates.get(base_key).copied().unwrap_or(false)
        };
        if !allow_loopback {
            continue;
        }
        if let Some(inc) = super::incarnation::resolve_local_incarnation(
            &ep.machine,
            &ep.service,
            ep.port,
            true,
            ep.incarnation.as_deref(),
            None,
        ) {
            ep.key = fold_key_with_incarnation(&ep.key, Some(&inc));
            ep.incarnation = Some(inc);
        }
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
                mux_port,
            });
        }
    }
    if let Some(observed) = proxy.observed.get() {
        endpoints.extend(observed.service_endpoints_raw(authority));
    }
    // Stamp the bound mux port on every local endpoint (including observed ones) without
    // re-locking `proxy.state()`.
    for ep in &mut endpoints {
        if ep.authority == authority {
            ep.mux_port = mux_port;
        }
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

impl WebProxy {
    /// Returns true when an attached observed host listener matches `(machine, port)`.
    pub(crate) fn has_observed_port(&self, machine: &str, port: u16) -> bool {
        self.observed
            .get()
            .is_some_and(|store| store.has_port(machine, port))
    }

    /// Verifies that a peer tunnel to an `allow_loopback` (`Isolation::Process` / `hostdir`)
    /// machine targets an explicitly declared route port. Checks cached `known.routes` first
    /// when the cached identity matches `listed`, falling back to a safe `O_NOFOLLOW` read of
    /// `listed.routes_file` when cold, stale, or missing the requested port. Fails closed when
    /// the machine is unlisted, stopped, non-`allow_loopback`, or does not declare `port`.
    pub(crate) async fn verify_host_tunnel_port(
        &self,
        lookup: &str,
        port: u16,
    ) -> Result<(), String> {
        let listed = self
            .listed(lookup)
            .await
            .map_err(|e| format!("cannot verify host tunnel routes for {lookup}: {e:?}"))?;
        let Some(listed) = listed else {
            return Err(format!(
                "{lookup} is not listed by the local web proxy to verify declared routes"
            ));
        };
        if !listed.allow_loopback {
            return Err(format!("{lookup} is not a host-loopback process instance"));
        }
        if !listed.running {
            return Err(format!("{lookup} is {}, not running", listed.state));
        }
        let cached_has_port = {
            let state = self.state();
            state
                .known
                .get(&(listed.provider_instance.clone(), listed.name.clone()))
                .filter(|k| !k.identity_changed(&listed))
                .and_then(|k| k.routes.as_ref())
                .is_some_and(|rs| rs.iter().any(|r| r.port == port))
        };
        if cached_has_port {
            return Ok(());
        }
        let bytes = match listed.routes_file.as_deref() {
            Some(path) => super::machines::read_local_routes_file(path)?,
            None => Vec::new(),
        };
        let (parsed, _problems) = routes::parse(&bytes);
        if parsed.iter().any(|r| r.port == port) {
            return Ok(());
        }
        Err(format!(
            "{lookup} declares no service on port {port}; add \"<service> {port}\" to its routes file"
        ))
    }

    /// Shared implementation of `PeerPreviewBackend::resolve_tcp_target`: enforces
    /// generation/port guards for `_observed` endpoints and requires an explicitly declared
    /// route (cached `known.routes` or `O_NOFOLLOW` `read_local_routes_file`) for
    /// `Isolation::Process` (`hostdir`) targets.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resolve_peer_tcp_target(
        &self,
        slot: &sw_family_machines::PreviewUrlSlot,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
        daemon: sw_kernel::DaemonIdentity,
        now: jiff::Timestamp,
    ) -> Result<(String, u16), sw_kernel::EffectError> {
        let trimmed_instance = instance.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_instance == Some(super::observed::OBSERVED_PROVIDER) {
            if generation.is_some_and(|g| !g.trim().is_empty()) {
                return Err(crate::error::err_failed(
                    sw_kernel::Reason::new("SW_INGRESS_PIN_STALE"),
                    format!(
                        "observed endpoint {machine} does not carry a machine generation; refusing pinned tunnel request"
                    ),
                ));
            }
            if port == 0 || !self.has_observed_port(machine, port) {
                return Err(crate::error::err_failed(
                    sw_kernel::Reason::new("SW_INGRESS_ROUTE_UNDECLARED"),
                    format!("observed endpoint {machine} has no attached listener on port {port}"),
                ));
            }
            return Ok(("127.0.0.1".to_owned(), port));
        }
        let (host, resolved_port) = slot
            .resolve_tcp_target_checked(machine, port, trimmed_instance, generation, daemon, now)
            .await?;
        if slot.is_process_target(machine, trimmed_instance) {
            let bare = machine.rsplit_once('/').map_or(machine, |(_, name)| name);
            let lookup = match trimmed_instance {
                Some(inst) => format!("{inst}/{bare}"),
                None => machine.to_owned(),
            };
            self.verify_host_tunnel_port(&lookup, resolved_port)
                .await
                .map_err(|msg| {
                    crate::error::err_failed(
                        sw_kernel::Reason::new("SW_INGRESS_ROUTE_UNDECLARED"),
                        msg,
                    )
                })?;
        }
        Ok((host, resolved_port))
    }

    /// Where a mux request for `name` and `target` (service name or guest port) goes. It never
    /// starts a machine and returns `(target_addr, guest_port, host_rewrite)`.
    /// Machine-backed routes take priority over observed host listeners so an observed attach
    /// cannot hijack a managed machine's name or declared route.
    pub(crate) async fn resolve_mux(
        &self,
        name: &str,
        target: &MuxTarget,
        realm: Option<&str>,
    ) -> Result<(SocketAddr, u16, HostRewrite), Refusal> {
        let (machine_err, is_ambiguous) = match self.resolve_running_in_realm(name, realm).await {
            Ok(address) => {
                let state = self.state();
                let known = match state.find_known(name) {
                    Ok(Some(k)) => k,
                    Ok(None) => {
                        return Err(Refusal::Unavailable(format!(
                            "the routes {name} declares are not read yet; reload in 30 seconds"
                        )));
                    }
                    Err(err) => return Err(err),
                };
                let Some(routes) = known.routes.as_ref() else {
                    return Err(Refusal::Unavailable(format!(
                        "the routes {name} declares are not read yet; reload in 30 seconds"
                    )));
                };
                let found = match target {
                    MuxTarget::Port(port) => {
                        routes.iter().find(|r| r.port == *port).ok_or_else(|| {
                            Refusal::Undeclared(format!(
                                "{name} declares no service on port {port}; add \"<service> {port}\" to ~/{} inside the machine",
                                routes::GUEST_PATH
                            ))
                        })
                    }
                    MuxTarget::Service(service) => {
                        routes.iter().find(|r| r.name == *service).ok_or_else(|| {
                            Refusal::Undeclared(format!(
                                "{name} declares no service named {service}; add \"{service} <port>\" to ~/{} inside the machine",
                                routes::GUEST_PATH
                            ))
                        })
                    }
                };
                match found {
                    Ok(route) => {
                        return Ok((
                            SocketAddr::new(address, route.port),
                            route.port,
                            route.host_rewrite,
                        ));
                    }
                    Err(err) => (err, false),
                }
            }
            Err(err) => {
                let ambiguous = !name.contains('/') && self.state().duplicates.contains(name);
                (err, ambiguous)
            }
        };
        if !is_ambiguous
            && matches!(machine_err, Refusal::NotFound(_) | Refusal::Undeclared(_))
            && let Some(obs) = self
                .observed
                .get()
                .and_then(|s| s.resolve_mux(name, realm, target))
        {
            return Ok((obs.addr, obs.port, obs.host_rewrite));
        }
        Err(machine_err)
    }
}
