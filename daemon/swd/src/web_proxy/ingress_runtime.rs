//! Bridges `WebProxy` to `sw-family-ingress`: abstract `ServiceEndpoint` snapshots for the
//! `endpoints` View and Generation-bound bare `localhost:<port>` pin resolution.

use std::net::SocketAddr;
use std::sync::Arc;

use sw_family_ingress::{
    Exposure, HostRewrite as IngressHostRewrite, IngressError, IngressRuntime, IngressSnapshot,
    PinOutcome, PortConflict, PortPin, ServiceEndpoint, UnpinOutcome,
};
use sw_kernel::EffectFuture;

use super::proxy::{ActivePin, Refusal, Slot, WebProxy};
use super::routes::HostRewrite;

/// Why resolving a bare `localhost:<port>` request did not yield a live machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PinResolution {
    /// No machine is pinned to bare `localhost:<port>` (caller returns 421 Misdirected Request).
    Unpinned,
    /// A pin exists, but failed resolution (stale Generation, stopped machine, missing route).
    Refused(Refusal),
}

fn map_rewrite(rewrite: HostRewrite) -> IngressHostRewrite {
    match rewrite {
        HostRewrite::Preserve => IngressHostRewrite::Preserve,
        HostRewrite::Localhost => IngressHostRewrite::Localhost,
    }
}

impl WebProxy {
    /// Pins bare `http://localhost:<port>/` to `machine`'s current resource Generation.
    pub(crate) async fn pin(
        &self,
        machine: &str,
        port: u16,
        force: bool,
    ) -> Result<PinOutcome, IngressError> {
        if port < 1024 {
            return Err(IngressError::PortInvalid(port));
        }
        let listed = self
            .listed(machine)
            .await
            .map_err(|e| IngressError::Failed(format!("{e:?}")))?;
        let Some(listed) = listed else {
            return Err(IngressError::MachineNotFound(machine.to_owned()));
        };
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: machine.to_owned(),
                state: listed.state,
            });
        }
        let mut state = self.state();
        let has_route = state
            .known
            .get(machine)
            .and_then(|k| k.routes.as_ref())
            .is_some_and(|routes| routes.iter().any(|r| r.port == port));
        if !has_route {
            return Err(IngressError::RouteUndeclared {
                machine: machine.to_owned(),
                port,
            });
        }
        let replaced = if let Some(existing) = state.pins.get(&port) {
            let existing_stale = state
                .known
                .get(&existing.machine)
                .is_none_or(|k| !k.running || k.generation != existing.machine_generation);
            if existing.machine != machine && !existing_stale && !force {
                return Err(IngressError::PortPinned {
                    port,
                    holder: existing.machine.clone(),
                });
            }
            (existing.machine != machine).then(|| existing.machine.clone())
        } else {
            None
        };
        let pinned_at = self.clock().now();
        let active = ActivePin {
            machine: machine.to_owned(),
            machine_generation: listed.generation.clone(),
            pinned_at,
        };
        state.pins.insert(port, active);
        Ok(PinOutcome {
            pin: PortPin {
                port,
                machine: machine.to_owned(),
                machine_generation: listed.generation,
                pinned_at,
                stale: false,
            },
            replaced_machine: replaced,
        })
    }

    /// Releases any bare `localhost:<port>` pin.
    pub(crate) fn unpin(&self, port: u16) -> UnpinOutcome {
        let previous = self.state().pins.remove(&port).map(|p| p.machine);
        UnpinOutcome {
            port,
            removed: previous.is_some(),
            previous_machine: previous,
        }
    }

    /// Resolves a bare `localhost:<port>` request against active pins, refusing stale
    /// Generations so a recreated machine with the same name never silently inherits a pin.
    pub(crate) async fn resolve_pinned(
        &self,
        port: u16,
    ) -> Result<(String, SocketAddr, HostRewrite), PinResolution> {
        let pin = {
            let state = self.state();
            state.pins.get(&port).cloned()
        };
        let Some(pin) = pin else {
            return Err(PinResolution::Unpinned);
        };
        let listed = self
            .listed(&pin.machine)
            .await
            .map_err(PinResolution::Refused)?;
        let Some(listed) = listed else {
            return Err(PinResolution::Refused(Refusal::NotFound(format!(
                "localhost:{port} pin is stale: {} is no longer on this host; run sw ingress unpin --port {port}",
                pin.machine
            ))));
        };
        if listed.generation != pin.machine_generation {
            return Err(PinResolution::Refused(Refusal::NotFound(format!(
                "localhost:{port} pin is stale: {} was recreated with a new Generation; run sw ingress pin {} --port {port}",
                pin.machine, pin.machine
            ))));
        }
        let (addr, rewrite) = self
            .resolve_route(&pin.machine, port)
            .await
            .map_err(PinResolution::Refused)?;
        Ok((pin.machine, addr, rewrite))
    }

    /// Produces an abstract `IngressSnapshot` (zero hardcoded `.localhost` URL strings) for
    /// `ingress.observe.v1` and the `endpoints` View.
    pub(crate) fn ingress_snapshot(&self, authority: &str) -> IngressSnapshot {
        let state = self.state();
        let (mux_port, mux_conflict) = match (self.mux_port_configured(), &state.mux_slot) {
            (Some(port), Some(Slot::Bound)) => (Some(port), None),
            (Some(_), Some(Slot::Conflict(err))) => (None, Some(err.clone())),
            _ => (None, None),
        };
        let pins: Vec<PortPin> = state
            .pins
            .iter()
            .map(|(port, active)| {
                let stale = state
                    .known
                    .get(&active.machine)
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
        for (machine, known) in &state.known {
            for route in known.routes.iter().flatten() {
                let pinned_localhost = pins
                    .iter()
                    .any(|p| p.port == route.port && p.machine == *machine && !p.stale);
                endpoints.push(ServiceEndpoint {
                    key: format!("{authority}/{machine}/{}", route.name),
                    authority: authority.to_owned(),
                    provider_instance: known.provider_instance.clone(),
                    machine: machine.clone(),
                    machine_generation: known.generation.clone(),
                    realm: None,
                    service: route.name.clone(),
                    port: route.port,
                    protocol: "http".into(),
                    host_rewrite: map_rewrite(route.host_rewrite),
                    state: known.state.clone(),
                    pinned_localhost,
                    exposure: Exposure::LocalOnly,
                });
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
            serving: self.serving(),
            mux_port,
            mux_conflict,
            ports,
            endpoints,
            pins,
            conflicts,
            unlisted: state.unlisted.clone(),
        }
    }
}

/// Adapter exposing [`WebProxy`] to `sw-family-ingress`.
pub(crate) struct WebProxyIngress {
    proxy: Arc<WebProxy>,
    authority: String,
}

impl WebProxyIngress {
    pub(crate) fn new(proxy: Arc<WebProxy>, authority: String) -> Self {
        Self { proxy, authority }
    }
}

impl IngressRuntime for WebProxyIngress {
    fn observe(&self, _reread: bool) -> EffectFuture<'_, Result<IngressSnapshot, IngressError>> {
        let snapshot = self.proxy.ingress_snapshot(&self.authority);
        Box::pin(async move { Ok(snapshot) })
    }

    fn pin(
        &self,
        machine: &str,
        port: u16,
        force: bool,
    ) -> EffectFuture<'_, Result<PinOutcome, IngressError>> {
        let machine = machine.to_owned();
        Box::pin(async move { self.proxy.pin(&machine, port, force).await })
    }

    fn unpin(&self, port: u16) -> EffectFuture<'_, Result<UnpinOutcome, IngressError>> {
        let outcome = self.proxy.unpin(port);
        Box::pin(async move { Ok(outcome) })
    }
}
