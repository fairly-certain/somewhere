//! Bridges `WebProxy` to `sw-family-ingress`: abstract `ServiceEndpoint` snapshots for the
//! `endpoints` View, lazy route discovery, durable Generation-bound bare `localhost:<port>`
//! pin persistence, and pin resolution.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_compute::OperationContext;
use sw_ingress_types::{
    AttachOutcome, AttachRequest, BindOutcome, BindRequest, BindingsSnapshot, BindingsSweepOutcome,
    DetachOutcome, DetachRequest, GrantOutcome, GrantRequest, GrantRevokeOutcome,
    GrantSweepOutcome, IngressError, IngressRuntime, IngressSnapshot, LocalListenersSnapshot,
    PersonaClearOutcome, PersonaSetOutcome, PersonaSetRequest, PersonasSnapshot, PinOutcome,
    PortPin, RebindOutcome, RebindRequest, RevokeOutcome, ServiceWitness, ShareOutcome,
    ShareRequest, SweepOutcome, UnbindOutcome, UnbindRequest, UnpinOutcome, WitnessRequest,
};
use sw_kernel_types::{
    Attempt, CapabilityName, DaemonId, DaemonIdentity, EffectFuture, Fence, OperationId,
    RestartCount,
};

use super::endpoints::{build_ingress_snapshot, has_observed_endpoint};
use super::machines::{Instances, ReadRoutes};
use super::proxy::{Refusal, WebProxy};
use super::routes::HostRewrite;

/// One active bare `localhost:<port>` pin bound to a machine's resource Generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct ActivePin {
    pub(super) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) machine_generation: Option<String>,
    pub(super) pinned_at: Timestamp,
}

/// Why resolving a bare `localhost:<port>` request did not yield a live machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PinResolution {
    /// No machine is pinned to bare `localhost:<port>` (caller returns 421 Misdirected Request).
    Unpinned,
    /// A pin exists, but failed resolution (stale Generation, stopped machine, missing route).
    Refused(Refusal),
}

/// Loads persisted bare `localhost:<port>` pins from `path`. Missing or unreadable files yield
/// an empty map so daemon startup never fails on an absent or corrupted pin cache.
pub(super) fn load_pins(path: &Path) -> BTreeMap<u16, ActivePin> {
    let Ok(bytes) = std::fs::read(path) else {
        return BTreeMap::new();
    };
    match serde_json::from_slice::<BTreeMap<u16, ActivePin>>(&bytes) {
        Ok(pins) => pins,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "web-proxy.pins-load-failed");
            BTreeMap::new()
        }
    }
}

/// Atomically persists active bare `localhost:<port>` pins through `sw_store::durable::replace`.
fn persist_pins(path: &Path, pins: &BTreeMap<u16, ActivePin>) {
    if let Some(parent) = path.parent()
        && let Err(error) = std::fs::create_dir_all(parent)
    {
        tracing::warn!(path = %path.display(), %error, "web-proxy.pins-dir-failed");
        return;
    }
    match serde_json::to_vec_pretty(pins) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            if let Err(error) = sw_store::durable::replace(path, &bytes) {
                tracing::warn!(path = %path.display(), %error, "web-proxy.pins-save-failed");
            }
        }
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "web-proxy.pins-encode-failed");
        }
    }
}

/// Read-only `ReadRoutes` adapter backed by local provider `Instances` for `ingress.observe.v1`
/// `--reread` and cold-cache `ingress.pin.v1` route discovery.
#[derive(Debug)]
pub struct InstancesRouteReader {
    instances: Instances,
    seq: AtomicU64,
}

impl InstancesRouteReader {
    pub(crate) fn new(instances: Instances) -> Self {
        Self {
            instances,
            seq: AtomicU64::new(1),
        }
    }
}

impl ReadRoutes for InstancesRouteReader {
    fn read<'a>(
        &'a self,
        machine: &'a super::machines::Listed,
    ) -> EffectFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let n = self.seq.fetch_add(1, Ordering::Relaxed);
            let at = jiff::Timestamp::UNIX_EPOCH;
            let fence: Fence = serde_json::from_value(serde_json::json!(1))
                .unwrap_or_else(|_| unreachable!("1 is a valid Fence"));
            let identity = DaemonIdentity::alone(DaemonId::from_parts(at, 0));
            let attempt = Attempt {
                operation: OperationId::from_parts(at, u128::from(n)),
                restart: RestartCount::ZERO,
                fence,
            };
            let capability = CapabilityName::new(sw_names::INGRESS_OBSERVE_V1)
                .unwrap_or_else(|_| unreachable!("OBSERVE is a valid capability name"));
            let op = OperationContext::new(attempt, identity, capability, None);
            let reader = self.instances.reader(&op);
            reader.read(machine).await
        })
    }
}

impl WebProxy {
    /// Persists active bare `localhost:<port>` pins to `path` and restores any previously saved
    /// pins on startup (Generation is re-checked on every request and snapshot).
    pub(crate) fn with_pins_path(mut self, path: PathBuf) -> Self {
        let loaded = load_pins(&path);
        if !loaded.is_empty() {
            self.state().pins = loaded;
        }
        self.pins_path = Some(path);
        self
    }

    /// Pins bare `http://localhost:<port>/` to `machine`'s current resource Generation.
    #[cfg(test)]
    pub(crate) async fn pin(
        &self,
        machine: &str,
        port: u16,
        force: bool,
    ) -> Result<PinOutcome, IngressError> {
        self.pin_with_reader(None, machine, port, force).await
    }

    /// Pins bare `http://localhost:<port>/` to `machine`'s current resource Generation, lazily
    /// refreshing routes through `reader` when the cache is cold or lacks `port`.
    pub(crate) async fn pin_with_reader(
        &self,
        reader: Option<&dyn ReadRoutes>,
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
            if let Some(observed) = self.observed.get() {
                let endpoints = observed.service_endpoints("_");
                if has_observed_endpoint(&endpoints, machine, None, Some(port)) {
                    return Err(IngressError::PinUnsupported(format!(
                        "{machine} port {port} is an observed host-loopback listener; use its mux URL instead of bare localhost:{port}"
                    )));
                }
            }
            return Err(IngressError::MachineNotFound(machine.to_owned()));
        };
        if listed.allow_loopback {
            return Err(IngressError::PinUnsupported(format!(
                "{machine} runs on host loopback; use its mux URL (http://<service>--{}.sw.localhost:<mux>/) instead of bare localhost:{port}",
                listed.name
            )));
        }
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: machine.to_owned(),
                state: listed.state,
            });
        }
        let needs_refresh = {
            let state = self.state();
            !state
                .find_known(machine)
                .ok()
                .flatten()
                .and_then(|k| k.routes.as_ref())
                .is_some_and(|routes| routes.iter().any(|r| r.port == port))
        };
        if needs_refresh && let Some(reader) = reader {
            let _ = self.refresh(reader, true).await;
        }
        let mut state = self.state();
        let has_route = state
            .find_known(machine)
            .ok()
            .flatten()
            .and_then(|k| k.routes.as_ref())
            .is_some_and(|routes| routes.iter().any(|r| r.port == port));
        if !has_route {
            return Err(IngressError::RouteUndeclared {
                machine: machine.to_owned(),
                port,
            });
        }
        let pin_machine = if !machine.contains('/') && state.duplicates.contains(&listed.name) {
            format!("{}/{}", listed.provider_instance, listed.name)
        } else {
            machine.to_owned()
        };
        let replaced = if let Some(existing) = state.pins.get(&port) {
            let existing_stale = state
                .find_known(&existing.machine)
                .ok()
                .flatten()
                .is_none_or(|k| !k.running || k.generation != existing.machine_generation);
            if existing.machine != pin_machine && !existing_stale && !force {
                return Err(IngressError::PortPinned {
                    port,
                    holder: existing.machine.clone(),
                });
            }
            (existing.machine != pin_machine).then(|| existing.machine.clone())
        } else {
            None
        };
        let pinned_at = self.clock().now();
        let active = ActivePin {
            machine: pin_machine.clone(),
            machine_generation: listed.generation.clone(),
            pinned_at,
        };
        state.pins.insert(port, active);
        let snapshot_to_save = self.pins_path().map(|p| (p.to_owned(), state.pins.clone()));
        drop(state);
        if let Some((path, pins)) = snapshot_to_save {
            persist_pins(&path, &pins);
        }
        Ok(PinOutcome {
            pin: PortPin {
                port,
                machine: pin_machine,
                machine_generation: listed.generation,
                pinned_at,
                stale: false,
            },
            replaced_machine: replaced,
        })
    }

    /// Releases any bare `localhost:<port>` pin and persists the change.
    pub(crate) fn unpin(&self, port: u16) -> UnpinOutcome {
        let mut state = self.state();
        let previous = state.pins.remove(&port).map(|p| p.machine);
        let snapshot_to_save = previous
            .as_ref()
            .and_then(|_| self.pins_path().map(|p| (p.to_owned(), state.pins.clone())));
        drop(state);
        if let Some((path, pins)) = snapshot_to_save {
            persist_pins(&path, &pins);
        }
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
        self.sync_peer_ports();
        let state = self.state();
        let candidates = super::endpoints::collect_incarnation_candidates(&state, authority);
        let mut snap = build_ingress_snapshot(self, &state, authority);
        drop(state);
        super::endpoints::populate_incarnations(&mut snap.endpoints, &candidates);
        snap
    }
}

/// Adapter exposing [`WebProxy`], [`super::share::ShareManager`], and
/// [`super::grant::GrantManager`] to `sw-family-ingress`.
pub struct WebProxyIngress {
    proxy: Arc<WebProxy>,
    authority: String,
    reader: Option<Arc<InstancesRouteReader>>,
    shares: Option<Arc<super::share::ShareManager>>,
    grants: Option<Arc<super::grant::GrantManager>>,
    personas: Option<Arc<super::persona::PersonaManager>>,
    observed: Option<Arc<super::observed::ObservedStore>>,
    bindings: Option<Arc<super::binding::BindingManager>>,
}

impl std::fmt::Debug for WebProxyIngress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebProxyIngress")
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl WebProxyIngress {
    pub fn new(proxy: Arc<WebProxy>, authority: String) -> Self {
        Self {
            proxy,
            authority,
            reader: None,
            shares: None,
            grants: None,
            personas: None,
            observed: None,
            bindings: None,
        }
    }

    pub fn with_reader(mut self, reader: Arc<InstancesRouteReader>) -> Self {
        self.reader = Some(reader);
        self
    }

    pub fn with_shares(mut self, shares: Arc<super::share::ShareManager>) -> Self {
        self.shares = Some(shares);
        self
    }

    pub fn with_grants(mut self, grants: Arc<super::grant::GrantManager>) -> Self {
        self.grants = Some(grants);
        self
    }

    pub fn with_personas(mut self, personas: Arc<super::persona::PersonaManager>) -> Self {
        self.personas = Some(personas);
        self
    }

    pub fn with_observed(mut self, observed: Arc<super::observed::ObservedStore>) -> Self {
        self.observed = Some(observed);
        self
    }

    pub fn with_bindings(mut self, bindings: Arc<super::binding::BindingManager>) -> Self {
        self.bindings = Some(bindings);
        self
    }
}

impl IngressRuntime for WebProxyIngress {
    fn observe(&self, reread: bool) -> EffectFuture<'_, Result<IngressSnapshot, IngressError>> {
        Box::pin(async move {
            let dirty = self.proxy.is_listing_dirty();
            let needs_cold_refresh = self.proxy.state().known.is_empty();
            if (reread || dirty || needs_cold_refresh)
                && let Some(reader) = self.reader.as_deref()
            {
                let _ = self.proxy.refresh(reader, reread || dirty).await;
            }
            Ok(self.proxy.ingress_snapshot(&self.authority))
        })
    }

    fn pin(
        &self,
        machine: &str,
        port: u16,
        force: bool,
    ) -> EffectFuture<'_, Result<PinOutcome, IngressError>> {
        let machine = machine.to_owned();
        Box::pin(async move {
            let reader: Option<&dyn ReadRoutes> = self.reader.as_deref().map(|r| r as _);
            self.proxy
                .pin_with_reader(reader, &machine, port, force)
                .await
        })
    }

    fn unpin(&self, port: u16) -> EffectFuture<'_, Result<UnpinOutcome, IngressError>> {
        let outcome = self.proxy.unpin(port);
        Box::pin(async move { Ok(outcome) })
    }

    fn attach(
        &self,
        request: AttachRequest,
    ) -> EffectFuture<'_, Result<AttachOutcome, IngressError>> {
        Box::pin(async move {
            let Some(observed) = self.observed.as_deref() else {
                return Err(IngressError::Unavailable("observed attach disabled".into()));
            };
            let ep = observed.attach(&request, self.proxy.clock().now())?;
            let mux_port = self.proxy.bound_mux_port();
            Ok(AttachOutcome {
                endpoint: ep.to_service_endpoint(&self.authority),
                endpoints: self.proxy.ingress_snapshot(&self.authority).endpoints,
                mux_port,
            })
        })
    }

    fn detach(
        &self,
        request: DetachRequest,
    ) -> EffectFuture<'_, Result<DetachOutcome, IngressError>> {
        Box::pin(async move {
            let Some(observed) = self.observed.as_deref() else {
                return Err(IngressError::Unavailable("observed attach disabled".into()));
            };
            let detached = observed.detach(&request.machine, &request.service)?;
            Ok(DetachOutcome {
                machine: request.machine,
                service: request.service,
                detached,
                endpoints: self.proxy.ingress_snapshot(&self.authority).endpoints,
            })
        })
    }

    fn share(&self, request: ShareRequest) -> EffectFuture<'_, Result<ShareOutcome, IngressError>> {
        Box::pin(async move {
            let Some(shares) = self.shares.as_deref() else {
                return Err(IngressError::ProviderUnavailable(
                    "ingress sharing is not enabled on this daemon".into(),
                ));
            };
            let reader: Option<&dyn ReadRoutes> = self.reader.as_deref().map(|r| r as _);
            shares.share(reader, request).await
        })
    }

    fn revoke(&self, share_id: &str) -> EffectFuture<'_, Result<RevokeOutcome, IngressError>> {
        let share_id = share_id.to_owned();
        Box::pin(async move {
            let Some(shares) = self.shares.as_deref() else {
                return Err(IngressError::ShareNotFound(share_id));
            };
            shares.revoke(&share_id).await
        })
    }

    fn sweep_shares(&self) -> EffectFuture<'_, Result<SweepOutcome, IngressError>> {
        Box::pin(async move {
            let Some(shares) = self.shares.as_deref() else {
                return Ok(SweepOutcome::default());
            };
            Ok(shares.sweep_expired().await)
        })
    }

    fn grant(&self, request: GrantRequest) -> EffectFuture<'_, Result<GrantOutcome, IngressError>> {
        Box::pin(async move {
            let Some(grants) = self.grants.as_deref() else {
                return Err(IngressError::Unavailable(
                    "scoped agent ingress grants are not enabled on this daemon".into(),
                ));
            };
            let reader: Option<&dyn ReadRoutes> = self.reader.as_deref().map(|r| r as _);
            grants.grant(reader, request).await
        })
    }

    fn revoke_grant(
        &self,
        grant_id: &str,
    ) -> EffectFuture<'_, Result<GrantRevokeOutcome, IngressError>> {
        let grant_id = grant_id.to_owned();
        Box::pin(async move {
            let Some(grants) = self.grants.as_deref() else {
                return Err(IngressError::GrantNotFound(grant_id));
            };
            grants.revoke(&grant_id)
        })
    }

    fn sweep_grants(&self) -> EffectFuture<'_, Result<GrantSweepOutcome, IngressError>> {
        Box::pin(async move {
            let Some(grants) = self.grants.as_deref() else {
                return Ok(GrantSweepOutcome::default());
            };
            Ok(grants.sweep())
        })
    }

    fn observe_personas(&self) -> EffectFuture<'_, Result<PersonasSnapshot, IngressError>> {
        Box::pin(async move {
            let Some(personas) = self.personas.as_deref() else {
                return Err(IngressError::PersonaUnavailable(
                    "dev SSO personas are not enabled on this daemon".into(),
                ));
            };
            personas.observe()
        })
    }

    fn set_persona(
        &self,
        request: PersonaSetRequest,
    ) -> EffectFuture<'_, Result<PersonaSetOutcome, IngressError>> {
        Box::pin(async move {
            let Some(personas) = self.personas.as_deref() else {
                return Err(IngressError::PersonaUnavailable(
                    "dev SSO personas are not enabled on this daemon".into(),
                ));
            };
            personas.set(request).await
        })
    }

    fn clear_persona(
        &self,
        machine: &str,
    ) -> EffectFuture<'_, Result<PersonaClearOutcome, IngressError>> {
        let machine = machine.to_owned();
        Box::pin(async move {
            let Some(personas) = self.personas.as_deref() else {
                return Err(IngressError::PersonaUnavailable(
                    "dev SSO personas are not enabled on this daemon".into(),
                ));
            };
            Ok(personas.clear(&machine))
        })
    }

    fn bind(&self, request: BindRequest) -> EffectFuture<'_, Result<BindOutcome, IngressError>> {
        Box::pin(async move {
            let Some(bindings) = self.bindings.as_ref() else {
                return Err(IngressError::Unavailable(
                    "directed service bindings disabled".into(),
                ));
            };
            bindings
                .bind(self.reader.as_deref().map(|r| r as _), request)
                .await
        })
    }
    fn unbind(&self, req: UnbindRequest) -> EffectFuture<'_, Result<UnbindOutcome, IngressError>> {
        Box::pin(async move {
            let Some(bindings) = self.bindings.as_ref() else {
                return Err(IngressError::BindingNotFound(req.binding_id));
            };
            bindings.unbind(&req.binding_id).await
        })
    }
    fn rebind(&self, req: RebindRequest) -> EffectFuture<'_, Result<RebindOutcome, IngressError>> {
        Box::pin(async move {
            let Some(bindings) = self.bindings.as_ref() else {
                return Err(IngressError::Unavailable(
                    "directed service bindings disabled".into(),
                ));
            };
            bindings.rebind(req).await
        })
    }
    fn observe_bindings(&self) -> EffectFuture<'_, Result<BindingsSnapshot, IngressError>> {
        Box::pin(async move {
            Ok(self.bindings.as_ref().map_or_else(
                || BindingsSnapshot {
                    authority: self.authority.clone(),
                    rows: Vec::new(),
                },
                |b| b.observe(),
            ))
        })
    }
    fn sweep_bindings(&self) -> EffectFuture<'_, Result<BindingsSweepOutcome, IngressError>> {
        Box::pin(async move {
            match self.bindings.as_ref() {
                Some(b) => Ok(b.sweep_expired().await),
                None => Ok(BindingsSweepOutcome::default()),
            }
        })
    }
    fn witness(
        &self,
        req: WitnessRequest,
    ) -> EffectFuture<'_, Result<ServiceWitness, IngressError>> {
        Box::pin(async move {
            super::witness::probe_witness(
                &self.proxy,
                self.bindings.as_ref(),
                self.proxy.clock().as_ref(),
                req,
            )
            .await
        })
    }
    fn observe_listeners(&self) -> EffectFuture<'_, Result<LocalListenersSnapshot, IngressError>> {
        Box::pin(
            async move { super::listeners::observe_listeners(&self.proxy, &self.authority).await },
        )
    }
}
