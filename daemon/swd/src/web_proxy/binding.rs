//! Phase 2 Slice 2 directed both-end-fenced service binding manager:
//! durable metadata persistence (`ingress-bindings.json` via `sw_store::durable::replace`),
//! corrupt state preservation, bounded in-memory `TapRing`, dynamic fan-in counts, and
//! managed `JoinSet<()>` listener lifecycle with `oneshot` shutdown acknowledgement.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::SignedDuration;
use sw_compute::Clock;
use sw_family_ingress::{
    BindOutcome, BindRequest, BindingStatus, BindingsSnapshot, BindingsSweepOutcome, HostRewrite,
    IncarnationTransition, IngressError, TapSummary, UnbindOutcome,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use super::binding_proxy::run_binding_listener;
use super::machines::ReadRoutes;
use super::observed::OBSERVED_PROVIDER;
use super::proxy::WebProxy;
use super::routes;
pub(super) use super::tap::StoredBinding;
use super::tap::{
    LiveBinding, TapRing, is_live_binding, load_bindings, project_rows, resolve_incarnation,
    resolve_incarnation_with_hint, save_bindings, stop_listener, validate_bind_ports,
};

pub(super) const MAX_TRANSITIONS: usize = 16;

/// Resolved live upstream target for a binding request or witness probe.
#[derive(Debug, Clone)]
pub(super) struct ResolvedTarget {
    pub(super) addr: SocketAddr,
    pub(super) target_port: u16,
    pub(super) host_rewrite: HostRewrite,
    pub(super) incarnation: Option<String>,
}

/// Why a binding's target could not be resolved.
#[derive(Debug, Clone)]
pub(super) enum TargetFailure {
    Stopped(String),
    GenerationDrifted {
        expected: Option<String>,
        observed: Option<String>,
        message: String,
    },
    Unavailable(String),
}

/// Manages active directed service bindings, durable state, loopback edge listeners, and
/// in-memory redacted tap rings.
pub(crate) struct BindingManager {
    pub(super) proxy: Arc<WebProxy>,
    pub(super) clock: Arc<dyn Clock>,
    path: PathBuf,
    authority: String,
    pub(super) load_error: Option<String>,
    bindings: Mutex<BTreeMap<String, LiveBinding>>,
    listeners: Mutex<JoinSet<()>>,
    next_seq: AtomicU64,
    next_nonce: AtomicU64,
}

impl std::fmt::Debug for BindingManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BindingManager")
            .field("path", &self.path)
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl BindingManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        path: PathBuf,
        authority: String,
    ) -> Self {
        let (initial, next_seq, load_error) = load_bindings(&path);
        Self {
            proxy,
            clock,
            path,
            authority,
            load_error,
            bindings: Mutex::new(initial),
            listeners: Mutex::new(JoinSet::new()),
            next_seq: AtomicU64::new(next_seq),
            next_nonce: AtomicU64::new(1),
        }
    }

    pub(super) fn persist(&self, map: &BTreeMap<String, LiveBinding>) -> Result<(), IngressError> {
        save_bindings(&self.path, map, self.next_seq.load(Ordering::Relaxed))
    }

    fn persist_best_effort(&self, map: &BTreeMap<String, LiveBinding>, ctx: &str) {
        if self.load_error.is_none()
            && let Err(err) = self.persist(map)
        {
            tracing::warn!(path = %self.path.display(), context = ctx, error = %err, "web-proxy.bindings-save-failed");
        }
    }

    pub(super) fn ensure_loaded(&self) -> Result<(), IngressError> {
        if let Some(err) = &self.load_error {
            return Err(IngressError::Failed(format!(
                "refusing to modify service bindings because existing state could not be loaded: {err}"
            )));
        }
        Ok(())
    }

    pub(super) fn lock_bindings(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, LiveBinding>> {
        self.bindings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_listeners(&self) -> std::sync::MutexGuard<'_, JoinSet<()>> {
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn spawn_listener(
        self: &Arc<Self>,
        binding_id: &str,
        listener: TcpListener,
    ) -> oneshot::Sender<oneshot::Sender<()>> {
        let (tx, rx) = oneshot::channel();
        let fut = run_binding_listener(
            listener,
            self.proxy.clone(),
            self.clock.clone(),
            self.clone(),
            binding_id.to_owned(),
            rx,
        );
        self.lock_listeners().spawn(fut);
        tx
    }

    pub(super) fn next_request_nonce(&self) -> String {
        format!("bnd_{}", self.next_nonce.fetch_add(1, Ordering::Relaxed))
    }

    pub(super) fn get_stored(&self, binding_id: &str) -> Option<StoredBinding> {
        self.lock_bindings()
            .get(binding_id)
            .map(|l| l.record.clone())
    }

    pub(super) fn fan_in_for(&self, provider: &str, machine: &str, service: &str) -> (bool, usize) {
        let count = self
            .lock_bindings()
            .values()
            .filter(|l| {
                is_live_binding(l)
                    && l.record.provider_instance == provider
                    && l.record.machine == machine
                    && l.record.service == service
            })
            .count();
        (count > 1, count)
    }

    pub(super) fn push_tap(&self, binding_id: &str, summary: TapSummary) {
        if let Some(live) = self.lock_bindings().get_mut(binding_id) {
            live.tap.push(summary);
        }
    }

    pub(super) fn recent_tap(&self, binding_id: &str) -> Vec<TapSummary> {
        self.lock_bindings()
            .get(binding_id)
            .map(|l| l.tap.recent())
            .unwrap_or_default()
    }

    pub(super) fn update_incarnation_mismatch(&self, binding_id: &str, observed: Option<String>) {
        let mut map = self.lock_bindings();
        if let Some(live) = map.get_mut(binding_id) {
            live.record.observed_incarnation = observed;
            live.record.status = BindingStatus::IncarnationMismatch;
            self.persist_best_effort(&map, "incarnation_mismatch");
        }
    }

    pub(super) fn record_follow_transition(&self, binding_id: &str, new_incarnation: String) {
        let now = self.clock.now();
        let mut map = self.lock_bindings();
        let Some(live) = map.get_mut(binding_id) else {
            return;
        };
        if live.record.pinned_incarnation.as_deref() == Some(new_incarnation.as_str()) {
            return;
        }
        let from = live.record.pinned_incarnation.clone();
        live.record.transitions.push(IncarnationTransition {
            from,
            to: Some(new_incarnation.clone()),
            at: now,
        });
        if live.record.transitions.len() > MAX_TRANSITIONS {
            let excess = live.record.transitions.len() - MAX_TRANSITIONS;
            live.record.transitions.drain(..excess);
        }
        live.record.pinned_incarnation = Some(new_incarnation.clone());
        live.record.observed_incarnation = Some(new_incarnation);
        live.record.status = BindingStatus::Active;
        self.persist_best_effort(&map, "follow_transition");
    }

    pub(super) fn mark_target_stopped(&self, binding_id: &str) {
        let mut map = self.lock_bindings();
        if let Some(live) = map.get_mut(binding_id)
            && live.record.status != BindingStatus::TargetStopped
        {
            live.record.status = BindingStatus::TargetStopped;
            self.persist_best_effort(&map, "target_stopped");
        }
    }

    pub(super) async fn resolve_target(
        &self,
        record: &StoredBinding,
    ) -> Result<ResolvedTarget, TargetFailure> {
        if record.provider_instance == OBSERVED_PROVIDER {
            let ep = self
                .proxy
                .observed
                .get()
                .and_then(|o| o.get_endpoint(&record.machine, &record.service))
                .ok_or_else(|| {
                    TargetFailure::Stopped(format!(
                        "observed endpoint {}/{} is no longer attached",
                        record.machine, record.service
                    ))
                })?;
            let incarnation = resolve_incarnation_with_hint(
                &ep.machine,
                &ep.service,
                ep.port,
                ep.incarnation.as_deref(),
                record.pinned_incarnation.as_deref(),
            );
            return Ok(ResolvedTarget {
                addr: SocketAddr::from(([127, 0, 0, 1], ep.port)),
                target_port: ep.port,
                host_rewrite: ep.host_rewrite,
                incarnation,
            });
        }
        let listed = match self.proxy.listed(&record.machine).await {
            Ok(Some(m)) => m,
            Ok(None) => {
                return Err(TargetFailure::Stopped(format!(
                    "target machine {} is no longer listed",
                    record.machine
                )));
            }
            Err(err) => {
                return Err(TargetFailure::Unavailable(format!(
                    "cannot list target machine {}: {err:?}",
                    record.machine
                )));
            }
        };
        if !listed.running {
            return Err(TargetFailure::Stopped(format!(
                "target machine {} is {} (not running)",
                record.machine, listed.state
            )));
        }
        if record.machine_generation.is_some() && listed.generation != record.machine_generation {
            return Err(TargetFailure::GenerationDrifted {
                expected: record.machine_generation.clone(),
                observed: listed.generation.clone(),
                message: format!(
                    "target machine {} was recreated (expected generation {:?}, observed {:?})",
                    record.machine, record.machine_generation, listed.generation
                ),
            });
        }
        let ip = listed.address.ok_or_else(|| {
            TargetFailure::Stopped(format!("target machine {} has no address", record.machine))
        })?;
        let incarnation = if listed.allow_loopback {
            resolve_incarnation_with_hint(
                &listed.name,
                &record.service,
                record.target_port,
                None,
                record.pinned_incarnation.as_deref(),
            )
            .or_else(|| listed.generation.clone())
        } else {
            listed.generation.clone()
        };
        Ok(ResolvedTarget {
            addr: SocketAddr::new(ip, record.target_port),
            target_port: record.target_port,
            host_rewrite: record.host_rewrite,
            incarnation,
        })
    }

    async fn resolve_initial_target(
        &self,
        reader: Option<&dyn ReadRoutes>,
        machine: &str,
        service: &str,
        explicit_port: Option<u16>,
    ) -> Result<(String, Option<String>, u16, HostRewrite, Option<String>), IngressError> {
        if let Some(listed) = self
            .proxy
            .listed(machine)
            .await
            .map_err(|e| IngressError::Failed(format!("{e:?}")))?
        {
            if !listed.running {
                return Err(IngressError::MachineNotRunning {
                    machine: machine.to_owned(),
                    state: listed.state,
                });
            }
            if let Some(r) = reader {
                let _ = self.proxy.refresh(r, false).await;
            }
            let found_route = self
                .proxy
                .state()
                .find_known(machine)
                .ok()
                .flatten()
                .and_then(|k| k.routes.as_ref())
                .and_then(|routes| {
                    routes
                        .iter()
                        .find(|r| r.name == service && explicit_port.is_none_or(|p| r.port == p))
                })
                .cloned();
            let (port, rewrite) = match (found_route, explicit_port) {
                (Some(r), _) => (r.port, r.host_rewrite),
                (None, Some(p)) => (p, HostRewrite::Preserve),
                (None, None) => {
                    return Err(IngressError::ServiceRouteUndeclared {
                        machine: machine.to_owned(),
                        service: Some(service.to_owned()),
                    });
                }
            };
            let incarnation = if listed.allow_loopback {
                resolve_incarnation(&listed.name, service, port, None)
                    .or_else(|| listed.generation.clone())
            } else {
                listed.generation.clone()
            };
            return Ok((
                listed.provider_instance,
                listed.generation,
                port,
                rewrite,
                incarnation,
            ));
        }
        if let Some(ep) = self
            .proxy
            .observed
            .get()
            .and_then(|o| o.get_endpoint(machine, service))
        {
            if let Some(p) = explicit_port
                && p != ep.port
            {
                return Err(IngressError::BindingInvalid(format!(
                    "observed endpoint {machine}/{service} is attached on port {}, not {p}",
                    ep.port
                )));
            }
            let port = ep.port;
            let incarnation =
                resolve_incarnation(&ep.machine, &ep.service, port, ep.incarnation.as_deref());
            return Ok((
                OBSERVED_PROVIDER.to_owned(),
                None,
                port,
                ep.host_rewrite,
                incarnation,
            ));
        }
        Err(IngressError::MachineNotFound(machine.to_owned()))
    }

    pub(crate) async fn bind(
        self: &Arc<Self>,
        reader: Option<&dyn ReadRoutes>,
        req: BindRequest,
    ) -> Result<BindOutcome, IngressError> {
        self.ensure_loaded()?;
        if !routes::service_name(&req.service) {
            return Err(IngressError::BindingInvalid(format!(
                "service name {:?} must match [a-z][a-z0-9-]{{0,30}} without \"--\"",
                req.service
            )));
        }
        validate_bind_ports(req.port, req.listen_port)?;
        {
            let map = self.lock_bindings();
            if let Some(existing) = map
                .values()
                .find(|b| b.record.attempt_key == req.attempt_key)
            {
                let rows = project_rows(&map);
                if let Some(binding) = rows
                    .iter()
                    .find(|r| r.binding_id == existing.record.binding_id)
                    .cloned()
                {
                    return Ok(BindOutcome { binding, rows });
                }
            }
        }
        let (provider_instance, machine_generation, target_port, host_rewrite, incarnation) = self
            .resolve_initial_target(reader, &req.machine, &req.service, req.port)
            .await?;
        let listen_req = req.listen_port.unwrap_or(0);
        let listener = TcpListener::bind(("127.0.0.1", listen_req))
            .await
            .map_err(|err| {
                IngressError::Failed(format!(
                    "cannot bind local binding listener on 127.0.0.1:{listen_req}: {err}"
                ))
            })?;
        let listen_port = listener
            .local_addr()
            .map_err(|err| IngressError::Failed(format!("cannot read bound address: {err}")))?
            .port();
        let binding_id = format!("bnd_{}", self.next_seq.fetch_add(1, Ordering::Relaxed));
        let created_at = self.clock.now();
        let expires_at = created_at + SignedDuration::from_secs(req.ttl_seconds as i64);
        let resource_id = machine_generation
            .as_deref()
            .and_then(|g| g.split_once(':').map(|(id, _)| id.to_owned()));
        let record = StoredBinding {
            key: format!("{}/{binding_id}", self.authority),
            binding_id: binding_id.clone(),
            attempt_key: req.attempt_key,
            authority: self.authority.clone(),
            consumer_scope: req.consumer_scope,
            consumer_generation: req.consumer_generation,
            listen_port,
            provider_instance,
            machine: req.machine,
            resource_id,
            machine_generation,
            service: req.service,
            target_port,
            host_rewrite,
            mode: req.mode,
            pinned_incarnation: incarnation.clone(),
            observed_incarnation: incarnation,
            status: BindingStatus::Active,
            tap_enabled: req.tap,
            fixture_ref: req.fixture_ref,
            wiretap_session_id: req.wiretap_session_id,
            created_at,
            expires_at,
            transitions: Vec::new(),
        };
        let shutdown = self.spawn_listener(&binding_id, listener);
        let (save_res, rows) = {
            let mut map = self.lock_bindings();
            map.insert(
                binding_id.clone(),
                LiveBinding {
                    record,
                    shutdown: Some(shutdown),
                    tap: TapRing::default(),
                    last_error: None,
                },
            );
            match self.persist(&map) {
                Ok(()) => (Ok(()), project_rows(&map)),
                Err(err) => {
                    let removed = map.remove(&binding_id);
                    (Err((err, removed.and_then(|l| l.shutdown))), Vec::new())
                }
            }
        };
        if let Err((err, shutdown)) = save_res {
            stop_listener(&binding_id, shutdown).await;
            return Err(err);
        }
        let binding = rows
            .iter()
            .find(|r| r.binding_id == binding_id)
            .cloned()
            .ok_or_else(|| IngressError::Failed("binding missing after insert".into()))?;
        Ok(BindOutcome { binding, rows })
    }

    pub(crate) async fn unbind(&self, binding_id: &str) -> Result<UnbindOutcome, IngressError> {
        self.ensure_loaded()?;
        let (shutdown, rows) = {
            let mut map = self.lock_bindings();
            let Some(removed) = map.remove(binding_id) else {
                return Ok(UnbindOutcome {
                    binding_id: binding_id.to_owned(),
                    unbound: false,
                    rows: project_rows(&map),
                });
            };
            if let Err(err) = self.persist(&map) {
                map.insert(binding_id.to_owned(), removed);
                return Err(err);
            }
            (removed.shutdown, project_rows(&map))
        };
        stop_listener(binding_id, shutdown).await;
        Ok(UnbindOutcome {
            binding_id: binding_id.to_owned(),
            unbound: true,
            rows,
        })
    }

    pub(crate) fn observe(&self) -> BindingsSnapshot {
        BindingsSnapshot {
            authority: self.authority.clone(),
            rows: project_rows(&self.lock_bindings()),
        }
    }

    pub(crate) async fn sweep_expired(self: &Arc<Self>) -> BindingsSweepOutcome {
        let now = self.clock.now();
        let mut persist_error = self.load_error.clone();
        let (expired, need_recover) = {
            let map = self.lock_bindings();
            let expired = map
                .values()
                .filter(|b| now >= b.record.expires_at)
                .map(|b| b.record.binding_id.clone())
                .collect::<Vec<_>>();
            let need_recover = map
                .values()
                .filter(|b| now < b.record.expires_at && b.shutdown.is_none())
                .map(|b| (b.record.binding_id.clone(), b.record.listen_port))
                .collect::<Vec<_>>();
            (expired, need_recover)
        };
        let mut shutdowns = Vec::new();
        if !expired.is_empty() {
            let mut map = self.lock_bindings();
            for id in &expired {
                if let Some(removed) = map.remove(id) {
                    shutdowns.push((id.clone(), removed.shutdown));
                }
            }
            if self.load_error.is_none()
                && let Err(err) = self.persist(&map)
            {
                tracing::error!(path = %self.path.display(), error = %err, "web-proxy.bindings-sweep-save-failed");
                persist_error = Some(err.to_string());
            }
        }
        for (id, shutdown) in shutdowns {
            stop_listener(&id, shutdown).await;
        }
        for (id, port) in need_recover {
            let listener = match TcpListener::bind(("127.0.0.1", port)).await {
                Ok(l) => l,
                Err(err) => {
                    let mut map = self.lock_bindings();
                    if let Some(live) = map.get_mut(&id) {
                        live.record.status = BindingStatus::Unavailable;
                        live.last_error = Some(format!("cannot rebind 127.0.0.1:{port}: {err}"));
                    }
                    continue;
                }
            };
            let shutdown = self.spawn_listener(&id, listener);
            let orphan = {
                let mut map = self.lock_bindings();
                match map.get_mut(&id) {
                    Some(live) if live.shutdown.is_none() => {
                        live.shutdown = Some(shutdown);
                        live.last_error = None;
                        live.record.status = BindingStatus::Active;
                        None
                    }
                    _ => Some(shutdown),
                }
            };
            if let Some(orphan) = orphan {
                stop_listener(&id, Some(orphan)).await;
            }
        }
        if let Some(err) = self.sweep_incarnation_drift().await {
            persist_error = Some(err);
        }
        BindingsSweepOutcome {
            expired_ids: expired,
            rows: project_rows(&self.lock_bindings()),
            persist_error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_proxy::ingress_runtime::WebProxyIngress;
    use crate::web_proxy::observed::ObservedStore;
    use crate::web_proxy::tests::world;
    use sw_family_ingress::{AttachRequest, BindingMode, IngressRuntime};

    #[tokio::test]
    async fn observed_port_override_mismatch_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let observed = Arc::new(ObservedStore::new(None));
        let (base, _fake, clock) = world(Vec::new(), false);
        base.set_observed(observed.clone());
        let proxy = Arc::new(base);
        let mgr = Arc::new(BindingManager::new(
            proxy.clone(),
            clock,
            dir.path().join("ingress-bindings.json"),
            "dmn_local".into(),
        ));
        proxy.set_bindings(mgr.clone());
        let runtime = WebProxyIngress::new(proxy, "dmn_local".into())
            .with_observed(observed)
            .with_bindings(mgr);
        runtime
            .attach(AttachRequest {
                machine: "obs-svc".into(),
                service: "api".into(),
                port: 14000,
                host_rewrite: HostRewrite::Preserve,
                incarnation: Some("inc-1".into()),
                realm: None,
            })
            .await
            .unwrap();
        let err = runtime
            .bind(BindRequest {
                attempt_key: "mismatch:1".into(),
                machine: "obs-svc".into(),
                service: "api".into(),
                consumer_scope: "tester".into(),
                consumer_generation: None,
                mode: BindingMode::Follow,
                port: Some(14999),
                listen_port: Some(0),
                ttl_seconds: 3600,
                tap: false,
                fixture_ref: None,
                wiretap_session_id: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, IngressError::BindingInvalid(_)), "{err:?}");
        assert!(err.to_string().contains("14000"), "{err}");
        assert!(err.to_string().contains("14999"), "{err}");
    }

    #[tokio::test]
    async fn binding_ids_are_not_reused_after_unbind_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ingress-bindings.json");
        let observed = Arc::new(ObservedStore::new(None));
        let (base, _fake, clock) = world(Vec::new(), false);
        base.set_observed(observed.clone());
        let proxy = Arc::new(base);
        let mgr1 = Arc::new(BindingManager::new(
            proxy.clone(),
            clock.clone(),
            path.clone(),
            "dmn_local".into(),
        ));
        proxy.set_bindings(mgr1.clone());
        let rt1 = WebProxyIngress::new(proxy.clone(), "dmn_local".into())
            .with_observed(observed.clone())
            .with_bindings(mgr1.clone());
        rt1.attach(AttachRequest {
            machine: "seq-svc".into(),
            service: "api".into(),
            port: 14100,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
        let first = mgr1
            .bind(
                None,
                BindRequest {
                    attempt_key: "seq:1".into(),
                    machine: "seq-svc".into(),
                    service: "api".into(),
                    consumer_scope: "c1".into(),
                    consumer_generation: None,
                    mode: BindingMode::Follow,
                    port: None,
                    listen_port: Some(0),
                    ttl_seconds: 3600,
                    tap: false,
                    fixture_ref: None,
                    wiretap_session_id: None,
                },
            )
            .await
            .unwrap()
            .binding;
        assert_eq!(first.binding_id, "bnd_1");
        mgr1.unbind("bnd_1").await.unwrap();

        // Reload from disk in a fresh manager — must allocate bnd_2, never reuse bnd_1.
        let mgr2 = Arc::new(BindingManager::new(proxy, clock, path, "dmn_local".into()));
        let second = mgr2
            .bind(
                None,
                BindRequest {
                    attempt_key: "seq:2".into(),
                    machine: "seq-svc".into(),
                    service: "api".into(),
                    consumer_scope: "c2".into(),
                    consumer_generation: None,
                    mode: BindingMode::Follow,
                    port: None,
                    listen_port: Some(0),
                    ttl_seconds: 3600,
                    tap: false,
                    fixture_ref: None,
                    wiretap_session_id: None,
                },
            )
            .await
            .unwrap()
            .binding;
        assert_eq!(second.binding_id, "bnd_2");
        mgr2.unbind("bnd_2").await.unwrap();
    }

    #[tokio::test]
    async fn occupied_port_stays_unavailable_and_excluded_from_consumer_count() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ingress-bindings.json");
        let (base, _fake, clock) = world(Vec::new(), false);
        let proxy = Arc::new(base);
        let _blocker = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let occupied_port = _blocker.local_addr().unwrap().port();
        let now = clock.now();
        let mut seeded = BTreeMap::new();
        seeded.insert(
            "bnd_1".into(),
            LiveBinding {
                record: StoredBinding {
                    key: "dmn_local/bnd_1".into(),
                    binding_id: "bnd_1".into(),
                    attempt_key: "rec:1".into(),
                    authority: "dmn_local".into(),
                    consumer_scope: "c1".into(),
                    consumer_generation: None,
                    listen_port: occupied_port,
                    provider_instance: OBSERVED_PROVIDER.into(),
                    machine: "rec-svc".into(),
                    resource_id: None,
                    machine_generation: None,
                    service: "api".into(),
                    target_port: 14200,
                    host_rewrite: HostRewrite::Preserve,
                    mode: BindingMode::Follow,
                    pinned_incarnation: Some("inc-1".into()),
                    observed_incarnation: Some("inc-1".into()),
                    status: BindingStatus::Active,
                    tap_enabled: false,
                    fixture_ref: None,
                    wiretap_session_id: None,
                    created_at: now,
                    expires_at: now + SignedDuration::from_secs(3600),
                    transitions: Vec::new(),
                },
                shutdown: None,
                tap: TapRing::default(),
                last_error: None,
            },
        );
        save_bindings(&path, &seeded, 2).unwrap();

        let mgr = Arc::new(BindingManager::new(proxy, clock, path, "dmn_local".into()));
        let initial = mgr.observe().rows;
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].status, BindingStatus::Unavailable);
        assert_eq!(initial[0].consumer_count, 0);
        assert!(initial[0].last_error.is_some());

        let swept = mgr.sweep_expired().await;
        assert_eq!(swept.rows.len(), 1);
        assert_eq!(swept.rows[0].status, BindingStatus::Unavailable);
        assert!(
            swept.rows[0]
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains("cannot rebind")),
            "{:?}",
            swept.rows[0].last_error
        );
        assert_eq!(swept.rows[0].consumer_count, 0);
        assert!(!swept.rows[0].shared_target);
        assert_eq!(
            mgr.fan_in_for(OBSERVED_PROVIDER, "rec-svc", "api"),
            (false, 0)
        );
    }
}
