//! Phase 3A/3B ingress sharing manager:
//! - Durable share persistence (`<state>/ingress-shares.json` via `sw_store::durable::replace`)
//! - Seamless restart recovery: re-binds persisted `local_port` (or re-exposes / revokes cleanly)
//!   so non-expired shares never become zombie `502` routes across a `swd` restart
//! - TTL & Generation sweeping feeding the `shares` View

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use sw_compute::Clock;
use sw_ingress_types::{
    ActiveShare, IngressError, RevokeOutcome, ShareOutcome, ShareRequest, SweepOutcome,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use super::endpoints::resolve_managed_endpoint;
use super::machines::ReadRoutes;
use super::proxy::WebProxy;
pub(crate) use super::share_backend::ShareBackend;
use super::share_proxy::run_guarded_listener;

#[path = "share_pending.rs"]
mod pending;

pub(crate) use pending::PendingRevocation;
pub(super) use pending::StoredShare;
use pending::{LiveShare, ShareState, build_expose_request, project_active_share, stop_listener};

/// Manages active time-bounded, Generation-fenced, path-filtered ingress shares and durable
/// recovery across `swd` restarts.
pub struct ShareManager {
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    backend: Arc<dyn ShareBackend>,
    path: PathBuf,
    authority: String,
    load_error: Option<String>,
    state: Mutex<ShareState>,
    listeners: Mutex<JoinSet<()>>,
    next_seq: Mutex<u64>,
}

impl std::fmt::Debug for ShareManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareManager")
            .field("path", &self.path)
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

impl WebProxy {
    /// Re-binds persisted non-expired share listeners eagerly when the proxy starts serving so
    /// external Tailscale/Cloudflare/Wildcard shares avoid waiting for the 30s recurring sweep.
    pub(super) async fn recover_shares_on_start(&self) {
        if let Some(shares) = self.shares.get() {
            let _ = shares.sweep_expired().await;
        }
    }
}

impl ShareManager {
    pub fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        backend: Arc<dyn ShareBackend>,
        path: PathBuf,
        authority: String,
    ) -> Self {
        let (loaded_shares, initial_pending, load_error) = pending::load_shares_file(&path);
        let initial_shares = loaded_shares
            .into_iter()
            .map(|(id, record)| {
                (
                    id,
                    LiveShare {
                        record,
                        local_addr: None,
                        shutdown: None,
                    },
                )
            })
            .collect();
        Self {
            proxy,
            clock,
            backend,
            path,
            authority,
            load_error,
            state: Mutex::new(ShareState::new(initial_shares, initial_pending)),
            listeners: Mutex::new(JoinSet::new()),
            next_seq: Mutex::new(1),
        }
    }

    fn ensure_loaded(&self) -> Result<(), IngressError> {
        if let Some(err) = &self.load_error {
            return Err(IngressError::Failed(format!(
                "refusing to modify shares because existing state could not be loaded: {err}"
            )));
        }
        Ok(())
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ShareState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, state: &ShareState) -> Result<(), IngressError> {
        self.ensure_loaded()?;
        let shares = state.shares.values().map(|s| s.record.clone()).collect();
        let pending_revocations = state.pending_revocations.values().cloned().collect();
        pending::save_shares_file(&self.path, shares, pending_revocations)
    }

    fn next_share_id(&self, now: Timestamp) -> String {
        let mut seq = self.next_seq.lock().unwrap_or_else(PoisonError::into_inner);
        let n = *seq;
        *seq += 1;
        format!("shr_{}_{n}", now.as_second())
    }

    fn spawn_listener(
        &self,
        listener: TcpListener,
        record: StoredShare,
    ) -> oneshot::Sender<oneshot::Sender<()>> {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while listeners.try_join_next().is_some() {}
        listeners.spawn(run_guarded_listener(
            listener,
            self.proxy.clone(),
            self.clock.clone(),
            record,
            shutdown_rx,
        ));
        shutdown_tx
    }

    fn to_active(&self, s: &StoredShare, now: Timestamp) -> ActiveShare {
        let cold_cache = self.proxy.state().known.is_empty();
        let endpoints = if cold_cache {
            Vec::new()
        } else {
            self.proxy.ingress_snapshot(&self.authority).endpoints
        };
        project_active_share(&self.authority, s, now, cold_cache, &endpoints)
    }

    fn active_rows(&self, map: &BTreeMap<String, LiveShare>, now: Timestamp) -> Vec<ActiveShare> {
        map.values()
            .map(|s| self.to_active(&s.record, now))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self, share_id: &str) -> Option<SocketAddr> {
        self.lock_state()
            .shares
            .get(share_id)
            .and_then(|s| s.local_addr)
    }

    /// Creates a guarded loopback forwarder for `(machine, service/port)` and exposes it through
    /// the requested ingress provider.
    pub(crate) async fn share(
        &self,
        reader: Option<&dyn ReadRoutes>,
        req: ShareRequest,
    ) -> Result<ShareOutcome, IngressError> {
        self.ensure_loaded()?;
        let endpoint = resolve_managed_endpoint(
            &self.proxy,
            &self.authority,
            reader,
            &req.machine,
            req.service.as_deref(),
            req.port,
            true,
        )
        .await?;

        let now = self.clock.now();
        let expires_at = now
            .checked_add(SignedDuration::from_secs(
                i64::try_from(req.ttl_seconds).unwrap_or(86_400),
            ))
            .map_err(|e| IngressError::Failed(format!("compute share expiry: {e}")))?;
        let share_id = self.next_share_id(now);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| IngressError::Failed(format!("bind guarded share listener: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| IngressError::Failed(format!("read guarded share addr: {e}")))?;

        // Persist a write-ahead pending entry before external exposure so a crash or failed save
        // cannot orphan an untracked external share. Claim in-flight to keep sweep away.
        let write_ahead = PendingRevocation::write_ahead(
            share_id.clone(),
            req.provider.clone(),
            req.attempt_key.clone(),
            now,
        );
        let expose_token = {
            let mut state = self.lock_state();
            let token = state.claim_revoke(&share_id);
            state
                .pending_revocations
                .insert(share_id.clone(), write_ahead);
            if let Err(err) = self.save(&state) {
                state.pending_revocations.remove(&share_id);
                state.release_revoke(&share_id, token);
                return Err(err);
            }
            token
        };

        let expose_req = build_expose_request(
            share_id.clone(),
            (
                endpoint.machine.clone(),
                endpoint.machine_generation.clone(),
                endpoint.service.clone(),
            ),
            local_addr.port(),
            req.scope,
            req.ttl_seconds,
            None,
        );
        let exposure = match self
            .backend
            .expose(&req.provider, &req.attempt_key, &expose_req)
            .await
        {
            Ok(exposure) => exposure,
            Err(err) => {
                let mut state = self.lock_state();
                state.release_revoke(&share_id, expose_token);
                state.pending_revocations.remove(&share_id);
                let _ = self.save(&state);
                return Err(err);
            }
        };

        let record = StoredShare {
            share_id: share_id.clone(),
            owner_attempt: req.attempt_key,
            machine: endpoint.machine,
            machine_generation: endpoint.machine_generation,
            service: endpoint.service,
            port: endpoint.port,
            provider: req.provider,
            scope: req.scope,
            url: exposure.url,
            https_port: exposure.https_port,
            local_port: local_addr.port(),
            // External shares arrive under a tailnet or public edge hostname (e.g. *.ts.net or
            // *.trycloudflare.com) that guest dev servers (Vite/Webpack/Next.js/Django) do not
            // list in allowedHosts; rewrite upstream Host/Origin to localhost:<port> while
            // preserving X-Forwarded-Host so shares work out of the box with zero guest edits.
            host_rewrite: sw_ingress_types::HostRewrite::Localhost,
            created_at: now,
            expires_at,
            block_dev_paths: req.block_dev_paths,
        };

        let shutdown_tx = self.spawn_listener(listener, record.clone());
        let outcome = {
            let mut state = self.lock_state();
            state.shares.insert(
                share_id.clone(),
                LiveShare {
                    record: record.clone(),
                    local_addr: Some(local_addr),
                    shutdown: Some(shutdown_tx),
                },
            );
            state.pending_revocations.remove(&share_id);
            match self.save(&state) {
                Ok(()) => {
                    state.release_revoke(&share_id, expose_token);
                    let active = self.to_active(&record, now);
                    let rows = self.active_rows(&state.shares, now);
                    Ok(ShareOutcome {
                        share: active,
                        rows,
                    })
                }
                Err(save_err) => {
                    let removed = state.shares.remove(&share_id);
                    let comp_pending = PendingRevocation::from_stored(&record, now);
                    state
                        .pending_revocations
                        .insert(share_id.clone(), comp_pending.clone());
                    Err((save_err, removed.and_then(|l| l.shutdown), comp_pending))
                }
            }
        };
        match outcome {
            Ok(ok) => Ok(ok),
            Err((save_err, shutdown, comp_pending)) => {
                tracing::error!(share_id = %share_id, %save_err, "web-proxy.share-persist-failed");
                let _ = stop_listener(&share_id, shutdown).await;
                let revoke_res = self
                    .backend
                    .revoke(
                        &comp_pending.provider,
                        &comp_pending.owner_attempt,
                        &comp_pending.revoke_request(),
                    )
                    .await;
                let mut state = self.lock_state();
                state.release_revoke(&share_id, expose_token);
                match revoke_res {
                    Ok(()) => {
                        state.pending_revocations.remove(&share_id);
                    }
                    Err(ref err) => {
                        tracing::warn!(share_id = %share_id, %err, "web-proxy.share-compensate-revoke-failed");
                        if let Some(entry) = state.pending_revocations.get_mut(&share_id) {
                            entry.record_failure(err.to_string());
                        }
                    }
                }
                let _ = self.save(&state);
                Err(save_err)
            }
        }
    }

    /// Revokes an active share by ID, persisting a write-ahead pending revocation before tearing
    /// down the local listener and external provider route.
    pub(crate) async fn revoke(&self, share_id: &str) -> Result<RevokeOutcome, IngressError> {
        self.ensure_loaded()?;
        let now = self.clock.now();
        let (removed, pending, attempt_token, save_err) = {
            let mut state = self.lock_state();
            let entry = state.shares.remove(share_id);
            let pending = entry
                .as_ref()
                .map(|live| PendingRevocation::from_stored(&live.record, now));
            let token = pending.as_ref().map(|item| {
                state
                    .pending_revocations
                    .insert(item.share_id.clone(), item.clone());
                state.claim_revoke(&item.share_id)
            });
            let save_err = if entry.is_some() {
                self.save(&state).err()
            } else {
                None
            };
            (entry, pending, token, save_err)
        };
        let (Some(mut live), Some(pending), Some(attempt_token)) =
            (removed, pending, attempt_token)
        else {
            return Err(IngressError::ShareNotFound(share_id.to_owned()));
        };
        let shutdown_err = stop_listener(&live.record.share_id, live.shutdown.take()).await;
        let revoke_req = pending.revoke_request();
        let mut errors = Vec::new();
        if let Some(err) = shutdown_err {
            errors.push(err);
        }
        let revoke_res = self
            .backend
            .revoke(&pending.provider, &pending.owner_attempt, &revoke_req)
            .await;
        let rows = {
            let mut state = self.lock_state();
            state.release_revoke(&pending.share_id, attempt_token);
            match revoke_res {
                Ok(()) => {
                    state.pending_revocations.remove(&pending.share_id);
                }
                Err(ref err) => {
                    tracing::warn!(
                        share_id = %pending.share_id,
                        provider = %pending.provider,
                        %err,
                        "web-proxy.share-external-revoke-failed"
                    );
                    errors.push(err.to_string());
                    // Never resurrect an entry already cleared from pending_revocations.
                    if let Some(entry) = state.pending_revocations.get_mut(&pending.share_id) {
                        entry.record_failure(err.to_string());
                    }
                }
            }
            if let Err(err) = self.save(&state) {
                tracing::error!(share_id = %pending.share_id, %err, "web-proxy.share-pending-persist-failed");
            }
            self.active_rows(&state.shares, self.clock.now())
        };
        if let Some(err) = save_err {
            tracing::error!(share_id = %live.record.share_id, %err, "web-proxy.share-revoke-persist-failed");
            return Err(IngressError::Failed(format!(
                "share {share_id} stopped locally but failed to persist revocation (restart may resurrect it): {err}"
            )));
        }
        let external_revoke_error = (!errors.is_empty()).then(|| errors.join("; "));
        Ok(RevokeOutcome {
            share_id: share_id.to_owned(),
            revoked: true,
            external_revoke_error,
            rows,
        })
    }

    /// Re-binds any non-expired persisted share loaded from disk after a `swd` restart. If the
    /// original `local_port` cannot be reclaimed, binds a fresh ephemeral port and re-exposes via
    /// the backend; if re-exposure fails, revokes the share so no zombie `502` remains active.
    async fn recover_reloaded(&self, now: Timestamp) -> Vec<String> {
        let pending: Vec<StoredShare> = {
            let state = self.lock_state();
            state
                .shares
                .values()
                .filter(|live| {
                    live.local_addr.is_none() && !self.to_active(&live.record, now).stale
                })
                .map(|live| live.record.clone())
                .collect()
        };
        let mut failed_ids = Vec::new();
        for mut record in pending {
            let same_port = if record.local_port >= 1024 {
                TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], record.local_port)))
                    .await
                    .ok()
            } else {
                None
            };
            let listener = match same_port {
                Some(l) => l,
                None => {
                    let Ok(l) = TcpListener::bind("127.0.0.1:0").await else {
                        failed_ids.push(record.share_id.clone());
                        continue;
                    };
                    let Ok(new_addr) = l.local_addr() else {
                        failed_ids.push(record.share_id.clone());
                        continue;
                    };
                    let remaining_secs = record
                        .expires_at
                        .duration_since(now)
                        .as_secs()
                        .clamp(60, 86_400) as u64;
                    let expose_req = build_expose_request(
                        record.share_id.clone(),
                        (
                            record.machine.clone(),
                            record.machine_generation.clone(),
                            record.service.clone(),
                        ),
                        new_addr.port(),
                        record.scope,
                        remaining_secs,
                        record.https_port,
                    );
                    match self
                        .backend
                        .expose(&record.provider, &record.owner_attempt, &expose_req)
                        .await
                    {
                        Ok(exposure) => {
                            record.local_port = new_addr.port();
                            record.url = exposure.url;
                            record.https_port = exposure.https_port;
                            l
                        }
                        Err(err) => {
                            tracing::warn!(share_id = %record.share_id, %err, "web-proxy.share-recover-failed");
                            failed_ids.push(record.share_id.clone());
                            continue;
                        }
                    }
                }
            };
            let Ok(local_addr) = listener.local_addr() else {
                failed_ids.push(record.share_id.clone());
                continue;
            };
            let shutdown_tx = self.spawn_listener(listener, record.clone());
            let mut state = self.lock_state();
            let share_id = record.share_id.clone();
            if let Some(entry) = state.shares.get_mut(&share_id) {
                entry.record = record;
                entry.local_addr = Some(local_addr);
                entry.shutdown = Some(shutdown_tx);
                if let Err(err) = self.save(&state) {
                    tracing::error!(share_id = %share_id, %err, "web-proxy.share-recover-persist-failed");
                }
            }
        }
        failed_ids
    }

    /// Sweeps expired, stale-Generation, or unrecoverable shares, retries persisted pending
    /// revocations, recovers live shares after restart, and returns remaining `shares` View rows.
    pub(crate) async fn sweep_expired(&self) -> SweepOutcome {
        if let Some(err) = &self.load_error {
            return SweepOutcome {
                revoked_ids: Vec::new(),
                external_revoke_errors: BTreeMap::from([("__load__".into(), err.clone())]),
                rows: Vec::new(),
            };
        }
        let now = self.clock.now();
        let failed_recoveries = self.recover_reloaded(now).await;
        let (to_revoke, pending_retry, save_err) = {
            let mut state = self.lock_state();
            let mut expired_ids: Vec<String> = state
                .shares
                .values()
                .filter(|live| self.to_active(&live.record, now).stale)
                .map(|live| live.record.share_id.clone())
                .collect();
            for id in failed_recoveries {
                if !expired_ids.contains(&id) {
                    expired_ids.push(id);
                }
            }
            let mut removed = Vec::with_capacity(expired_ids.len());
            for id in expired_ids {
                if let Some(live) = state.shares.remove(&id) {
                    let pending = PendingRevocation::from_stored(&live.record, now);
                    state
                        .pending_revocations
                        .insert(pending.share_id.clone(), pending);
                    removed.push(live);
                }
            }
            let save_err = if !removed.is_empty() {
                self.save(&state).err()
            } else {
                None
            };
            let retry = state.claim_pending_retries();
            (removed, retry, save_err)
        };
        let mut revoked_ids = Vec::with_capacity(to_revoke.len());
        let mut external_revoke_errors: BTreeMap<String, String> = BTreeMap::new();
        if let Some(err) = save_err {
            tracing::error!(%err, "web-proxy.share-sweep-persist-failed");
            external_revoke_errors.insert(
                "__persist__".into(),
                format!("failed to persist swept share removals: {err}"),
            );
        }
        for mut live in to_revoke {
            if let Some(err) = stop_listener(&live.record.share_id, live.shutdown.take()).await {
                external_revoke_errors.insert(live.record.share_id.clone(), err);
            }
            revoked_ids.push(live.record.share_id);
        }
        let mut outcomes = Vec::with_capacity(pending_retry.len());
        for (item, token) in pending_retry {
            let revoke_req = item.revoke_request();
            let res = self
                .backend
                .revoke(&item.provider, &item.owner_attempt, &revoke_req)
                .await;
            if let Err(ref err) = res {
                let msg = err.to_string();
                tracing::warn!(
                    share_id = %item.share_id,
                    provider = %item.provider,
                    %err,
                    "web-proxy.share-external-revoke-failed"
                );
                external_revoke_errors
                    .entry(item.share_id.clone())
                    .and_modify(|existing| {
                        existing.push_str("; ");
                        existing.push_str(&msg);
                    })
                    .or_insert(msg);
            }
            outcomes.push((item.share_id, token, res.map_err(|e| e.to_string())));
        }
        let rows = {
            let mut state = self.lock_state();
            let changed = state.apply_revoke_outcomes(outcomes);
            if changed && let Err(err) = self.save(&state) {
                tracing::error!(%err, "web-proxy.share-pending-persist-failed");
                external_revoke_errors
                    .entry("__persist__".into())
                    .or_insert_with(|| format!("failed to persist pending revocations: {err}"));
            }
            self.active_rows(&state.shares, now)
        };
        SweepOutcome {
            revoked_ids,
            external_revoke_errors,
            rows,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sw_bundle::ingress_role::{
        IngressExposeRequest, IngressExposure, IngressRevokeRequest, IngressScope,
    };
    use sw_ingress_types::ShareScope;
    use sw_kernel_types::EffectFuture;
    use tokio::sync::Notify;

    use super::*;
    use crate::tests::{LOCAL, files, machine_with_gen, world};

    struct GatedBackend {
        started: Arc<Notify>,
        release: Arc<Notify>,
        revoke_calls: Arc<AtomicUsize>,
        revoked_ids: Arc<Mutex<Vec<String>>>,
        fail_revoke: bool,
        sabotage_path_on_expose: Option<PathBuf>,
    }

    impl ShareBackend for GatedBackend {
        fn expose<'a>(
            &'a self,
            provider: &'a str,
            attempt_key: &'a str,
            request: &'a IngressExposeRequest,
        ) -> EffectFuture<'a, Result<IngressExposure, IngressError>> {
            let exposure = IngressExposure {
                share_id: request.share_id.clone(),
                owner_attempt: attempt_key.to_owned(),
                kind: provider.to_owned(),
                url: "https://node.tailnet.ts.net:8449/".into(),
                https_port: Some(8449),
                scope: IngressScope::Tailnet,
                detail: None,
            };
            let sabotage = self.sabotage_path_on_expose.clone();
            Box::pin(async move {
                if let Some(path) = sabotage {
                    let _ = std::fs::remove_file(&path);
                    std::fs::create_dir_all(&path).unwrap();
                }
                Ok(exposure)
            })
        }

        fn revoke<'a>(
            &'a self,
            _provider: &'a str,
            _attempt_key: &'a str,
            request: &'a IngressRevokeRequest,
        ) -> EffectFuture<'a, Result<(), IngressError>> {
            self.revoke_calls.fetch_add(1, Ordering::SeqCst);
            self.revoked_ids
                .lock()
                .unwrap()
                .push(request.share_id.clone());
            let started = self.started.clone();
            let release = self.release.clone();
            let fail = self.fail_revoke;
            Box::pin(async move {
                started.notify_one();
                release.notified().await;
                if fail {
                    Err(IngressError::ProviderUnavailable("late failure".into()))
                } else {
                    Ok(())
                }
            })
        }
    }

    fn make_backend(
        fail_revoke: bool,
        sabotage_path_on_expose: Option<PathBuf>,
    ) -> Arc<GatedBackend> {
        Arc::new(GatedBackend {
            started: Arc::new(Notify::new()),
            release: Arc::new(Notify::new()),
            revoke_calls: Arc::new(AtomicUsize::new(0)),
            revoked_ids: Arc::new(Mutex::new(Vec::new())),
            fail_revoke,
            sabotage_path_on_expose,
        })
    }

    fn share_req(machine: &str, attempt: &str) -> ShareRequest {
        ShareRequest {
            attempt_key: attempt.into(),
            machine: machine.into(),
            service: Some("web".into()),
            port: None,
            provider: "tailscale-serve".into(),
            scope: ShareScope::Tailnet,
            ttl_seconds: 600,
            block_dev_paths: true,
        }
    }

    #[tokio::test]
    async fn corrupt_shares_file_fails_closed_and_sweep_does_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ingress-shares.json");
        let corrupt = "{not valid json";
        std::fs::write(&path, corrupt).unwrap();

        let (base, _fake, clock) = world(
            vec![machine_with_gen("int-c", LOCAL, true, "res-c:1")],
            false,
        );
        let proxy = Arc::new(base.with_loopback_guests());
        let backend = make_backend(false, None);
        let mgr = ShareManager::new(proxy, clock, backend, path.clone(), "dmn_local".into());

        let share_err = mgr
            .share(None, share_req("int-c", "op_c:0"))
            .await
            .expect_err("share must fail closed on corrupt store");
        assert!(
            share_err.to_string().contains("ingress-shares.json"),
            "{share_err}"
        );

        let revoke_err = mgr
            .revoke("shr_1")
            .await
            .expect_err("revoke must fail closed on corrupt store");
        assert!(
            revoke_err.to_string().contains("ingress-shares.json"),
            "{revoke_err}"
        );

        let swept = mgr.sweep_expired().await;
        assert!(
            swept
                .external_revoke_errors
                .get("__load__")
                .is_some_and(|e| e.contains("ingress-shares.json")),
            "{swept:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), corrupt);
    }

    #[tokio::test]
    async fn concurrent_revoke_and_sweep_deduplicates_in_flight_and_prevents_resurrection() {
        let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_port = guest_listener.local_addr().unwrap().port();
        let (base, _fake, clock) = world(
            vec![machine_with_gen("int-r", LOCAL, true, "res-r:1")],
            false,
        );
        let proxy = Arc::new(base.with_loopback_guests());
        let reader = files(&[("int-r", Ok(format!("web {guest_port}")))]);
        proxy.refresh(&reader, false).await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ingress-shares.json");
        let backend = make_backend(true, None);
        let mgr = Arc::new(ShareManager::new(
            proxy,
            clock,
            backend.clone(),
            path,
            "dmn_local".into(),
        ));
        let shared = mgr
            .share(Some(&reader), share_req("int-r", "op_r:0"))
            .await
            .unwrap();
        let share_id = shared.share.share_id;

        let started_fut = backend.started.notified();
        let mgr_rev = mgr.clone();
        let id_rev = share_id.clone();
        let revoke_task = tokio::spawn(async move { mgr_rev.revoke(&id_rev).await });
        started_fut.await;

        // While revoke is in-flight, sweep must skip the claimed share_id.
        let swept = mgr.sweep_expired().await;
        assert!(swept.external_revoke_errors.is_empty(), "{swept:?}");
        assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 1);

        // Simulate external completion removing the pending entry before the late failure lands.
        mgr.lock_state().pending_revocations.remove(&share_id);
        backend.release.notify_waiters();
        let _ = revoke_task.await.unwrap().unwrap();

        // Late failure must NOT resurrect the removed entry.
        assert!(
            !mgr.lock_state().pending_revocations.contains_key(&share_id),
            "late revoke failure resurrected cleared pending_revocations entry"
        );
    }

    #[tokio::test]
    async fn share_persistence_failure_compensates_external_exposure_and_returns_err() {
        let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let guest_port = guest_listener.local_addr().unwrap().port();
        let (base, _fake, clock) = world(
            vec![machine_with_gen("int-p", LOCAL, true, "res-p:1")],
            false,
        );
        let proxy = Arc::new(base.with_loopback_guests());
        let reader = files(&[("int-p", Ok(format!("web {guest_port}")))]);
        proxy.refresh(&reader, false).await;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ingress-shares.json");
        let backend = make_backend(false, Some(path.clone()));
        backend.release.notify_one();
        let mgr = ShareManager::new(proxy, clock, backend.clone(), path, "dmn_local".into());

        let err = mgr
            .share(Some(&reader), share_req("int-p", "op_p:0"))
            .await
            .expect_err("share must return Err when final persist fails");
        assert!(err.to_string().contains("ingress-shares.json"), "{err}");
        assert_eq!(backend.revoke_calls.load(Ordering::SeqCst), 1);
        assert!(mgr.lock_state().shares.is_empty());
    }
}
