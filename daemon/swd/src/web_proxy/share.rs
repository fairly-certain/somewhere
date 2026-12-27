//! Phase 3A/3B ingress sharing manager:
//! - Durable share persistence (`<state>/ingress-shares.json` via `sw_store::durable::replace`)
//! - Seamless restart recovery: re-binds persisted `local_port` (or re-exposes / revokes cleanly)
//!   so non-expired shares never become zombie `502` routes across a `swd` restart
//! - TTL & Generation sweeping feeding the `shares` View

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_bundle::ingress_role::{IngressExposeRequest, IngressRevokeRequest, IngressScope};
use sw_compute::Clock;
use sw_family_ingress::{
    ActiveShare, HostRewrite, IngressError, RevokeOutcome, ShareOutcome, ShareRequest, ShareScope,
    SweepOutcome,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use super::endpoints::resolve_managed_endpoint;
use super::machines::ReadRoutes;
use super::proxy::WebProxy;
pub(crate) use super::share_backend::{HostShareBackend, ShareBackend};
use super::share_proxy::run_guarded_listener;

const LISTENER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct StoredShare {
    pub(super) share_id: String,
    pub(super) owner_attempt: String,
    pub(super) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) machine_generation: Option<String>,
    pub(super) service: String,
    pub(super) port: u16,
    pub(super) provider: String,
    pub(super) scope: ShareScope,
    pub(super) url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) https_port: Option<u16>,
    /// Guarded loopback port bound by `swd` for this share (persisted so restart recovery can
    /// re-bind the same loopback target without leaving a zombie `502` on Tailscale Serve).
    #[serde(default)]
    pub(super) local_port: u16,
    #[serde(default)]
    pub(super) host_rewrite: HostRewrite,
    pub(super) created_at: Timestamp,
    pub(super) expires_at: Timestamp,
    pub(super) block_dev_paths: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredSharesFile {
    shares: Vec<StoredShare>,
}

struct LiveShare {
    record: StoredShare,
    local_addr: Option<SocketAddr>,
    shutdown: Option<oneshot::Sender<oneshot::Sender<()>>>,
}

async fn stop_listener(
    share_id: &str,
    shutdown: Option<oneshot::Sender<oneshot::Sender<()>>>,
) -> Option<String> {
    let tx = shutdown?;
    let (done_tx, done_rx) = oneshot::channel();
    if tx.send(done_tx).is_err() {
        return None;
    }
    match tokio::time::timeout(LISTENER_SHUTDOWN_TIMEOUT, done_rx).await {
        Ok(Ok(())) => None,
        Ok(Err(_)) => {
            tracing::warn!(share_id, "web-proxy.share-listener-stopped-without-ack");
            Some("guarded share listener exited before confirming shutdown".into())
        }
        Err(_) => {
            tracing::warn!(share_id, "web-proxy.share-listener-shutdown-timeout");
            Some(format!(
                "guarded share listener did not confirm shutdown within {}s",
                LISTENER_SHUTDOWN_TIMEOUT.as_secs()
            ))
        }
    }
}

/// Manages active time-bounded, Generation-fenced, path-filtered ingress shares and durable
/// recovery across `swd` restarts.
pub(crate) struct ShareManager {
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    backend: Arc<dyn ShareBackend>,
    path: PathBuf,
    authority: String,
    shares: Mutex<BTreeMap<String, LiveShare>>,
    listeners: Mutex<JoinSet<()>>,
    next_seq: Mutex<u64>,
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
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        backend: Arc<dyn ShareBackend>,
        path: PathBuf,
        authority: String,
    ) -> Self {
        let mut initial = BTreeMap::new();
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(file) = serde_json::from_slice::<StoredSharesFile>(&bytes)
        {
            for record in file.shares {
                initial.insert(
                    record.share_id.clone(),
                    LiveShare {
                        record,
                        local_addr: None,
                        shutdown: None,
                    },
                );
            }
        }
        Self {
            proxy,
            clock,
            backend,
            path,
            authority,
            shares: Mutex::new(initial),
            listeners: Mutex::new(JoinSet::new()),
            next_seq: Mutex::new(1),
        }
    }

    fn lock_shares(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, LiveShare>> {
        self.shares.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, map: &BTreeMap<String, LiveShare>) -> Result<(), IngressError> {
        if let Some(parent) = self.path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::warn!(path = %self.path.display(), error = %err, "web-proxy.shares-dir-failed");
            return Err(IngressError::Failed(format!(
                "cannot create shares directory {}: {err}",
                parent.display()
            )));
        }
        let file = StoredSharesFile {
            shares: map.values().map(|s| s.record.clone()).collect(),
        };
        let mut bytes = serde_json::to_vec_pretty(&file)
            .map_err(|err| IngressError::Failed(format!("cannot encode shares state: {err}")))?;
        bytes.push(b'\n');
        sw_store::durable::replace(&self.path, &bytes).map_err(|err| {
            tracing::warn!(path = %self.path.display(), error = %err, "web-proxy.shares-save-failed");
            IngressError::Failed(format!(
                "cannot save shares state to {}: {err}",
                self.path.display()
            ))
        })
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
        let stale = now >= s.expires_at
            || (!cold_cache
                && self
                    .proxy
                    .ingress_snapshot(&self.authority)
                    .endpoints
                    .iter()
                    .find(|ep| ep.machine == s.machine && ep.port == s.port)
                    .is_none_or(|ep| {
                        ep.state != "running" || ep.machine_generation != s.machine_generation
                    }));
        ActiveShare {
            key: format!("{}/{}", self.authority, s.share_id),
            share_id: s.share_id.clone(),
            authority: self.authority.clone(),
            machine: s.machine.clone(),
            machine_generation: s.machine_generation.clone(),
            service: s.service.clone(),
            port: s.port,
            provider: s.provider.clone(),
            scope: s.scope,
            url: s.url.clone(),
            https_port: s.https_port,
            created_at: s.created_at,
            expires_at: s.expires_at,
            block_dev_paths: s.block_dev_paths,
            stale,
        }
    }

    fn active_rows(&self, map: &BTreeMap<String, LiveShare>, now: Timestamp) -> Vec<ActiveShare> {
        map.values()
            .map(|s| self.to_active(&s.record, now))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self, share_id: &str) -> Option<SocketAddr> {
        self.lock_shares().get(share_id).and_then(|s| s.local_addr)
    }

    /// Creates a guarded loopback forwarder for `(machine, service/port)` and exposes it through
    /// the requested ingress provider.
    pub(crate) async fn share(
        &self,
        reader: Option<&dyn ReadRoutes>,
        req: ShareRequest,
    ) -> Result<ShareOutcome, IngressError> {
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

        let expose_req = IngressExposeRequest {
            share_id: share_id.clone(),
            machine: endpoint.machine.clone(),
            machine_generation: endpoint.machine_generation.clone(),
            service: endpoint.service.clone(),
            local_target_host: "127.0.0.1".into(),
            local_target_port: local_addr.port(),
            scope: match req.scope {
                ShareScope::Tailnet => IngressScope::Tailnet,
                ShareScope::Public => IngressScope::Public,
            },
            ttl_seconds: req.ttl_seconds,
            https_port: None,
        };
        let exposure = self
            .backend
            .expose(&req.provider, &req.attempt_key, &expose_req)
            .await?;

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
            host_rewrite: sw_family_ingress::HostRewrite::Localhost,
            created_at: now,
            expires_at,
            block_dev_paths: req.block_dev_paths,
        };

        let shutdown_tx = self.spawn_listener(listener, record.clone());
        let (active, rows, save_err) = {
            let mut map = self.lock_shares();
            map.insert(
                share_id.clone(),
                LiveShare {
                    record: record.clone(),
                    local_addr: Some(local_addr),
                    shutdown: Some(shutdown_tx),
                },
            );
            let save_err = self.save(&map).err();
            let active = self.to_active(&record, now);
            let rows = self.active_rows(&map, now);
            (active, rows, save_err)
        };
        if let Some(err) = save_err {
            tracing::error!(share_id = %share_id, %err, "web-proxy.share-persist-failed");
        }
        Ok(ShareOutcome {
            share: active,
            rows,
        })
    }

    /// Revokes an active share by ID, shutting down its guarded listener and tearing down the
    /// external provider route.
    pub(crate) async fn revoke(&self, share_id: &str) -> Result<RevokeOutcome, IngressError> {
        let (removed, save_err) = {
            let mut map = self.lock_shares();
            let entry = map.remove(share_id);
            let save_err = if entry.is_some() {
                self.save(&map).err()
            } else {
                None
            };
            (entry, save_err)
        };
        let Some(mut live) = removed else {
            return Err(IngressError::ShareNotFound(share_id.to_owned()));
        };
        let shutdown_err = stop_listener(&live.record.share_id, live.shutdown.take()).await;
        let revoke_req = IngressRevokeRequest {
            share_id: live.record.share_id.clone(),
            owner_attempt: live.record.owner_attempt.clone(),
            https_port: live.record.https_port,
        };
        let mut errors = Vec::new();
        if let Some(err) = shutdown_err {
            errors.push(err);
        }
        if let Err(err) = self
            .backend
            .revoke(
                &live.record.provider,
                &live.record.owner_attempt,
                &revoke_req,
            )
            .await
        {
            tracing::warn!(
                share_id = %live.record.share_id,
                provider = %live.record.provider,
                %err,
                "web-proxy.share-external-revoke-failed"
            );
            errors.push(err.to_string());
        }
        if let Some(err) = save_err {
            tracing::error!(
                share_id = %live.record.share_id,
                %err,
                "web-proxy.share-revoke-persist-failed"
            );
            return Err(IngressError::Failed(format!(
                "share {share_id} stopped locally but failed to persist revocation (restart may resurrect it): {err}"
            )));
        }
        let external_revoke_error = (!errors.is_empty()).then(|| errors.join("; "));
        let now = self.clock.now();
        let rows = {
            let map = self.lock_shares();
            self.active_rows(&map, now)
        };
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
            let map = self.lock_shares();
            map.values()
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
                    let expose_req = IngressExposeRequest {
                        share_id: record.share_id.clone(),
                        machine: record.machine.clone(),
                        machine_generation: record.machine_generation.clone(),
                        service: record.service.clone(),
                        local_target_host: "127.0.0.1".into(),
                        local_target_port: new_addr.port(),
                        scope: match record.scope {
                            ShareScope::Tailnet => IngressScope::Tailnet,
                            ShareScope::Public => IngressScope::Public,
                        },
                        ttl_seconds: remaining_secs,
                        https_port: record.https_port,
                    };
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
            let mut map = self.lock_shares();
            let share_id = record.share_id.clone();
            if let Some(entry) = map.get_mut(&share_id) {
                entry.record = record;
                entry.local_addr = Some(local_addr);
                entry.shutdown = Some(shutdown_tx);
                if let Err(err) = self.save(&map) {
                    tracing::error!(share_id = %share_id, %err, "web-proxy.share-recover-persist-failed");
                }
            }
        }
        failed_ids
    }

    /// Sweeps expired, stale-Generation, or unrecoverable shares, recovers live persisted shares
    /// after a `swd` restart, and returns the remaining active `shares` View rows.
    pub(crate) async fn sweep_expired(&self) -> SweepOutcome {
        let now = self.clock.now();
        let failed_recoveries = self.recover_reloaded(now).await;
        let (to_revoke, save_err): (Vec<LiveShare>, Option<IngressError>) = {
            let mut map = self.lock_shares();
            let mut expired_ids: Vec<String> = map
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
                if let Some(live) = map.remove(&id) {
                    removed.push(live);
                }
            }
            let save_err = if !removed.is_empty() {
                self.save(&map).err()
            } else {
                None
            };
            (removed, save_err)
        };
        let mut revoked_ids = Vec::with_capacity(to_revoke.len());
        let mut external_revoke_errors = BTreeMap::new();
        if let Some(err) = save_err {
            tracing::error!(%err, "web-proxy.share-sweep-persist-failed");
            external_revoke_errors.insert(
                "__persist__".into(),
                format!("failed to persist swept share removals: {err}"),
            );
        }
        for mut live in to_revoke {
            let mut errors = Vec::new();
            if let Some(err) = stop_listener(&live.record.share_id, live.shutdown.take()).await {
                errors.push(err);
            }
            let revoke_req = IngressRevokeRequest {
                share_id: live.record.share_id.clone(),
                owner_attempt: live.record.owner_attempt.clone(),
                https_port: live.record.https_port,
            };
            if let Err(err) = self
                .backend
                .revoke(
                    &live.record.provider,
                    &live.record.owner_attempt,
                    &revoke_req,
                )
                .await
            {
                tracing::warn!(
                    share_id = %live.record.share_id,
                    provider = %live.record.provider,
                    %err,
                    "web-proxy.share-external-revoke-failed"
                );
                errors.push(err.to_string());
            }
            if !errors.is_empty() {
                external_revoke_errors.insert(live.record.share_id.clone(), errors.join("; "));
            }
            revoked_ids.push(live.record.share_id);
        }
        let rows = {
            let map = self.lock_shares();
            self.active_rows(&map, now)
        };
        SweepOutcome {
            revoked_ids,
            external_revoke_errors,
            rows,
        }
    }
}
