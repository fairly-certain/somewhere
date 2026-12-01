//! Phase 3A ingress sharing runtime:
//! - Dev-introspection path filter (`is_blocked_dev_path`)
//! - Per-share guarded loopback HTTP/1.1 listener (`127.0.0.1:0`) enforcing live TTL expiry,
//!   machine resource Generation fencing, dev-path blocking, and `Set-Cookie` stripping
//! - Durable share persistence (`<state>/ingress-shares.json` via `sw_store::durable::replace`)

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Body;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_bundle::ingress_role::{IngressExposeRequest, IngressRevokeRequest, IngressScope};
use sw_compute::Clock;
use sw_family_ingress::{
    ActiveShare, HostRewrite, IngressError, RevokeOutcome, ShareOutcome, ShareRequest, ShareScope,
    SweepOutcome,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::host::strip_broad_cookie_domains;
use super::machines::ReadRoutes;
use super::proxy::WebProxy;
use super::serve::Pool;
pub(crate) use super::share_backend::{HostShareBackend, ShareBackend};

/// Exact dev-introspection path prefixes blocked on shared previews by default.
const BLOCKED_DEV_PREFIXES: &[&str] = &[
    "/.env",
    "/.git",
    "/__vite_ping",
    "/@vite",
    "/@fs",
    "/@id",
    "/@react-refresh",
    "/__debug",
    "/__sw_wake",
    "/actuator",
    "/swagger",
    "/swagger-ui",
    "/graphiql",
    "/debug/pprof",
    "/phpinfo",
    "/_profiler",
    "/rails/info",
];

/// Decodes `%XX` hex escapes and collapses repeated `/` so encoded traversal/dev paths like
/// `/%2eenv` or `//actuator/env` cannot bypass [`is_blocked_dev_path`].
fn normalize_path_for_filter(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
    let mut normalized = String::with_capacity(text.len());
    let mut prev_slash = false;
    for ch in text.chars() {
        let ch = if ch == '\\' { '/' } else { ch };
        if ch == '/' {
            if !prev_slash {
                normalized.push('/');
            }
            prev_slash = true;
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }
    if normalized.is_empty() {
        "/".into()
    } else {
        normalized
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Returns true when `raw_path` matches a blocked dev-introspection or secret-bearing path.
pub(crate) fn is_blocked_dev_path(raw_path: &str) -> bool {
    let path = normalize_path_for_filter(raw_path);
    BLOCKED_DEV_PREFIXES.iter().any(|prefix| {
        path == *prefix
            || path.starts_with(&format!("{prefix}/"))
            || (*prefix == "/.env" && path.starts_with("/.env."))
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredShare {
    share_id: String,
    owner_attempt: String,
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_generation: Option<String>,
    service: String,
    port: u16,
    provider: String,
    scope: ShareScope,
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    https_port: Option<u16>,
    created_at: Timestamp,
    expires_at: Timestamp,
    block_dev_paths: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredSharesFile {
    shares: Vec<StoredShare>,
}

struct LiveShare {
    record: StoredShare,
    #[allow(dead_code)]
    local_addr: Option<SocketAddr>,
    shutdown: Option<oneshot::Sender<()>>,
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

    fn save(&self, map: &BTreeMap<String, LiveShare>) {
        if let Some(parent) = self.path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::warn!(path = %self.path.display(), error = %err, "web-proxy.shares-dir-failed");
            return;
        }
        let file = StoredSharesFile {
            shares: map.values().map(|s| s.record.clone()).collect(),
        };
        if let Ok(mut bytes) = serde_json::to_vec_pretty(&file) {
            bytes.push(b'\n');
            if let Err(err) = sw_store::durable::replace(&self.path, &bytes) {
                tracing::warn!(path = %self.path.display(), error = %err, "web-proxy.shares-save-failed");
            }
        }
    }

    fn next_share_id(&self, now: Timestamp) -> String {
        let mut seq = self.next_seq.lock().unwrap_or_else(PoisonError::into_inner);
        let n = *seq;
        *seq += 1;
        format!("shr_{}_{n}", now.as_second())
    }

    fn to_active(&self, s: &StoredShare, now: Timestamp) -> ActiveShare {
        let stale = now >= s.expires_at
            || self
                .proxy
                .ingress_snapshot(&self.authority)
                .endpoints
                .iter()
                .find(|ep| ep.machine == s.machine && ep.port == s.port)
                .is_none_or(|ep| {
                    ep.state != "running" || ep.machine_generation != s.machine_generation
                });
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
        let listed = self
            .proxy
            .listed(&req.machine)
            .await
            .map_err(|e| IngressError::Failed(format!("{e:?}")))?;
        let Some(listed) = listed else {
            return Err(IngressError::MachineNotFound(req.machine));
        };
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: req.machine,
                state: listed.state,
            });
        }
        if let Some(r) = reader {
            let _ = self.proxy.refresh(r, false).await;
        }
        let snap = self.proxy.ingress_snapshot(&self.authority);
        let endpoint = snap
            .endpoints
            .iter()
            .find(|ep| {
                ep.machine == req.machine
                    && match (&req.service, req.port) {
                        (Some(svc), Some(p)) => ep.service == *svc && ep.port == p,
                        (Some(svc), None) => ep.service == *svc,
                        (None, Some(p)) => ep.port == p,
                        (None, None) => true,
                    }
            })
            .cloned()
            .ok_or_else(|| IngressError::RouteUndeclared {
                machine: req.machine.clone(),
                port: req.port.unwrap_or(0),
            })?;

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
            created_at: now,
            expires_at,
            block_dev_paths: req.block_dev_paths,
        };

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        {
            let mut listeners = self
                .listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            while listeners.try_join_next().is_some() {}
            listeners.spawn(run_guarded_listener(
                listener,
                self.proxy.clone(),
                self.clock.clone(),
                record.clone(),
                endpoint.host_rewrite,
                shutdown_rx,
            ));
        }

        let mut map = self.lock_shares();
        map.insert(
            share_id.clone(),
            LiveShare {
                record: record.clone(),
                local_addr: Some(local_addr),
                shutdown: Some(shutdown_tx),
            },
        );
        self.save(&map);
        let active = self.to_active(&record, now);
        let rows = self.active_rows(&map, now);
        Ok(ShareOutcome {
            share: active,
            rows,
        })
    }

    /// Revokes an active share by ID, shutting down its guarded listener and tearing down the
    /// external provider route.
    pub(crate) async fn revoke(&self, share_id: &str) -> Result<RevokeOutcome, IngressError> {
        let removed = {
            let mut map = self.lock_shares();
            let entry = map.remove(share_id);
            if entry.is_some() {
                self.save(&map);
            }
            entry
        };
        let Some(mut live) = removed else {
            return Err(IngressError::ShareNotFound(share_id.to_owned()));
        };
        if let Some(tx) = live.shutdown.take() {
            let _ = tx.send(());
        }
        let revoke_req = IngressRevokeRequest {
            share_id: live.record.share_id.clone(),
            owner_attempt: live.record.owner_attempt.clone(),
            https_port: live.record.https_port,
        };
        let _ = self
            .backend
            .revoke(
                &live.record.provider,
                &live.record.owner_attempt,
                &revoke_req,
            )
            .await;
        let now = self.clock.now();
        let rows = {
            let map = self.lock_shares();
            self.active_rows(&map, now)
        };
        Ok(RevokeOutcome {
            share_id: share_id.to_owned(),
            revoked: true,
            rows,
        })
    }

    /// Sweeps expired or stale-Generation shares, tearing down their listeners and external
    /// routes, and returns the remaining active `shares` View rows.
    pub(crate) async fn sweep_expired(&self) -> SweepOutcome {
        let now = self.clock.now();
        let to_revoke: Vec<LiveShare> = {
            let mut map = self.lock_shares();
            let expired_ids: Vec<String> = map
                .values()
                .filter(|live| self.to_active(&live.record, now).stale)
                .map(|live| live.record.share_id.clone())
                .collect();
            let mut removed = Vec::with_capacity(expired_ids.len());
            for id in expired_ids {
                if let Some(live) = map.remove(&id) {
                    removed.push(live);
                }
            }
            if !removed.is_empty() {
                self.save(&map);
            }
            removed
        };
        let mut revoked_ids = Vec::with_capacity(to_revoke.len());
        for mut live in to_revoke {
            if let Some(tx) = live.shutdown.take() {
                let _ = tx.send(());
            }
            let revoke_req = IngressRevokeRequest {
                share_id: live.record.share_id.clone(),
                owner_attempt: live.record.owner_attempt.clone(),
                https_port: live.record.https_port,
            };
            let _ = self
                .backend
                .revoke(
                    &live.record.provider,
                    &live.record.owner_attempt,
                    &revoke_req,
                )
                .await;
            revoked_ids.push(live.record.share_id);
        }
        let rows = {
            let map = self.lock_shares();
            self.active_rows(&map, now)
        };
        SweepOutcome { revoked_ids, rows }
    }
}

fn plain(status: StatusCode, text: impl Into<String>) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{}\n", text.into())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn run_guarded_listener(
    listener: TcpListener,
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    share: StoredShare,
    host_rewrite: HostRewrite,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut connections = JoinSet::new();
    let (pool_tx, mut pool_rx) = mpsc::unbounded_channel();
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            Some(fut) = pool_rx.recv() => {
                connections.spawn(fut);
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else { break };
                let proxy = proxy.clone();
                let clock = clock.clone();
                let share = share.clone();
                let pool = pool_tx.clone();
                connections.spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let proxy = proxy.clone();
                        let clock = clock.clone();
                        let share = share.clone();
                        let pool = pool.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_share_request(proxy, clock, share, host_rewrite, pool, req)
                                    .await,
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        }
    }
}

async fn handle_share_request(
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    share: StoredShare,
    host_rewrite: HostRewrite,
    pool: Pool,
    mut req: Request<Incoming>,
) -> Response<Body> {
    if clock.now() >= share.expires_at {
        return plain(StatusCode::GONE, "ingress share has expired");
    }
    if share.block_dev_paths && is_blocked_dev_path(req.uri().path()) {
        return plain(
            StatusCode::FORBIDDEN,
            "path blocked by ingress share dev-introspection filter",
        );
    }
    // Live Generation fencing on every request: recreating or stopping the VM invalidates immediately.
    let listed = match proxy.listed(&share.machine).await {
        Ok(Some(m)) if m.running && m.generation == share.machine_generation => m,
        Ok(Some(_)) | Ok(None) => {
            return plain(
                StatusCode::GONE,
                "ingress share is stale: machine stopped or recreated with a new Generation",
            );
        }
        Err(_) => return plain(StatusCode::BAD_GATEWAY, "machine listing unavailable"),
    };
    let Some(ip) = listed.address else {
        return plain(StatusCode::SERVICE_UNAVAILABLE, "machine has no address");
    };
    let target = SocketAddr::new(ip, share.port);
    let stream = match TcpStream::connect(target).await {
        Ok(s) => s,
        Err(e) => return plain(StatusCode::BAD_GATEWAY, format!("upstream connect: {e}")),
    };
    let browser_host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost")
        .to_owned();
    let share_hostname = browser_host
        .split(':')
        .next()
        .unwrap_or("localhost")
        .to_owned();
    if host_rewrite == HostRewrite::Localhost
        && let Ok(val) = HeaderValue::from_str(&format!("localhost:{}", share.port))
    {
        req.headers_mut().insert(header::HOST, val);
    }
    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .handshake::<_, Incoming>(TokioIo::new(stream))
        .await
    {
        Ok(pair) => pair,
        Err(e) => return plain(StatusCode::BAD_GATEWAY, format!("upstream handshake: {e}")),
    };
    let _ = pool.send(Box::pin(async move {
        let _ = conn.await;
    }));
    match sender.send_request(req).await {
        Ok(mut resp) => {
            strip_broad_cookie_domains(resp.headers_mut(), &share_hostname);
            resp.map(Body::new)
        }
        Err(e) => plain(StatusCode::BAD_GATEWAY, format!("upstream error: {e}")),
    }
}
