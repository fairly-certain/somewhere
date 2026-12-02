//! Guarded HTTP/1.1 + WebSocket loopback forwarder and dev-introspection path filter for
//! Phase 3A/3B ingress shares.
//!
//! Enforces live TTL expiry (`410 Gone`), live machine resource Generation fencing (`410 Gone`),
//! percent-decoding dev-introspection path blocking (`403 Forbidden`), upstream connect/header
//! timeouts (`CONNECT_TIMEOUT` / `HEADER_TIMEOUT`), `Set-Cookie` parent-domain stripping, and
//! full bidirectional `101 Switching Protocols` WebSocket upgrades via `serve::forward_stream`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use sw_compute::Clock;
use sw_family_ingress::{HostRewrite as IngressHostRewrite, ShareScope};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::host::ParsedHost;
use super::persona_auth::strip_trusted_headers;
use super::proxy::WebProxy;
use super::routes::HostRewrite;
use super::serve::{CONNECT_TIMEOUT, HEADER_TIMEOUT, Pool, connect, forward_stream, within};
use super::share::StoredShare;

/// Sensitive secret, filesystem, admin, and internal control paths blocked on ALL shares when
/// `block_dev_paths` is enabled (both `tailnet` and `public`).
const BLOCKED_SENSITIVE_PREFIXES: &[&str] = &[
    "/.env",
    "/.git",
    "/@fs",
    "/__open-in-editor",
    "/__debug",
    "/__sw_wake",
    "/__sw_grant",
    "/__sw_oidc",
    "/actuator",
    "/swagger",
    "/swagger-ui",
    "/graphiql",
    "/debug/pprof",
    "/phpinfo",
    "/_profiler",
    "/rails/info",
];

/// Vite/React HMR browser runtime shims: allowed on `tailnet` shares so dev SPAs boot cleanly
/// on phones/tablets without disabling the sensitive-path filter, and blocked on `public` shares.
const BLOCKED_PUBLIC_HMR_PREFIXES: &[&str] = &["/__vite_ping", "/@vite", "/@id", "/@react-refresh"];

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` hex escapes and collapses repeated `/` so encoded traversal/dev paths like
/// `/%2eenv` or `//actuator/env` cannot bypass [`is_blocked_dev_path`].
pub(crate) fn normalize_path_for_filter(raw: &str) -> String {
    let without_query = raw.split('?').next().unwrap_or(raw);
    let bytes = without_query.as_bytes();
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

fn matches_prefixes(path: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|prefix| {
        path == *prefix
            || path.starts_with(&format!("{prefix}/"))
            || (*prefix == "/.env" && path.starts_with("/.env."))
    })
}

/// Returns true when `raw_path` matches a blocked dev-introspection or secret-bearing path for
/// `scope` (`tailnet` permits Vite browser runtime shims while still blocking sensitive paths;
/// `public` blocks both).
pub(crate) fn is_blocked_dev_path_for_scope(raw_path: &str, scope: ShareScope) -> bool {
    let path = normalize_path_for_filter(raw_path);
    if matches_prefixes(&path, BLOCKED_SENSITIVE_PREFIXES) {
        return true;
    }
    matches!(scope, ShareScope::Public) && matches_prefixes(&path, BLOCKED_PUBLIC_HMR_PREFIXES)
}

/// Strict (public-scope) check matching every sensitive and HMR dev-introspection prefix.
#[cfg(test)]
pub(crate) fn is_blocked_dev_path(raw_path: &str) -> bool {
    is_blocked_dev_path_for_scope(raw_path, ShareScope::Public)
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

fn map_rewrite(rewrite: IngressHostRewrite) -> HostRewrite {
    match rewrite {
        IngressHostRewrite::Preserve => HostRewrite::Preserve,
        IngressHostRewrite::Localhost => HostRewrite::Localhost,
    }
}

pub(super) async fn run_guarded_listener(
    listener: TcpListener,
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    share: StoredShare,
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
                let Ok((stream, peer)) = accepted else { break };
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
                                handle_share_request(proxy, clock, share, peer, pool, req).await,
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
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
    peer: SocketAddr,
    pool: Pool,
    mut req: Request<Incoming>,
) -> Response<Body> {
    // Unconditionally strip trusted-proxy identity headers so external share viewers can never
    // spoof X-Somewhere-JWT / X-Somewhere-Persona / X-Somewhere-Grant-* headers.
    strip_trusted_headers(req.headers_mut());
    if clock.now() >= share.expires_at {
        return plain(StatusCode::GONE, "ingress share has expired");
    }
    if share.block_dev_paths && is_blocked_dev_path_for_scope(req.uri().path(), share.scope) {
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
    let upgrade = req.headers().contains_key(header::UPGRADE);
    let stream = match within(CONNECT_TIMEOUT, "connecting", connect(target, upgrade)).await {
        Ok(s) => s,
        Err(e) => {
            return plain(
                StatusCode::BAD_GATEWAY,
                format!("upstream connect: {}", e.message),
            );
        }
    };
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost")
        .to_owned();
    let share_hostname = host.split(':').next().unwrap_or("localhost").to_owned();
    let parsed = ParsedHost {
        machine: share.machine.clone(),
        peer: None,
        realm: None,
        hostname: share_hostname,
        legacy: false,
    };
    match forward_stream(
        req,
        &host,
        &parsed,
        share.port,
        map_rewrite(share.host_rewrite),
        peer,
        stream,
        &pool,
    )
    .await
    {
        Ok(resp) => resp,
        Err(e) => plain(
            StatusCode::BAD_GATEWAY,
            format!("upstream error: {}", e.message),
        ),
    }
}
