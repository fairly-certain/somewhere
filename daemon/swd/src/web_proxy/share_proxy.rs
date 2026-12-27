//! Guarded HTTP/1.1 + WebSocket loopback forwarder and dev-introspection path filter for
//! Phase 3A/3B ingress shares.
//!
//! Enforces live TTL expiry (`410 Gone`), live machine resource Generation fencing (`410 Gone`),
//! percent-decoding dev-introspection path blocking (`403 Forbidden`), service-worker script
//! blocking (`403 Forbidden`), edge-auth header/cookie stripping (Cloudflare Access, Tailscale
//! Serve, and `__sw_grant`), upstream connect/header timeouts (`CONNECT_TIMEOUT` /
//! `HEADER_TIMEOUT`), `Set-Cookie` parent-domain stripping, and full bidirectional `101 Switching
//! Protocols` WebSocket upgrades via `serve::forward_stream`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use sw_compute::Clock;
pub(crate) use sw_family_ingress::{is_blocked_dev_path_for_scope, normalize_path_for_filter};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::host::ParsedHost;
use super::persona_auth::strip_trusted_headers;
use super::proxy::WebProxy;
use super::serve::{CONNECT_TIMEOUT, HEADER_TIMEOUT, Pool, connect, forward_stream, within};
use super::share::StoredShare;

/// Strict (public-scope) check matching every sensitive and HMR dev-introspection prefix.
#[cfg(test)]
pub(crate) fn is_blocked_dev_path(raw_path: &str) -> bool {
    is_blocked_dev_path_for_scope(raw_path, sw_family_ingress::ShareScope::Public)
}

fn cookie_pairs(line: &HeaderValue) -> impl Iterator<Item = &[u8]> {
    line.as_bytes()
        .split(|&b| b == b';')
        .map(trim_ascii_bytes)
        .filter(|pair| !pair.is_empty())
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn is_edge_auth_cookie(pair: &[u8]) -> bool {
    let name = match pair.iter().position(|&b| b == b'=') {
        Some(idx) => trim_ascii_bytes(&pair[..idx]),
        None => pair,
    };
    name.eq_ignore_ascii_case(b"cf_authorization")
        || name.eq_ignore_ascii_case(b"cf_appsession")
        || name.eq_ignore_ascii_case(b"__sw_grant")
}

/// Strips edge-proxy identity headers (Cloudflare Access `Cf-Access-*` and Tailscale Serve
/// `Tailscale-*`) and edge-auth cookies (`CF_Authorization`, `CF_AppSession`, `__sw_grant`) so an
/// untrusted shared guest app can never read operator edge credentials or identity assertions.
pub(crate) fn strip_edge_auth(headers: &mut HeaderMap) {
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let s = name.as_str();
            s.starts_with("cf-access-") || s.starts_with("tailscale-")
        })
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }

    let lines: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    if !lines.iter().flat_map(cookie_pairs).any(is_edge_auth_cookie) {
        return;
    }
    headers.remove(header::COOKIE);
    for line in &lines {
        let kept: Vec<&[u8]> = cookie_pairs(line)
            .filter(|pair| !is_edge_auth_cookie(pair))
            .collect();
        if kept.is_empty() {
            continue;
        }
        let mut joined = Vec::new();
        for (i, pair) in kept.iter().enumerate() {
            if i > 0 {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(pair);
        }
        if let Ok(val) = HeaderValue::from_bytes(&joined) {
            headers.append(header::COOKIE, val);
        }
    }
}

/// Returns `true` when the browser is fetching or updating a service worker script, which is
/// refused on external shares so an untrusted guest build cannot persist across VM generations.
pub(crate) fn is_service_worker_script_request(headers: &HeaderMap) -> bool {
    headers
        .get_all("service-worker")
        .iter()
        .any(|v| trim_ascii_bytes(v.as_bytes()).eq_ignore_ascii_case(b"script"))
        || headers
            .get_all("sec-fetch-dest")
            .iter()
            .any(|v| trim_ascii_bytes(v.as_bytes()).eq_ignore_ascii_case(b"serviceworker"))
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

pub(super) async fn run_guarded_listener(
    listener: TcpListener,
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    share: StoredShare,
    mut shutdown: oneshot::Receiver<oneshot::Sender<()>>,
) {
    let mut connections = JoinSet::new();
    let (pool_tx, mut pool_rx) = mpsc::unbounded_channel();
    loop {
        tokio::select! {
            ack = &mut shutdown => {
                drop(listener);
                connections.abort_all();
                if let Ok(done) = ack {
                    let _ = done.send(());
                }
                return;
            }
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
    // Unconditionally strip trusted-proxy and edge-auth identity headers/cookies so external share
    // viewers cannot spoof X-Somewhere-* headers and guest apps cannot read edge auth credentials.
    strip_trusted_headers(req.headers_mut());
    strip_edge_auth(req.headers_mut());
    if clock.now() >= share.expires_at {
        return plain(StatusCode::GONE, "ingress share has expired");
    }
    if is_service_worker_script_request(req.headers()) {
        return plain(
            StatusCode::FORBIDDEN,
            "service workers are blocked on ingress shares",
        );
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
    };
    match forward_stream(
        req,
        &host,
        &parsed,
        share.port,
        share.host_rewrite,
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
