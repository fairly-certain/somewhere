//! Host-side loopback TCP and authenticated HTTPS port forwarder backing
//! `machine.forward.v1` (Phase P4 of `provisioning-on-verbs.md` and multi-provider previews).
//!
//! Uses `FuturesUnordered` + `tokio::select!` with zero detached tasks so cancelling the
//! Operation immediately drops the listener and every active connection. For remote compute
//! providers supplying [`UpstreamHttp`], authentication headers and session cookies live
//! strictly in daemon memory and are never persisted to receipts or the Operation journal.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crate::web_proxy::BoxStream;
use futures_util::StreamExt as _;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sw_compute::Clock;
use sw_family_machines::{
    ForwardReport, ForwardSpec, PeerForwardTarget, PortForwarder, UpstreamHttp,
};
use sw_kernel::{Code, EffectError, EffectFuture, OperationId, Reason};
use sw_web_proxy::host::{strip_hop_by_hop, upgrading};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const FORWARD_FAILED: Reason = Reason::new("SW_FORWARD_FAILED");
const FORWARD_HINT_HEADER: &str = "x-somewhere-forward-hint";
const MAX_FORWARD_REQUEST_BYTES: usize = 64 * 1024 * 1024;

type Bindings = BTreeMap<OperationId, (SocketAddr, bool)>;
type ForwardBody = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;

fn full_body(bytes: Bytes) -> ForwardBody {
    Full::new(bytes)
        .map_err(|never| -> Box<dyn std::error::Error + Send + Sync> { match never {} })
        .boxed()
}

/// Formats a host and port for `TcpStream::connect`, bracketing IPv6 literals.
fn target_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) trait PeerTunnelDialer: Send + Sync + std::fmt::Debug {
    fn open_peer_tunnel<'a>(
        &'a self,
        peer: &'a PeerForwardTarget,
    ) -> EffectFuture<'a, Result<BoxStream, EffectError>>;
}

impl PeerTunnelDialer for sw_federation::Federation {
    fn open_peer_tunnel<'a>(
        &'a self,
        peer: &'a PeerForwardTarget,
    ) -> EffectFuture<'a, Result<BoxStream, EffectError>> {
        Box::pin(async move {
            let stream = self
                .open_peer_tunnel(
                    &peer.owner,
                    &peer.machine,
                    peer.port,
                    peer.instance.as_deref(),
                )
                .await?;
            Ok(Box::pin(stream) as BoxStream)
        })
    }
}

/// Real TCP + remote HTTPS port forwarder bound in `forged`.
#[derive(Debug, Clone)]
pub struct TcpForwarder {
    clock: Arc<dyn Clock>,
    bindings: Arc<Mutex<Bindings>>,
    dialer: Arc<OnceLock<Arc<dyn PeerTunnelDialer>>>,
}

impl TcpForwarder {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            bindings: Arc::default(),
            dialer: Arc::default(),
        }
    }

    pub(crate) fn attach_peer_dialer(&self, dialer: Arc<dyn PeerTunnelDialer>) {
        self.dialer.set(dialer).expect("peer dialer attached once");
    }
}

impl sw_transport::ForwardBindings for TcpForwarder {
    fn binding(&self, id: OperationId) -> Option<(SocketAddr, bool)> {
        self.bindings.lock().ok()?.get(&id).copied()
    }
}

// The listener and its advertised address have the same lifetime, including cancellation.
struct Binding<'a>(&'a TcpForwarder, OperationId);

impl Drop for Binding<'_> {
    fn drop(&mut self) {
        if let Ok(mut bindings) = self.0.bindings.lock() {
            bindings.remove(&self.1);
        }
    }
}

fn upstream_origin(url: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(url).ok()?;
    let host = parsed.host_str()?;
    match parsed.port() {
        Some(p) => Some(format!("{}://{host}:{p}", parsed.scheme())),
        None => Some(format!("{}://{host}", parsed.scheme())),
    }
}

async fn exchange_preview_cookie(client: &reqwest::Client, launch_url: &str) -> Option<String> {
    let resp = client.get(launch_url).send().await.ok()?;
    let mut pairs = Vec::new();
    for val in resp.headers().get_all(reqwest::header::SET_COOKIE) {
        if let Ok(raw) = val.to_str()
            && let Some(first) = raw.split(';').next()
            && first.contains('=')
        {
            pairs.push(first.trim().to_owned());
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}

#[derive(Clone)]
struct HttpForwardState {
    client: reqwest::Client,
    upgrade_client: reqwest::Client,
    upstream: Arc<UpstreamHttp>,
    target_port: u16,
    warned_upstream: Arc<AtomicBool>,
    cookie_header: Option<Arc<String>>,
    pool: mpsc::UnboundedSender<BoxFuture<'static, ()>>,
}

fn strip_query_param(url: &str, key: &str) -> String {
    let Ok(mut parsed) = reqwest::Url::parse(url) else {
        return url.to_owned();
    };
    if parsed.query().is_none() {
        return url.to_owned();
    }
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let kept: Vec<(String, String)> = pairs.iter().filter(|(k, _)| k != key).cloned().collect();
    if kept.len() == pairs.len() {
        return url.to_owned();
    }
    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut query = parsed.query_pairs_mut();
        query.clear();
        for (k, v) in kept {
            query.append_pair(&k, &v);
        }
    }
    parsed.into()
}

fn build_target_url(upstream_url: &str, uri: &hyper::Uri) -> String {
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let Ok(mut url) = reqwest::Url::parse(upstream_url) else {
        return format!("{}{}", upstream_url.trim_end_matches('/'), path_and_query);
    };
    url.set_fragment(None);
    let base_path = url.path().trim_end_matches('/');
    let req_path = uri.path();
    let joined_path = if req_path.is_empty() {
        if base_path.is_empty() {
            "/".to_owned()
        } else {
            base_path.to_owned()
        }
    } else if req_path.starts_with('/') {
        format!("{base_path}{req_path}")
    } else {
        format!("{base_path}/{req_path}")
    };
    url.set_path(&joined_path);

    let upstream_query = url.query().filter(|q| !q.is_empty()).map(str::to_owned);
    let req_query = uri.query().filter(|q| !q.is_empty());
    let merged_query = match (upstream_query.as_deref(), req_query) {
        (Some(uq), Some(rq)) => {
            let upstream_has_generation = uq
                .split('&')
                .any(|pair| pair.split('=').next() == Some("_generation"));
            let filtered_rq: Vec<&str> = rq
                .split('&')
                .filter(|pair| {
                    !pair.is_empty()
                        && !(upstream_has_generation
                            && pair.split('=').next() == Some("_generation"))
                })
                .collect();
            if filtered_rq.is_empty() {
                Some(uq.to_owned())
            } else {
                Some(format!("{uq}&{}", filtered_rq.join("&")))
            }
        }
        (Some(uq), None) => Some(uq.to_owned()),
        (None, Some(rq)) => Some(rq.to_owned()),
        (None, None) => None,
    };
    url.set_query(merged_query.as_deref());
    url.into()
}

fn forward_bind_hint(guest_port: u16) -> String {
    format!("Ensure the guest service listens on 0.0.0.0:{guest_port} (not 127.0.0.1)")
}

fn warn_upstream_bind_hint(state: &HttpForwardState, status: StatusCode) {
    if !state.warned_upstream.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            status = status.as_u16(),
            guest_port = state.target_port,
            "machine.forward: upstream returned HTTP {} for guest port {} — ensure the service inside the machine listens on 0.0.0.0:{} (not 127.0.0.1)",
            status.as_u16(),
            state.target_port,
            state.target_port,
        );
    }
}

/// Collects `body` up to `limit` bytes, mapping a breach to `413 Payload Too Large` and any
/// other body failure to `400 Bad Request`. Split out from [`proxy_http_request`] so the size
/// cap is testable without a live `Incoming` stream or a 64 MiB allocation.
async fn collect_limited_body<B>(body: B, limit: usize) -> Result<Bytes, Box<Response<ForwardBody>>>
where
    B: hyper::body::Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) => {
            let (status, message) = if err
                .downcast_ref::<http_body_util::LengthLimitError>()
                .is_some()
            {
                (StatusCode::PAYLOAD_TOO_LARGE, "request body too large")
            } else {
                (StatusCode::BAD_REQUEST, "invalid request body")
            };
            Err(Box::new(
                Response::builder()
                    .status(status)
                    .body(full_body(Bytes::from_static(message.as_bytes())))
                    .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))),
            ))
        }
    }
}

async fn proxy_http_request(
    mut req: Request<Incoming>,
    state: HttpForwardState,
) -> Result<Response<ForwardBody>, Infallible> {
    let target_url = build_target_url(&state.upstream.url, req.uri());
    let target_url = if state.cookie_header.is_some() {
        strip_query_param(&target_url, "_generation")
    } else {
        target_url
    };
    let method = match reqwest::Method::from_bytes(req.method().as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body(Bytes::from_static(b"invalid HTTP method")))
                .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))));
        }
    };
    let upgrade = upgrading(req.headers());
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let mut in_headers = req.headers().clone();
    strip_hop_by_hop(&mut in_headers, upgrade);
    in_headers.remove(header::HOST);
    in_headers.remove(header::CONTENT_LENGTH);
    let body_bytes = if upgrade {
        Bytes::new()
    } else {
        match collect_limited_body(req.into_body(), MAX_FORWARD_REQUEST_BYTES).await {
            Ok(bytes) => bytes,
            Err(response) => return Ok(*response),
        }
    };

    let active_client = if upgrade {
        &state.upgrade_client
    } else {
        &state.client
    };
    let requires_zero_content_length = matches!(
        method,
        reqwest::Method::POST | reqwest::Method::PUT | reqwest::Method::PATCH
    );
    let mut builder = active_client.request(method, &target_url);
    let mut existing_cookie: Option<String> = None;
    for (name, value) in &in_headers {
        let key = name.as_str();
        if key.eq_ignore_ascii_case("cookie") {
            if let Ok(v) = value.to_str() {
                existing_cookie = Some(v.to_owned());
            }
            continue;
        }
        if key.eq_ignore_ascii_case("origin") {
            if let Some(origin) = upstream_origin(&state.upstream.url) {
                builder = builder.header("Origin", origin);
            }
            continue;
        }
        if let Ok(v) = value.to_str() {
            builder = builder.header(key, v);
        }
    }
    if let Some(cookie) = &state.cookie_header {
        let merged = match existing_cookie {
            Some(prev) if !prev.is_empty() => format!("{cookie}; {prev}"),
            _ => cookie.as_str().to_owned(),
        };
        builder = builder.header("Cookie", merged);
    } else if let Some(prev) = existing_cookie {
        builder = builder.header("Cookie", prev);
    }
    for (k, v) in &state.upstream.headers {
        if !k.is_empty() && !v.is_empty() {
            builder = builder.header(k.as_str(), v.as_str());
        }
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    } else if requires_zero_content_length {
        builder = builder
            .header(header::CONTENT_LENGTH, "0")
            .body(Vec::<u8>::new());
    }

    let resp = match builder.send().await {
        Ok(r) => r,
        Err(err) => {
            warn_upstream_bind_hint(&state, StatusCode::BAD_GATEWAY);
            let hint = forward_bind_hint(state.target_port);
            let msg = format!("upstream preview error: {err}\nhint: {hint}");
            return Ok(Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .header(FORWARD_HINT_HEADER, hint)
                .body(full_body(Bytes::from(msg)))
                .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))));
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let upgraded = upgrade && status == StatusCode::SWITCHING_PROTOCOLS;
    let is_gateway_unavailable =
        status == StatusCode::BAD_GATEWAY || status == StatusCode::SERVICE_UNAVAILABLE;
    let mut resp_headers = resp.headers().clone();
    strip_hop_by_hop(&mut resp_headers, upgraded);
    resp_headers.remove(header::CONTENT_LENGTH);
    resp_headers.remove("x-frame-options");
    resp_headers.remove("content-security-policy");
    let has_hint_header = resp_headers.contains_key(FORWARD_HINT_HEADER);
    let has_content_encoding = resp_headers.contains_key(header::CONTENT_ENCODING);
    let content_type = resp_headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let mut out = Response::builder().status(status);
    for (name, value) in &resp_headers {
        if let Ok(v) = value.to_str() {
            out = out.header(name.as_str(), v);
        }
    }
    let hint = if is_gateway_unavailable {
        warn_upstream_bind_hint(&state, status);
        let hint = forward_bind_hint(state.target_port);
        if !has_hint_header {
            out = out.header(FORWARD_HINT_HEADER, hint.as_str());
        }
        Some(hint)
    } else {
        None
    };
    if upgraded && let Some(client_upgrade) = client_upgrade {
        let _ = state.pool.send(Box::pin(async move {
            if let (Ok(client_io), Ok(mut upstream_io)) =
                tokio::join!(client_upgrade, resp.upgrade())
            {
                let mut client_io = TokioIo::new(client_io);
                let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
            }
        }));
        return Ok(out
            .body(full_body(Bytes::new()))
            .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))));
    }
    let rewrite_hint = hint.is_some()
        && !has_hint_header
        && !has_content_encoding
        && content_type
            .as_deref()
            .is_none_or(|ct| ct.to_ascii_lowercase().starts_with("text/plain"));
    let body = if rewrite_hint {
        let mut resp_bytes = resp.bytes().await.unwrap_or_default();
        if let Some(hint) = hint
            && let Ok(text) = std::str::from_utf8(&resp_bytes)
        {
            let mut body = text.to_owned();
            if !body.is_empty() && !body.ends_with('\n') {
                body.push('\n');
            }
            body.push_str("hint: ");
            body.push_str(&hint);
            body.push('\n');
            resp_bytes = Bytes::from(body);
        }
        full_body(resp_bytes)
    } else {
        let body: reqwest::Body = resp.into();
        body.map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })
            .boxed()
    };
    Ok(out
        .body(body)
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new()))))
}

impl PortForwarder for TcpForwarder {
    fn forward<'a>(
        &'a self,
        operation: OperationId,
        spec: ForwardSpec,
    ) -> EffectFuture<'a, Result<ForwardReport, EffectError>> {
        Box::pin(async move {
            let peer = if let Some(target) = spec.peer {
                let dialer = self.dialer.get().ok_or_else(|| EffectError {
                    code: Code::Failed,
                    reason: FORWARD_FAILED,
                    message: "peer forwarding requires an attached federation dialer".into(),
                    chain: Vec::new(),
                    retryable: false,
                })?;
                Some((dialer.clone(), target))
            } else {
                None
            };
            let bind_addr = format!("{}:{}", spec.listen_host, spec.listen_port);
            let listener = TcpListener::bind((spec.listen_host.as_str(), spec.listen_port))
                .await
                .map_err(|e| EffectError {
                    code: Code::Failed,
                    reason: FORWARD_FAILED,
                    message: format!("bind {bind_addr}: {e}"),
                    chain: Vec::new(),
                    retryable: false,
                })?;
            let bound_port = listener
                .local_addr()
                .map(|a| a.port())
                .unwrap_or(spec.listen_port);

            let (pool_tx, mut pool_rx) = mpsc::unbounded_channel::<BoxFuture<'static, ()>>();
            let http_state = if let (None, Some(mut upstream)) = (&peer, spec.upstream_http) {
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(Duration::from_secs(10))
                    .build()
                    .map_err(|e| EffectError {
                        code: Code::Failed,
                        reason: FORWARD_FAILED,
                        message: format!("build HTTPS forward client: {e}"),
                        chain: Vec::new(),
                        retryable: false,
                    })?;
                let upgrade_client = reqwest::Client::builder()
                    .http1_only()
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(Duration::from_secs(10))
                    .build()
                    .map_err(|e| EffectError {
                        code: Code::Failed,
                        reason: FORWARD_FAILED,
                        message: format!("build HTTPS upgrade client: {e}"),
                        chain: Vec::new(),
                        retryable: false,
                    })?;
                let cookie = match upstream.cookie_exchange_url.as_deref() {
                    Some(launch) if !launch.is_empty() => {
                        exchange_preview_cookie(&client, launch).await.map(Arc::new)
                    }
                    _ => None,
                };
                if cookie.is_some() {
                    upstream.url = strip_query_param(&upstream.url, "_generation");
                }
                Some(HttpForwardState {
                    client,
                    upgrade_client,
                    upstream: Arc::new(upstream),
                    target_port: spec.target_port,
                    warned_upstream: Arc::new(AtomicBool::new(false)),
                    cookie_header: cookie,
                    pool: pool_tx,
                })
            } else {
                drop(pool_tx);
                None
            };

            let _binding = if let Ok(addr) = listener.local_addr()
                && addr.ip().is_loopback()
                && let Ok(mut bindings) = self.bindings.lock()
            {
                bindings.insert(operation, (addr, http_state.is_none()));
                Some(Binding(self, operation))
            } else {
                None
            };

            let target_addr = target_addr(&spec.target_host, spec.target_port);
            let mut active: FuturesUnordered<BoxFuture<'static, ()>> = FuturesUnordered::new();
            let mut connections: u64 = 0;

            let sleep = spec.duration.map(|d| self.clock.sleep(d));
            tokio::pin!(sleep);

            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut inbound, _)) => {
                                if spec.simulator.as_ref().is_some_and(|s| !s.allows(spec.target_port)) {
                                    break;
                                }
                                connections = connections.saturating_add(1);
                                let peer = peer.clone();
                                let http = http_state.clone();
                                let target = target_addr.clone();
                                active.push(Box::pin(async move {
                                    if let Some((dialer, target)) = peer {
                                        if let Ok(mut tunnel) = dialer.open_peer_tunnel(&target).await {
                                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut tunnel).await;
                                        }
                                    } else if let Some(state) = http {
                                        let io = TokioIo::new(inbound);
                                        let service = service_fn(move |req| {
                                            proxy_http_request(req, state.clone())
                                        });
                                        let _ = http1::Builder::new()
                                            .serve_connection(io, service)
                                            .with_upgrades()
                                            .await;
                                    } else {
                                        match TcpStream::connect(&target).await {
                                            Ok(mut outbound) => {
                                                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                                            }
                                            Err(err) => {
                                                tracing::warn!(%target, %err, "tcp forward outbound connect failed");
                                            }
                                        }
                                    }
                                }));
                            }
                            Err(e) => {
                                return Err(EffectError {
                                    code: Code::Failed,
                                    reason: FORWARD_FAILED,
                                    message: format!("accept on {bind_addr}: {e}"),
                                    chain: Vec::new(),
                                    retryable: true,
                                });
                            }
                        }
                    }
                    Some(task) = pool_rx.recv() => {
                        active.push(task);
                    }
                    Some(()) = active.next(), if !active.is_empty() => {}
                    () = async {
                        if let Some(timer) = sleep.as_mut().as_pin_mut() {
                            timer.await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        break;
                    }
                }
            }

            Ok(ForwardReport {
                listen_host: spec.listen_host,
                listen_port: bound_port,
                target_host: spec.target_host,
                target_port: spec.target_port,
                connections,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[derive(Debug)]
    struct MockPeer(mpsc::UnboundedSender<tokio::io::DuplexStream>);

    impl PeerTunnelDialer for MockPeer {
        fn open_peer_tunnel<'a>(
            &'a self,
            peer: &'a PeerForwardTarget,
        ) -> EffectFuture<'a, Result<BoxStream, EffectError>> {
            Box::pin(async move {
                assert_eq!(peer.owner, "mac");
                assert_eq!(peer.machine, "apple/ios-sim");
                assert_eq!(peer.instance.as_deref(), Some("local"));
                assert_eq!(peer.port, 27183);
                let (client, server) = tokio::io::duplex(128);
                self.0.send(server).unwrap();
                Ok(Box::pin(client) as BoxStream)
            })
        }
    }

    #[test]
    fn target_addr_brackets_ipv6_literals() {
        assert_eq!(
            target_addr("2001:41d0:620:8b00:100::28", 8080),
            "[2001:41d0:620:8b00:100::28]:8080"
        );
        assert_eq!(target_addr("::1", 443), "[::1]:443");
        assert_eq!(target_addr("[::1]", 443), "[::1]:443");
        assert_eq!(target_addr("127.0.0.1", 5555), "127.0.0.1:5555");
        assert_eq!(target_addr("mac", 27183), "mac:27183");
    }

    #[tokio::test]
    async fn peer_forward_scopes_listener_and_bidirectional_tunnels_to_operation() {
        use sw_transport::ForwardBindings as _;
        let forwarder = TcpForwarder::new(Arc::new(sw_compute::SystemClock));
        let operation = "op_01J00000000000000000000003".parse().unwrap();
        let spec = ForwardSpec {
            listen_host: "127.0.0.1".into(),
            listen_port: 0,
            target_host: "mac".into(),
            target_port: 27183,
            duration: None,
            simulator: None,
            upstream_http: None,
            peer: Some(PeerForwardTarget {
                owner: "mac".into(),
                machine: "apple/ios-sim".into(),
                instance: Some("local".into()),
                port: 27183,
            }),
        };
        let err = forwarder
            .forward(operation, spec.clone())
            .await
            .unwrap_err();
        assert!(err.message.contains("federation"));
        assert!(forwarder.binding(operation).is_none());
        let (tx, mut rx) = mpsc::unbounded_channel();
        forwarder.attach_peer_dialer(Arc::new(MockPeer(tx)));
        let mut forward = forwarder.forward(operation, spec);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(forward.as_mut().poll(&mut context).is_pending());
        let (addr, raw_tcp) = forwarder.binding(operation).unwrap();
        assert!(raw_tcp && addr.ip().is_loopback() && addr.port() != 0);

        let exchange = async {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let mut peer = rx.recv().await.unwrap();
            client.write_all(b"SWEM").await.unwrap();
            let mut bytes = [0; 4];
            peer.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"SWEM");
            peer.write_all(b"back").await.unwrap();
            client.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"back");
            (client, peer)
        };
        let (mut client, mut peer) = tokio::select! {
            result = &mut forward => panic!("early exit: {result:?}"),
            pair = exchange => pair,
        };
        drop(forward);
        assert!(forwarder.binding(operation).is_none());
        // A test running beside this one may hold the freed port by now, so a connection that
        // opens is no failure; one that still reaches this forward's peer is.
        let late = TcpStream::connect(addr).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(late.is_err() || rx.try_recv().is_err());
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn ephemeral_forward_advertises_only_while_bound() {
        use sw_transport::ForwardBindings as _;
        let forwarder = TcpForwarder::new(Arc::new(sw_compute::SystemClock));
        let operation = "op_01J00000000000000000000002".parse().unwrap();
        let mut forward = forwarder.forward(
            operation,
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port: 0,
                target_host: "127.0.0.1".into(),
                target_port: 5555,
                duration: None,
                simulator: None,
                peer: None,
                upstream_http: None,
            },
        );
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(forward.as_mut().poll(&mut context).is_pending());
        let (addr, tcp) = forwarder.binding(operation).expect("live listener");
        assert!(tcp && addr.ip().is_loopback() && addr.port() != 0);
        drop(forward);
        assert!(forwarder.binding(operation).is_none());
    }

    #[tokio::test]
    async fn forwards_loopback_tcp_traffic_until_duration_expires() {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let echo = async move {
            let (mut s, _) = backend.accept().await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let forward = forwarder.forward(
            "op_01J00000000000000000000001".parse().unwrap(),
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port,
                target_host: "127.0.0.1".into(),
                target_port: backend_port,
                duration: Some(jiff::SignedDuration::from_millis(300)),
                simulator: None,
                peer: None,
                upstream_http: None,
            },
        );

        let client = async move {
            let mut stream = loop {
                match TcpStream::connect(("127.0.0.1", listen_port)).await {
                    Ok(s) => break s,
                    Err(_) => clock.sleep(jiff::SignedDuration::from_millis(10)).await,
                }
            };
            stream.write_all(b"hello").await.unwrap();
            let mut reply = [0u8; 5];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"hello");
        };

        let (report, (), ()) = tokio::join!(forward, echo, client);
        let report = report.expect("forward report");
        assert_eq!(report.listen_port, listen_port);
        assert_eq!(report.connections, 1);
    }

    #[tokio::test]
    async fn proxies_authenticated_http_upstream_without_leaking_headers_in_report() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let upstream_server = async move {
            let (stream, _) = upstream_listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let svc = service_fn(|req: Request<Incoming>| async move {
                let tok = req
                    .headers()
                    .get("e2b-traffic-access-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if tok != "secret-in-memory-tok" {
                    return Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::FORBIDDEN)
                            .body(Full::new(Bytes::from_static(b"forbidden")))
                            .unwrap(),
                    );
                }
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .header("X-Frame-Options", "DENY")
                    .body(Full::new(Bytes::from_static(b"E2B_AUTH_OK")))
                    .unwrap())
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let mut headers = BTreeMap::new();
        headers.insert(
            "e2b-traffic-access-token".to_owned(),
            "secret-in-memory-tok".to_owned(),
        );
        let upstream_url = format!("http://127.0.0.1:{upstream_port}");
        let forward = forwarder.forward(
            "op_01J00000000000000000000002".parse().unwrap(),
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port,
                target_host: upstream_url.clone(),
                target_port: 30000,
                duration: Some(jiff::SignedDuration::from_millis(500)),
                simulator: None,
                peer: None,
                upstream_http: Some(UpstreamHttp {
                    url: upstream_url,
                    headers,
                    cookie_exchange_url: None,
                }),
            },
        );

        let client = async move {
            let http = reqwest::Client::new();
            let resp = loop {
                match http
                    .get(format!("http://127.0.0.1:{listen_port}/"))
                    .send()
                    .await
                {
                    Ok(r) => break r,
                    Err(_) => clock.sleep(jiff::SignedDuration::from_millis(15)).await,
                }
            };
            assert_eq!(resp.status(), 200);
            assert!(resp.headers().get("x-frame-options").is_none());
            assert_eq!(resp.text().await.unwrap(), "E2B_AUTH_OK");
        };

        let (report, (), ()) = tokio::join!(forward, upstream_server, client);
        let report = report.expect("forward report");
        assert_eq!(report.connections, 1);
        assert!(!report.target_host.contains("secret-in-memory-tok"));
    }

    #[tokio::test]
    async fn proxies_authenticated_websocket_upgrade_and_gzip_verbatim() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let upstream_server = async move {
            // Connection 1: raw gzip pass-through check.
            {
                let (stream, _) = upstream_listener.accept().await.unwrap();
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("Content-Encoding", "gzip")
                            .body(Full::new(Bytes::from_static(&[0x1f, 0x8b, 0x08, 0x00])))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(io, svc)
                    .await;
            }
            // Connection 2: authenticated WebSocket upgrade + bidirectional echo.
            {
                let (mut stream, _) = upstream_listener.accept().await.unwrap();
                let mut req_buf = vec![0u8; 4096];
                let n = stream.read(&mut req_buf).await.unwrap();
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                assert!(req_text.to_ascii_lowercase().contains("upgrade: websocket"));
                assert!(
                    req_text
                        .to_ascii_lowercase()
                        .contains("e2b-traffic-access-token: ws-test-value")
                );
                let reply = concat!(
                    "HTTP/1.1 101 Switching Protocols\r\n",
                    "Upgrade: websocket\r\n",
                    "Connection: Upgrade\r\n",
                    "Sec-WebSocket-Accept: test-accept-value\r\n",
                    "\r\n"
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
                let mut ping = [0u8; 7];
                stream.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"HMR_SYN");
                stream.write_all(b"HMR_ACK").await.unwrap();
            }
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let mut headers = BTreeMap::new();
        headers.insert(
            "e2b-traffic-access-token".to_owned(),
            "ws-test-value".to_owned(),
        );
        let upstream_url = format!("http://127.0.0.1:{upstream_port}");
        let forward = forwarder.forward(
            "op_01J00000000000000000000003".parse().unwrap(),
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port,
                target_host: upstream_url.clone(),
                target_port: 5173,
                duration: Some(jiff::SignedDuration::from_millis(800)),
                simulator: None,
                peer: None,
                upstream_http: Some(UpstreamHttp {
                    url: upstream_url,
                    headers,
                    cookie_exchange_url: None,
                }),
            },
        );

        let client = async move {
            // 1. Gzip pass-through preserves Content-Encoding and raw compressed bytes.
            {
                let http = reqwest::Client::new();
                let resp = loop {
                    match http
                        .get(format!("http://127.0.0.1:{listen_port}/app.js"))
                        .header("Connection", "close")
                        .send()
                        .await
                    {
                        Ok(r) => break r,
                        Err(_) => clock.sleep(jiff::SignedDuration::from_millis(15)).await,
                    }
                };
                assert_eq!(resp.status(), 200);
                assert_eq!(
                    resp.headers()
                        .get("content-encoding")
                        .and_then(|v| v.to_str().ok()),
                    Some("gzip")
                );
                assert_eq!(
                    resp.bytes().await.unwrap().as_ref(),
                    &[0x1f, 0x8b, 0x08, 0x00]
                );
            }

            // 2. WebSocket upgrade tunnels bidirectionally after 101 Switching Protocols.
            let mut ws = TcpStream::connect(("127.0.0.1", listen_port))
                .await
                .unwrap();
            let handshake = format!(
                "GET /hmr HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            ws.write_all(handshake.as_bytes()).await.unwrap();
            let mut hdr_buf = Vec::new();
            let mut byte = [0u8; 1];
            while !hdr_buf.ends_with(b"\r\n\r\n") {
                ws.read_exact(&mut byte).await.unwrap();
                hdr_buf.push(byte[0]);
            }
            let hdr_str = String::from_utf8_lossy(&hdr_buf);
            assert!(hdr_str.starts_with("HTTP/1.1 101"));
            ws.write_all(b"HMR_SYN").await.unwrap();
            let mut pong = [0u8; 7];
            ws.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong, b"HMR_ACK");
        };

        let (report, (), ()) = tokio::join!(forward, upstream_server, client);
        let report = report.expect("forward report");
        assert_eq!(report.connections, 2);
        assert!(!report.target_host.contains("ws-test-value"));
    }

    #[tokio::test]
    async fn cookie_exchange_strips_generation_query_to_avoid_boat_redirect_loop() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let upstream_server = async move {
            for _ in 0..2 {
                let (stream, _) = upstream_listener.accept().await.unwrap();
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let query = req.uri().query().unwrap_or("");
                    if query.contains("_token=secret") {
                        return Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::FOUND)
                                .header("Location", "/")
                                .header("Set-Cookie", "_port_auth=MQ.test; Path=/; HttpOnly")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        );
                    }
                    if query.contains("_generation=") {
                        return Ok(Response::builder()
                            .status(StatusCode::FOUND)
                            .header("Location", "/")
                            .body(Full::new(Bytes::new()))
                            .unwrap());
                    }
                    let cookie = req
                        .headers()
                        .get("cookie")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if req.uri().path() == "/" && cookie.contains("_port_auth=MQ.test") {
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"boat-forward-ok")))
                            .unwrap());
                    }
                    Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Full::new(Bytes::new()))
                        .unwrap())
                });
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(io, svc)
                    .await;
            }
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let base = format!("http://127.0.0.1:{upstream_port}");
        let forward = forwarder.forward(
            "op_01J00000000000000000000009".parse().unwrap(),
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port,
                target_host: base.clone(),
                target_port: 30000,
                duration: Some(jiff::SignedDuration::from_millis(500)),
                simulator: None,
                peer: None,
                upstream_http: Some(UpstreamHttp {
                    url: format!("{base}?_generation=1"),
                    headers: BTreeMap::new(),
                    cookie_exchange_url: Some(format!("{base}/?_token=secret&_generation=1")),
                }),
            },
        );

        let client = async move {
            let http = reqwest::Client::new();
            let resp = {
                let mut last_err = None;
                let mut connected = None;
                for attempt in 0..30 {
                    match http
                        .get(format!("http://127.0.0.1:{listen_port}/?_generation=2"))
                        .send()
                        .await
                    {
                        Ok(r) => {
                            connected = Some(r);
                            break;
                        }
                        Err(err) => {
                            last_err = Some(err);
                            if attempt + 1 < 30 {
                                clock.sleep(jiff::SignedDuration::from_millis(20)).await;
                            }
                        }
                    }
                }
                connected.unwrap_or_else(|| {
                    panic!("client did not connect to forward listener: {last_err:?}")
                })
            };
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.text().await.unwrap(), "boat-forward-ok");
        };

        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): bounds live loopback forward test
        let (report, (), ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(forward, upstream_server, client)
        })
        .await
        .expect("cookie exchange forward test timed out");
        let report = report.expect("forward report");
        assert_eq!(report.connections, 1);
    }

    #[test]
    fn strip_query_param_matches_percent_encoded_keys() {
        assert_eq!(
            strip_query_param(
                "http://127.0.0.1:30000/?%5Fgeneration=1&foo=bar",
                "_generation"
            ),
            "http://127.0.0.1:30000/?foo=bar"
        );
        assert_eq!(
            strip_query_param("http://127.0.0.1:30000/?%5Fgeneration=1", "_generation"),
            "http://127.0.0.1:30000/"
        );
        assert_eq!(
            strip_query_param(
                "http://127.0.0.1:30000/?_generation=2&foo=bar",
                "_generation"
            ),
            "http://127.0.0.1:30000/?foo=bar"
        );
    }

    #[test]
    fn build_target_url_preserves_subpaths_base_prefix_and_merges_queries() {
        let uri = |s: &str| s.parse::<hyper::Uri>().unwrap();
        assert_eq!(
            build_target_url("http://127.0.0.1:30000?_generation=1", &uri("/api/health")),
            "http://127.0.0.1:30000/api/health?_generation=1"
        );
        assert_eq!(
            build_target_url(
                "http://127.0.0.1:30000/base/?_generation=1",
                &uri("/echo?foo=bar")
            ),
            "http://127.0.0.1:30000/base/echo?_generation=1&foo=bar"
        );
        assert_eq!(
            build_target_url(
                "http://127.0.0.1:30000/base?_generation=1",
                &uri("/echo?_generation=2&foo=bar")
            ),
            "http://127.0.0.1:30000/base/echo?_generation=1&foo=bar"
        );
        assert_eq!(
            build_target_url(
                "http://127.0.0.1:30000?_generation=1",
                &uri("/a%20b/c?x=1&x=2")
            ),
            "http://127.0.0.1:30000/a%20b/c?_generation=1&x=1&x=2"
        );
        assert_eq!(
            build_target_url("http://127.0.0.1:30000/base/", &uri("/")),
            "http://127.0.0.1:30000/base/"
        );
    }

    #[tokio::test]
    async fn forwards_http_subpaths_queries_and_websocket_with_upstream_query_params() {
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());

        // Case 1: upstream with query only (`?_generation=1`) + incoming `GET /api/health`.
        {
            let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream_listener.local_addr().unwrap().port();
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_port = probe.local_addr().unwrap().port();
            drop(probe);

            let upstream_server = async move {
                let (stream, _) = upstream_listener.accept().await.unwrap();
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = format!(
                        "path={} query={}",
                        req.uri().path(),
                        req.uri().query().unwrap_or("")
                    );
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            };

            let upstream_url = format!("http://127.0.0.1:{upstream_port}?_generation=1");
            let forward = forwarder.forward(
                "op_01J00000000000000000000004".parse().unwrap(),
                ForwardSpec {
                    listen_host: "127.0.0.1".into(),
                    listen_port,
                    target_host: upstream_url.clone(),
                    target_port: 30000,
                    duration: Some(jiff::SignedDuration::from_millis(500)),
                    simulator: None,
                    peer: None,
                    upstream_http: Some(UpstreamHttp {
                        url: upstream_url,
                        headers: BTreeMap::new(),
                        cookie_exchange_url: None,
                    }),
                },
            );

            let client_clock = clock.clone();
            let client = async move {
                let http = reqwest::Client::new();
                let resp = loop {
                    match http
                        .get(format!("http://127.0.0.1:{listen_port}/api/health"))
                        .send()
                        .await
                    {
                        Ok(r) => break r,
                        Err(_) => {
                            client_clock
                                .sleep(jiff::SignedDuration::from_millis(15))
                                .await
                        }
                    }
                };
                assert_eq!(resp.status(), 200);
                assert_eq!(
                    resp.text().await.unwrap(),
                    "path=/api/health query=_generation=1"
                );
            };

            let (report, (), ()) = tokio::join!(forward, upstream_server, client);
            assert_eq!(report.expect("forward report").connections, 1);
        }

        // Case 2: upstream with base path + query (`/base/?_generation=1`) + HTTP `/echo?foo=bar`
        // and WebSocket upgrade `/ws?token=abc`.
        {
            let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream_listener.local_addr().unwrap().port();
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_port = probe.local_addr().unwrap().port();
            drop(probe);

            let upstream_server = async move {
                // Connection 1: HTTP GET /echo?foo=bar
                {
                    let (stream, _) = upstream_listener.accept().await.unwrap();
                    let io = TokioIo::new(stream);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let body = format!(
                            "path={} query={}",
                            req.uri().path(),
                            req.uri().query().unwrap_or("")
                        );
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    });
                    let _ = http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(io, svc)
                        .await;
                }
                // Connection 2: WebSocket GET /ws?token=abc
                {
                    let (mut stream, _) = upstream_listener.accept().await.unwrap();
                    let mut req_buf = vec![0u8; 4096];
                    let n = stream.read(&mut req_buf).await.unwrap();
                    let req_text = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req_text.lines().next().unwrap_or("");
                    assert_eq!(
                        first_line, "GET /base/ws?_generation=1&token=abc HTTP/1.1",
                        "unexpected websocket upstream request line: {first_line}"
                    );
                    let reply = concat!(
                        "HTTP/1.1 101 Switching Protocols\r\n",
                        "Upgrade: websocket\r\n",
                        "Connection: Upgrade\r\n",
                        "Sec-WebSocket-Accept: test-accept-value\r\n",
                        "\r\n"
                    );
                    stream.write_all(reply.as_bytes()).await.unwrap();
                    let mut ping = [0u8; 4];
                    stream.read_exact(&mut ping).await.unwrap();
                    assert_eq!(&ping, b"PING");
                    stream.write_all(b"PONG").await.unwrap();
                }
            };

            let upstream_url = format!("http://127.0.0.1:{upstream_port}/base/?_generation=1");
            let forward = forwarder.forward(
                "op_01J00000000000000000000005".parse().unwrap(),
                ForwardSpec {
                    listen_host: "127.0.0.1".into(),
                    listen_port,
                    target_host: upstream_url.clone(),
                    target_port: 30000,
                    duration: Some(jiff::SignedDuration::from_millis(800)),
                    simulator: None,
                    peer: None,
                    upstream_http: Some(UpstreamHttp {
                        url: upstream_url,
                        headers: BTreeMap::new(),
                        cookie_exchange_url: None,
                    }),
                },
            );

            let client_clock = clock.clone();
            let client = async move {
                let http = reqwest::Client::new();
                let resp = loop {
                    match http
                        .get(format!("http://127.0.0.1:{listen_port}/echo?foo=bar"))
                        .header("Connection", "close")
                        .send()
                        .await
                    {
                        Ok(r) => break r,
                        Err(_) => {
                            client_clock
                                .sleep(jiff::SignedDuration::from_millis(15))
                                .await
                        }
                    }
                };
                assert_eq!(resp.status(), 200);
                assert_eq!(
                    resp.text().await.unwrap(),
                    "path=/base/echo query=_generation=1&foo=bar"
                );

                let mut ws = TcpStream::connect(("127.0.0.1", listen_port))
                    .await
                    .unwrap();
                let handshake = format!(
                    "GET /ws?token=abc HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                );
                ws.write_all(handshake.as_bytes()).await.unwrap();
                let mut hdr_buf = Vec::new();
                let mut byte = [0u8; 1];
                while !hdr_buf.ends_with(b"\r\n\r\n") {
                    ws.read_exact(&mut byte).await.unwrap();
                    hdr_buf.push(byte[0]);
                }
                assert!(String::from_utf8_lossy(&hdr_buf).starts_with("HTTP/1.1 101"));
                ws.write_all(b"PING").await.unwrap();
                let mut pong = [0u8; 4];
                ws.read_exact(&mut pong).await.unwrap();
                assert_eq!(&pong, b"PONG");
            };

            let (report, (), ()) = tokio::join!(forward, upstream_server, client);
            assert_eq!(report.expect("forward report").connections, 2);
        }
    }

    #[tokio::test]
    async fn forwards_empty_post_with_zero_content_length() {
        use sw_transport::ForwardBindings as _;
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();

        let upstream_server = async move {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut byte = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                req_buf.push(byte[0]);
            }
            let req_text = String::from_utf8_lossy(&req_buf).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            req_text
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let operation = "op_01J00000000000000000000006".parse().unwrap();
        let upstream_url = format!("http://127.0.0.1:{upstream_port}");
        let mut forward = forwarder.forward(
            operation,
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port: 0,
                target_host: upstream_url.clone(),
                target_port: 30000,
                duration: Some(jiff::SignedDuration::from_millis(500)),
                simulator: None,
                peer: None,
                upstream_http: Some(UpstreamHttp {
                    url: upstream_url,
                    headers: BTreeMap::new(),
                    cookie_exchange_url: None,
                }),
            },
        );
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(forward.as_mut().poll(&mut context).is_pending());
        let (addr, _) = forwarder.binding(operation).expect("live listener");
        let listen_port = addr.port();

        let client_clock = clock.clone();
        let client = async move {
            let http = reqwest::Client::new();
            let mut resp = None;
            for _ in 0..100 {
                match http
                    .post(format!("http://127.0.0.1:{listen_port}/submit"))
                    .body(Vec::<u8>::new())
                    .send()
                    .await
                {
                    Ok(r) => {
                        resp = Some(r);
                        break;
                    }
                    Err(_) => {
                        client_clock
                            .sleep(jiff::SignedDuration::from_millis(15))
                            .await
                    }
                }
            }
            let resp = resp.expect("forward did not accept the client");
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.text().await.unwrap(), "ok");
        };

        // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): the forward, upstream and client finish
        let (report, req_text, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(forward, upstream_server, client)
        })
        .await
        .expect("empty POST forwarding timed out");
        assert_eq!(report.expect("forward report").connections, 1);
        let mut lines = req_text.split("\r\n");
        assert_eq!(lines.next(), Some("POST /submit HTTP/1.1"));
        assert!(
            lines.any(|line| {
                let lower = line.to_ascii_lowercase();
                lower.starts_with("content-length:") && lower.trim() == "content-length: 0"
            }),
            "upstream did not receive Content-Length: 0; request was:\n{req_text}"
        );
    }

    #[tokio::test]
    async fn emits_bind_hint_header_and_safe_body_on_upstream_502_503_and_connect_error() {
        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let expected_hint = "Ensure the guest service listens on 0.0.0.0:30000 (not 127.0.0.1)";

        // 1. Upstream returns 502 plain text and 503 JSON.
        {
            let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let upstream_port = upstream_listener.local_addr().unwrap().port();
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_port = probe.local_addr().unwrap().port();
            drop(probe);

            let upstream_server = async move {
                for _ in 0..3 {
                    let (stream, _) = upstream_listener.accept().await.unwrap();
                    let io = TokioIo::new(stream);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        if req.uri().path() == "/plain-502" {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::BAD_GATEWAY)
                                    .header("Content-Type", "text/plain")
                                    .body(Full::new(Bytes::from_static(b"upstream bad gateway")))
                                    .unwrap(),
                            )
                        } else if req.uri().path() == "/chained-502" {
                            Ok(Response::builder()
                                .status(StatusCode::BAD_GATEWAY)
                                .header("Content-Type", "text/plain")
                                .header(FORWARD_HINT_HEADER, expected_hint)
                                .body(Full::new(Bytes::from(format!(
                                    "upstream bad gateway\nhint: {expected_hint}\n"
                                ))))
                                .unwrap())
                        } else {
                            Ok(Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header("Content-Type", "application/json")
                                .body(Full::new(Bytes::from_static(
                                    b"{\"error\":\"unavailable\"}",
                                )))
                                .unwrap())
                        }
                    });
                    let _ = http1::Builder::new()
                        .keep_alive(false)
                        .serve_connection(io, svc)
                        .await;
                }
            };

            let upstream_url = format!("http://127.0.0.1:{upstream_port}");
            let forward = forwarder.forward(
                "op_01J00000000000000000000006".parse().unwrap(),
                ForwardSpec {
                    listen_host: "127.0.0.1".into(),
                    listen_port,
                    target_host: upstream_url.clone(),
                    target_port: 30000,
                    duration: Some(jiff::SignedDuration::from_millis(800)),
                    simulator: None,
                    peer: None,
                    upstream_http: Some(UpstreamHttp {
                        url: upstream_url,
                        headers: BTreeMap::new(),
                        cookie_exchange_url: None,
                    }),
                },
            );

            let client_clock = clock.clone();
            let client = async move {
                let http = reqwest::Client::new();
                let resp_502 = loop {
                    match http
                        .get(format!("http://127.0.0.1:{listen_port}/plain-502"))
                        .header("Connection", "close")
                        .send()
                        .await
                    {
                        Ok(r) => break r,
                        Err(_) => {
                            client_clock
                                .sleep(jiff::SignedDuration::from_millis(15))
                                .await
                        }
                    }
                };
                assert_eq!(resp_502.status(), 502);
                assert_eq!(
                    resp_502
                        .headers()
                        .get(FORWARD_HINT_HEADER)
                        .and_then(|v| v.to_str().ok()),
                    Some(expected_hint)
                );
                let body_502 = resp_502.text().await.unwrap();
                assert!(body_502.contains("upstream bad gateway"), "{body_502}");
                assert!(body_502.contains(expected_hint), "{body_502}");

                let resp_503 = http
                    .get(format!("http://127.0.0.1:{listen_port}/json-503"))
                    .header("Connection", "close")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp_503.status(), 503);
                assert_eq!(
                    resp_503
                        .headers()
                        .get(FORWARD_HINT_HEADER)
                        .and_then(|v| v.to_str().ok()),
                    Some(expected_hint)
                );
                assert_eq!(
                    resp_503.text().await.unwrap(),
                    "{\"error\":\"unavailable\"}",
                    "structured JSON body must not be corrupted"
                );

                let resp_chained = http
                    .get(format!("http://127.0.0.1:{listen_port}/chained-502"))
                    .header("Connection", "close")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp_chained.status(), 502);
                assert_eq!(
                    resp_chained
                        .headers()
                        .get_all(FORWARD_HINT_HEADER)
                        .iter()
                        .count(),
                    1,
                    "chained forwarder must not duplicate hint header"
                );
                let chained_body = resp_chained.text().await.unwrap();
                assert_eq!(
                    chained_body.matches("hint: ").count(),
                    1,
                    "chained forwarder must not duplicate hint in plain-text body: {chained_body}"
                );
            };

            let (report, (), ()) = tokio::join!(forward, upstream_server, client);
            assert_eq!(report.expect("forward report").connections, 3);
        }

        // 2. Upstream connection failure emits 502 with header + body hint.
        {
            let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed_port = closed.local_addr().unwrap().port();
            drop(closed);
            let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen_port = probe.local_addr().unwrap().port();
            drop(probe);

            let upstream_url = format!("http://127.0.0.1:{closed_port}");
            let forward = forwarder.forward(
                "op_01J00000000000000000000007".parse().unwrap(),
                ForwardSpec {
                    listen_host: "127.0.0.1".into(),
                    listen_port,
                    target_host: upstream_url.clone(),
                    target_port: 30000,
                    duration: Some(jiff::SignedDuration::from_millis(600)),
                    simulator: None,
                    peer: None,
                    upstream_http: Some(UpstreamHttp {
                        url: upstream_url,
                        headers: BTreeMap::new(),
                        cookie_exchange_url: None,
                    }),
                },
            );

            let client_clock = clock.clone();
            let client = async move {
                let http = reqwest::Client::new();
                let resp = loop {
                    match http
                        .get(format!("http://127.0.0.1:{listen_port}/"))
                        .send()
                        .await
                    {
                        Ok(r) => break r,
                        Err(_) => {
                            client_clock
                                .sleep(jiff::SignedDuration::from_millis(15))
                                .await
                        }
                    }
                };
                assert_eq!(resp.status(), 502);
                assert_eq!(
                    resp.headers()
                        .get(FORWARD_HINT_HEADER)
                        .and_then(|v| v.to_str().ok()),
                    Some(expected_hint)
                );
                let body = resp.text().await.unwrap();
                assert!(body.contains("upstream preview error:"), "{body}");
                assert!(body.contains(expected_hint), "{body}");
            };

            let (report, ()) = tokio::join!(forward, client);
            assert_eq!(report.expect("forward report").connections, 1);
        }
    }

    #[tokio::test]
    async fn streams_upstream_response_body_without_buffering() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream_server = async move {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut byte = [0u8; 1];
            while !req_buf.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                req_buf.push(byte[0]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                .await
                .unwrap();
            stream.write_all(b"5\r\nfirst\r\n").await.unwrap();
            stream.flush().await.unwrap();
            // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): the client releases the second upstream chunk
            let _ = tokio::time::timeout(Duration::from_secs(5), release_rx)
                .await
                .expect("upstream release timed out");
            stream.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await.unwrap();
            stream.flush().await.unwrap();
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let upstream_url = format!("http://127.0.0.1:{upstream_port}");
        let forward = forwarder.forward(
            "op_01J00000000000000000000008".parse().unwrap(),
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port,
                target_host: upstream_url.clone(),
                target_port: 30000,
                duration: Some(jiff::SignedDuration::from_millis(800)),
                simulator: None,
                peer: None,
                upstream_http: Some(UpstreamHttp {
                    url: upstream_url,
                    headers: BTreeMap::new(),
                    cookie_exchange_url: None,
                }),
            },
        );

        let client_clock = clock.clone();
        let client = async move {
            let http = reqwest::Client::new();
            let mut resp = loop {
                match http
                    .get(format!("http://127.0.0.1:{listen_port}/stream"))
                    .header("Connection", "close")
                    .send()
                    .await
                {
                    Ok(r) => break r,
                    Err(_) => {
                        client_clock
                            .sleep(jiff::SignedDuration::from_millis(15))
                            .await
                    }
                }
            };
            assert_eq!(resp.status(), 200);
            // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): the first upstream chunk arrives
            let first = tokio::time::timeout(Duration::from_secs(2), resp.chunk())
                .await
                .expect("first chunk timed out")
                .unwrap()
                .unwrap();
            assert_eq!(first.as_ref(), b"first");
            release_tx.send(()).unwrap();
            let mut rest = Vec::new();
            while let Some(chunk) = resp.chunk().await.unwrap() {
                rest.extend_from_slice(&chunk);
            }
            assert_eq!(rest, b"second");
        };

        let (report, (), ()) = tokio::join!(forward, upstream_server, client);
        assert_eq!(report.expect("forward report").connections, 1);
    }

    #[tokio::test]
    async fn strips_hop_by_hop_headers_in_both_directions() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let expected_host = format!("127.0.0.1:{upstream_port}");
        let upstream_server = async move {
            let (stream, _) = upstream_listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: Request<Incoming>| {
                let expected_host = expected_host.clone();
                async move {
                    assert!(req.headers().get("x-remove-me").is_none());
                    assert!(req.headers().get("proxy-authorization").is_none());
                    assert!(req.headers().get("keep-alive").is_none());
                    assert_eq!(
                        req.headers()
                            .get(header::HOST)
                            .and_then(|v| v.to_str().ok()),
                        Some(expected_host.as_str())
                    );
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("Connection", "x-response-hop")
                            .header("x-response-hop", "secret")
                            .header("Keep-Alive", "timeout=5")
                            .header("Proxy-Authenticate", "Basic")
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    )
                }
            });
            let _ = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(io, svc)
                .await;
        };

        let clock: Arc<dyn Clock> = Arc::new(sw_compute::SystemClock);
        let forwarder = TcpForwarder::new(clock.clone());
        let upstream_url = format!("http://127.0.0.1:{upstream_port}");
        let forward = forwarder.forward(
            "op_01J00000000000000000000009".parse().unwrap(),
            ForwardSpec {
                listen_host: "127.0.0.1".into(),
                listen_port,
                target_host: upstream_url.clone(),
                target_port: 30000,
                duration: Some(jiff::SignedDuration::from_millis(600)),
                simulator: None,
                peer: None,
                upstream_http: Some(UpstreamHttp {
                    url: upstream_url,
                    headers: BTreeMap::new(),
                    cookie_exchange_url: None,
                }),
            },
        );

        let client_clock = clock.clone();
        let client = async move {
            let mut stream = loop {
                match TcpStream::connect(("127.0.0.1", listen_port)).await {
                    Ok(s) => break s,
                    Err(_) => {
                        client_clock
                            .sleep(jiff::SignedDuration::from_millis(15))
                            .await
                    }
                }
            };
            let request = format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{listen_port}\r\nConnection: x-remove-me, keep-alive\r\nx-remove-me: secret\r\nProxy-Authorization: Basic secret\r\nKeep-Alive: timeout=5\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let mut byte = [0u8; 1];
            while !response.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                response.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&response).to_ascii_lowercase();
            assert!(head.starts_with("http/1.1 200"), "{head}");
            assert!(
                !head.lines().any(|line| line.starts_with("x-response-hop:")),
                "{head}"
            );
            assert!(
                !head.lines().any(|line| line.starts_with("keep-alive:")),
                "{head}"
            );
            assert!(
                !head
                    .lines()
                    .any(|line| line.starts_with("proxy-authenticate:")),
                "{head}"
            );
        };

        let (report, (), ()) = tokio::join!(forward, upstream_server, client);
        assert_eq!(report.expect("forward report").connections, 1);
    }

    #[tokio::test]
    async fn a_request_body_over_the_forward_cap_is_refused_with_413() {
        // The production cap is 64 MiB, so the limit is injected here to keep the test fast
        // and allocation-free while exercising the same `Limited` branch.
        let limit = 16;
        let over = Bytes::from_static(b"0123456789abcdefX");
        let response = collect_limited_body(Full::new(over), limit)
            .await
            .expect_err("a body over the cap must be refused");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"request body too large");

        let at_cap = Bytes::from_static(b"0123456789abcdef");
        assert_eq!(
            collect_limited_body(Full::new(at_cap.clone()), limit)
                .await
                .unwrap(),
            at_cap,
            "a body exactly at the cap must pass through unchanged"
        );
    }
}
