//! Host-side loopback TCP and authenticated HTTPS port forwarder backing
//! `machine.forward.v1` (Phase P4 of `provisioning-on-verbs.md` and multi-provider previews).
//!
//! Uses `FuturesUnordered` + `tokio::select!` with zero detached tasks so cancelling the
//! Operation immediately drops the listener and every active connection. For remote compute
//! providers supplying [`UpstreamHttp`], authentication headers and session cookies live
//! strictly in daemon memory and are never persisted to receipts or the Operation journal.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderMap};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sw_compute::Clock;
use sw_family_machines::{ForwardReport, ForwardSpec, PortForwarder, UpstreamHttp};
use sw_kernel::{Code, EffectError, EffectFuture, OperationId, Reason};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const FORWARD_FAILED: Reason = Reason::new("SW_FORWARD_FAILED");

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Real TCP + remote HTTPS port forwarder bound in `forged`.
#[derive(Debug, Clone)]
pub struct TcpForwarder {
    clock: Arc<dyn Clock>,
}

impl TcpForwarder {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock }
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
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
    cookie_header: Option<Arc<String>>,
    pool: mpsc::UnboundedSender<BoxFuture<'static, ()>>,
}

async fn proxy_http_request(
    mut req: Request<Incoming>,
    state: HttpForwardState,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_url = format!(
        "{}{}",
        state.upstream.url.trim_end_matches('/'),
        path_and_query
    );
    let method = match reqwest::Method::from_bytes(req.method().as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from_static(b"invalid HTTP method")))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
        }
    };
    let upgrade = is_upgrade_request(req.headers());
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    let in_headers = req.headers().clone();
    let body_bytes = if upgrade {
        Bytes::new()
    } else {
        match req.into_body().collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(_) => Bytes::new(),
        }
    };

    let active_client = if upgrade {
        &state.upgrade_client
    } else {
        &state.client
    };
    let mut builder = active_client.request(method, &target_url);
    let mut existing_cookie: Option<String> = None;
    for (name, value) in &in_headers {
        let key = name.as_str();
        if upgrade
            && (key.eq_ignore_ascii_case("connection") || key.eq_ignore_ascii_case("upgrade"))
        {
            if let Ok(v) = value.to_str() {
                builder = builder.header(key, v);
            }
            continue;
        }
        if is_hop_by_hop(key) {
            continue;
        }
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
    }

    let resp = match builder.send().await {
        Ok(r) => r,
        Err(err) => {
            let msg = format!("upstream preview error: {err}");
            return Ok(Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Full::new(Bytes::from(msg)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut out = Response::builder().status(status);
    let upgraded = upgrade && status == StatusCode::SWITCHING_PROTOCOLS;
    for (name, value) in resp.headers() {
        let key = name.as_str();
        if upgraded
            && (key.eq_ignore_ascii_case("connection") || key.eq_ignore_ascii_case("upgrade"))
        {
            if let Ok(v) = value.to_str() {
                out = out.header(key, v);
            }
            continue;
        }
        if is_hop_by_hop(key)
            || key.eq_ignore_ascii_case("x-frame-options")
            || key.eq_ignore_ascii_case("content-security-policy")
        {
            continue;
        }
        if let Ok(v) = value.to_str() {
            out = out.header(key, v);
        }
    }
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
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
    }
    let resp_bytes = resp.bytes().await.unwrap_or_default();
    Ok(out
        .body(Full::new(resp_bytes))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

impl PortForwarder for TcpForwarder {
    fn forward<'a>(
        &'a self,
        _operation: OperationId,
        spec: ForwardSpec,
    ) -> EffectFuture<'a, Result<ForwardReport, EffectError>> {
        Box::pin(async move {
            let bind_addr = format!("{}:{}", spec.listen_host, spec.listen_port);
            let listener = TcpListener::bind(&bind_addr)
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
            let http_state = if let Some(upstream) = spec.upstream_http {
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
                Some(HttpForwardState {
                    client,
                    upgrade_client,
                    upstream: Arc::new(upstream),
                    cookie_header: cookie,
                    pool: pool_tx,
                })
            } else {
                drop(pool_tx);
                None
            };

            let target_addr = format!("{}:{}", spec.target_host, spec.target_port);
            let mut active: FuturesUnordered<BoxFuture<'static, ()>> = FuturesUnordered::new();
            let mut connections: u64 = 0;

            let sleep = spec.duration.map(|d| self.clock.sleep(d));
            tokio::pin!(sleep);

            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut inbound, _)) => {
                                connections = connections.saturating_add(1);
                                let http = http_state.clone();
                                let target = target_addr.clone();
                                active.push(Box::pin(async move {
                                    if let Some(state) = http {
                                        let io = TokioIo::new(inbound);
                                        let service = service_fn(move |req| {
                                            proxy_http_request(req, state.clone())
                                        });
                                        let _ = http1::Builder::new()
                                            .serve_connection(io, service)
                                            .with_upgrades()
                                            .await;
                                    } else if let Ok(mut outbound) = TcpStream::connect(&target).await {
                                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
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
}
