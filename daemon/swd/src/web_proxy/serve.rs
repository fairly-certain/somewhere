//! The proxy's listeners and requests (machine-web-proxy-plan.md, contract items 6 and 7).
//!
//! Every task the proxy runs, each listener's accept loop, each connection, each client
//! connection to a guest and each upgraded tunnel, is a future in one pool that the daemon's
//! lifetime polls. None is detached, so the daemon's stop drops them all.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use axum::body::Body;
use futures_util::StreamExt as _;
use futures_util::future::BoxFuture;
use futures_util::stream::FuturesUnordered;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};

use super::grant::{GRANT_HEADER_NAME, strip_grant_credentials};
use super::host::{
    ParsedHost, is_bare_localhost, origin_form, parse_direct_host, parse_mux_host,
    rewrite_location_from_localhost, rewrite_request_for_localhost, strip_broad_cookie_domains,
    strip_hop_by_hop, upgrading,
};
use super::ingress_runtime::PinResolution;
use super::persona_auth::strip_grant_query_from_uri;
use super::persona_auth::{apply_proxy_auth, strip_trusted_headers};
use super::proxy::{Change, MuxTarget, Refusal, WebProxy};
use super::routes::HostRewrite;
use super::upstream::{
    WAKE_PATH, forward_cloud_http, handle_wake_post, wake_interstitial_response, wants_html,
};

/// Whether a listener binds a direct guest port or the conflict-free loopback mux port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ListenerMode {
    Direct(u16),
    Mux(u16),
}

impl ListenerMode {
    fn log_port(self) -> u16 {
        match self {
            Self::Direct(p) | Self::Mux(p) => p,
        }
    }
}

/// Hands a future to the pool.
pub(crate) type Pool = mpsc::UnboundedSender<BoxFuture<'static, ()>>;

/// How long a guest may take to accept a connection.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a browser may take to send a request's head, and how long a guest may take to
/// return response headers before the proxy times out with `502 Bad Gateway`.
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Polls every future handed to `inbox` until the inbox closes and the last one ends.
pub(crate) async fn run_pool(mut inbox: mpsc::UnboundedReceiver<BoxFuture<'static, ()>>) {
    let mut tasks = FuturesUnordered::new();
    let mut open = true;
    loop {
        tokio::select! {
            next = inbox.recv(), if open => match next {
                Some(task) => tasks.push(task),
                None => open = false,
            },
            Some(()) = tasks.next(), if !tasks.is_empty() => {}
            else => return,
        }
    }
}

/// Accepts connections on `listener` in `mode` until `close` fires or its sender is dropped.
pub(crate) async fn accept(
    proxy: Arc<WebProxy>,
    listener: TcpListener,
    mode: ListenerMode,
    pool: Pool,
    mut close: oneshot::Receiver<()>,
) {
    let port = mode.log_port();
    loop {
        tokio::select! {
            _ = &mut close => return,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let task = connection(proxy.clone(), mode, stream, peer, pool.clone());
                    if pool.send(Box::pin(task)).is_err() {
                        return;
                    }
                }
                Err(error) => tracing::warn!(port, %error, "web-proxy.accept"),
            },
        }
    }
}

/// Serves one browser connection, upgrades included.
async fn connection(
    proxy: Arc<WebProxy>,
    mode: ListenerMode,
    stream: TcpStream,
    peer: SocketAddr,
    pool: Pool,
) {
    let port = mode.log_port();
    let service = hyper::service::service_fn(move |request| {
        let proxy = proxy.clone();
        let pool = pool.clone();
        async move { Ok::<_, Infallible>(handle(&proxy, mode, peer, request, &pool).await) }
    });
    if let Err(error) = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await
    {
        tracing::debug!(port, %error, "web-proxy.connection");
    }
}

impl WebProxy {
    /// Serves the ports the reads bind, for as long as the future is polled. A proxy that is
    /// not serving waits forever and binds nothing.
    pub(crate) async fn serve(self: Arc<Self>) {
        let inbox = self
            .inbox
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut changes) = inbox.filter(|_| self.serving()) else {
            return std::future::pending().await;
        };
        let (pool, tasks) = mpsc::unbounded_channel();
        let mut closers: BTreeMap<u16, Vec<oneshot::Sender<()>>> = BTreeMap::new();
        let mut mux_closers: Vec<oneshot::Sender<()>> = Vec::new();
        let follow = async {
            self.recover_shares_on_start().await;
            while let Some(change) = changes.recv().await {
                match change {
                    Change::Open(port, listeners) => {
                        let mut closes = Vec::new();
                        for listener in listeners {
                            let (close, closed) = oneshot::channel();
                            closes.push(close);
                            let task = accept(
                                self.clone(),
                                listener,
                                ListenerMode::Direct(port),
                                pool.clone(),
                                closed,
                            );
                            let _ = pool.send(Box::pin(task));
                        }
                        closers.insert(port, closes);
                        tracing::info!(port, "web-proxy.open");
                    }
                    Change::Close(port) => {
                        closers.remove(&port);
                        tracing::info!(port, "web-proxy.close");
                    }
                    Change::OpenMux(port, listeners) => {
                        mux_closers.clear();
                        for listener in listeners {
                            let (close, closed) = oneshot::channel();
                            mux_closers.push(close);
                            let task = accept(
                                self.clone(),
                                listener,
                                ListenerMode::Mux(port),
                                pool.clone(),
                                closed,
                            );
                            let _ = pool.send(Box::pin(task));
                        }
                        tracing::info!(port, "web-proxy.open-mux");
                    }
                }
            }
        };
        tokio::join!(follow, run_pool(tasks));
        std::future::pending().await
    }

    /// Polls `until` and serves the proxy beside it, answering `until`'s output.
    pub async fn serve_while<F: std::future::Future>(self: &Arc<Self>, until: F) -> F::Output {
        tokio::pin!(until);
        tokio::select! {
            output = &mut until => output,
            () = self.clone().serve() => until.await,
        }
    }
}

/// A plain-text answer.
fn answer(status: StatusCode, text: impl Into<String>) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{}\n", text.into())));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Resolves a peer label when the parsed host names an enrolled Tailnet peer (either explicit
/// 3-label `<machine>.<peer>.<realm>.sw.localhost` or 2-label `<machine>.<peer>.sw.localhost`).
async fn resolve_peer_target(proxy: &WebProxy, parsed: &ParsedHost) -> Option<(String, String)> {
    let dialer = proxy.peer_dialer.get()?;
    if let Some(peer) = parsed.peer.as_deref() {
        return dialer.resolve_peer(peer).await;
    }
    if let Some(candidate) = parsed.realm.as_deref() {
        return dialer.resolve_peer(candidate).await;
    }
    None
}

/// Answers one request: refuses it, or forwards it to the local VM, enrolled Tailnet peer,
/// cloud sandbox upstream, or Wake-on-HTTP interstitial.
async fn handle(
    proxy: &WebProxy,
    mode: ListenerMode,
    peer: SocketAddr,
    mut request: Request<Incoming>,
    pool: &Pool,
) -> Response<Body> {
    // A client never supplies swd's own identity headers, whichever upstream answers: the local
    // machine, a peer tunnel or a cloud sandbox. The presented grant token goes with them and
    // comes back below for the local grant intercept alone.
    let presented_grant = request.headers().get(GRANT_HEADER_NAME).cloned();
    strip_trusted_headers(request.headers_mut());
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| request.uri().authority().map(|a| a.to_string()))
        .unwrap_or_default();
    let (parsed, requested_port, mux_target, bare_pin) = match mode {
        ListenerMode::Direct(port) => {
            if let Some(parsed) = parse_direct_host(&host) {
                (parsed, Some(port), None, false)
            } else if is_bare_localhost(&host) {
                (
                    ParsedHost {
                        machine: String::new(),
                        peer: None,
                        realm: None,
                        hostname: "localhost".into(),
                    },
                    Some(port),
                    None,
                    true,
                )
            } else {
                return answer(
                    StatusCode::MISDIRECTED_REQUEST,
                    format!("use http://<machine>.sw.localhost:{port}/"),
                );
            }
        }
        ListenerMode::Mux(mux_port) => {
            let Some((parsed, mux_target)) = parse_mux_host(&host) else {
                return answer(
                    StatusCode::MISDIRECTED_REQUEST,
                    format!(
                        "use http://<service>--<machine>.sw.localhost:{mux_port}/ or http://<port>--<machine>.sw.localhost:{mux_port}/"
                    ),
                );
            };
            let explicit_port = match &mux_target {
                MuxTarget::Port(p) => Some(*p),
                MuxTarget::Service(_) => None,
            };
            (parsed, explicit_port, Some(mux_target), false)
        }
    };

    if !bare_pin && request.uri().path() == WAKE_PATH {
        let controller = proxy.wake_controller.get().map(Arc::as_ref);
        return handle_wake_post(
            &proxy.wake_secret,
            &host,
            &parsed.hostname,
            &parsed.machine,
            request,
            controller,
        )
        .await;
    }

    // Enrolled Tailnet peer tunnel path (`<machine>.<peer>[.<realm>].sw.localhost`).
    if !bare_pin && let Some((owner_id, _peer_label)) = resolve_peer_target(proxy, &parsed).await {
        let Some(guest_port) = requested_port else {
            return answer(
                StatusCode::BAD_REQUEST,
                format!(
                    "peer mux URLs require a numeric port selector: http://<port>--{}.{}.sw.localhost:{}/",
                    parsed.machine,
                    parsed
                        .peer
                        .as_deref()
                        .or(parsed.realm.as_deref())
                        .unwrap_or("peer"),
                    mode.log_port()
                ),
            );
        };
        let Some(dialer) = proxy.peer_dialer.get() else {
            return answer(StatusCode::BAD_GATEWAY, "peer tunnel dialer unavailable");
        };
        let expected_gen = dialer.endpoint_generation(&owner_id, &parsed.machine, guest_port);
        let stream = match dialer
            .dial_peer(
                &owner_id,
                &parsed.machine,
                guest_port,
                None,
                expected_gen.as_deref(),
            )
            .await
        {
            Ok(stream) => stream,
            Err(err) => {
                return answer(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "peer tunnel to {}:{guest_port} failed: {err}",
                        parsed.machine
                    ),
                );
            }
        };
        return match forward_stream(
            request,
            &host,
            &parsed,
            guest_port,
            HostRewrite::Preserve,
            peer,
            stream,
            pool,
        )
        .await
        {
            Ok(response) => response,
            Err(failure) => answer(
                StatusCode::BAD_GATEWAY,
                format!(
                    "{} over peer tunnel on port {guest_port} failed: {}",
                    parsed.machine, failure.message
                ),
            ),
        };
    }

    // Explicit 3-label `<machine>.<peer>.<realm>.sw.localhost` must NEVER silently fall through
    // to a local VM when `<peer>` is unknown, unenrolled, or revoked.
    if !bare_pin && let Some(unknown_peer) = parsed.peer.as_deref() {
        return answer(
            StatusCode::NOT_FOUND,
            format!("no enrolled Tailnet peer named {unknown_peer}"),
        );
    }

    let (parsed, resolved) = if bare_pin {
        let port = requested_port.unwrap_or(0);
        match proxy.resolve_pinned(port).await {
            Ok((machine, target, rewrite)) => (
                ParsedHost {
                    machine,
                    peer: None,
                    realm: None,
                    hostname: "localhost".into(),
                },
                Ok((target, port, rewrite)),
            ),
            Err(PinResolution::Unpinned) => {
                return answer(
                    StatusCode::MISDIRECTED_REQUEST,
                    format!(
                        "localhost:{port} is not pinned; use http://<machine>.sw.localhost:{port}/ or run sw ingress pin <machine> --port {port}"
                    ),
                );
            }
            Err(PinResolution::Refused(refusal)) => (parsed, Err(refusal)),
        }
    } else if let Some(ref target) = mux_target {
        let resolved = proxy
            .resolve_mux(&parsed.machine, target, parsed.realm.as_deref())
            .await;
        (parsed, resolved)
    } else {
        let port = requested_port.unwrap_or(0);
        let resolved = proxy
            .resolve_route_in_realm(&parsed.machine, port, parsed.realm.as_deref())
            .await
            .map(|(target, rewrite)| (target, port, rewrite));
        (parsed, resolved)
    };

    let (target, guest_port, host_rewrite) = match resolved {
        Ok(resolved) => resolved,
        Err(Refusal::Unavailable(why)) => {
            if !bare_pin && request.method() == hyper::Method::GET && wants_html(request.headers())
            {
                return wake_interstitial_response(
                    &proxy.wake_secret,
                    &parsed.hostname,
                    &parsed.machine,
                    &why,
                );
            }
            return answer(StatusCode::SERVICE_UNAVAILABLE, why);
        }
        Err(ref refusal @ (Refusal::NotFound(_) | Refusal::Unroutable(_)))
            if !bare_pin && requested_port.is_some() =>
        {
            if let Some(cloud) = proxy.cloud_resolver.get()
                && let Ok(Some(cloud_target)) = cloud
                    .resolve_cloud(&parsed.machine, requested_port.unwrap_or(0))
                    .await
            {
                return match forward_cloud_http(request, &parsed, &host, cloud_target).await {
                    Ok(response) => response,
                    Err(err) => answer(StatusCode::BAD_GATEWAY, err),
                };
            }
            match refusal {
                Refusal::NotFound(why) => return answer(StatusCode::NOT_FOUND, why.clone()),
                Refusal::Unroutable(why) => return answer(StatusCode::BAD_GATEWAY, why.clone()),
                _ => unreachable!(),
            }
        }
        Err(Refusal::NotFound(why) | Refusal::Undeclared(why)) => {
            return answer(StatusCode::NOT_FOUND, why);
        }
        Err(Refusal::Unreadable(why) | Refusal::Unroutable(why)) => {
            return answer(StatusCode::BAD_GATEWAY, why);
        }
    };
    if let Some(token) = presented_grant {
        request.headers_mut().insert(GRANT_HEADER_NAME, token);
    }
    let auth = apply_proxy_auth(proxy, &host, &parsed.machine, guest_port, &mut request).await;
    if let Some(resp) = auth {
        return resp;
    }
    let upgrade = upgrading(request.headers());
    let stream = match within(CONNECT_TIMEOUT, "connecting", connect(target, upgrade)).await {
        Ok(stream) => stream,
        Err(failure) => {
            tracing::warn!(
                machine = %parsed.machine,
                port = guest_port,
                error = %failure.message,
                "web-proxy.upstream"
            );
            let text = format!(
                "{} does not answer on port {guest_port}: {}",
                parsed.machine, failure.message
            );
            proxy.record_upstream(
                &parsed.machine,
                guest_port,
                Some((failure.message, failure.unreachable)),
            );
            return answer(StatusCode::BAD_GATEWAY, text);
        }
    };
    match forward_stream(
        request,
        &host,
        &parsed,
        guest_port,
        host_rewrite,
        peer,
        stream,
        pool,
    )
    .await
    {
        Ok(response) => {
            proxy.record_upstream(&parsed.machine, guest_port, None);
            response
        }
        Err(failure) => {
            tracing::warn!(
                machine = %parsed.machine,
                port = guest_port,
                error = %failure.message,
                "web-proxy.upstream"
            );
            let text = format!(
                "{} does not answer on port {guest_port}: {}",
                parsed.machine, failure.message
            );
            proxy.record_upstream(
                &parsed.machine,
                guest_port,
                Some((failure.message, failure.unreachable)),
            );
            answer(StatusCode::BAD_GATEWAY, text)
        }
    }
}

/// Connects to a guest. The guest end of an upgraded tunnel keeps TCP keepalive on, so a
/// tunnel to a guest that went away does not stay open; the system's keepalive times apply.
pub(super) async fn connect(target: SocketAddr, keepalive: bool) -> std::io::Result<TcpStream> {
    let socket = if target.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_keepalive(keepalive)?;
    socket.connect(target).await
}

/// `work`'s answer, or an error naming `what` once `limit` has passed.
pub(crate) async fn within<T>(
    limit: Duration,
    what: &str,
    work: impl std::future::Future<Output = std::io::Result<T>>,
) -> Result<T, Failure> {
    match tokio::time::timeout(limit, work).await {
        Ok(answer) => answer.map_err(|e| Failure::of(&e)),
        Err(_) => Err(Failure {
            message: format!("{what} took longer than {}s", limit.as_secs()),
            unreachable: true,
        }),
    }
}

/// Why a request did not reach the guest's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) message: String,
    /// The guest's network was unreachable or it never answered, as on macOS when the Local
    /// Network privacy setting denies `forged`.
    pub(crate) unreachable: bool,
}

impl Failure {
    pub(crate) fn of(error: &std::io::Error) -> Self {
        use std::io::ErrorKind::{HostUnreachable, NetworkUnreachable, TimedOut};
        let unreachable = matches!(
            error.kind(),
            HostUnreachable | NetworkUnreachable | TimedOut
        ) || matches!(
            error.raw_os_error(),
            Some(libc::EHOSTUNREACH | libc::ENETUNREACH)
        );
        Self {
            message: error.to_string(),
            unreachable,
        }
    }

    fn other(message: impl ToString) -> Self {
        Self {
            message: message.to_string(),
            unreachable: false,
        }
    }
}

/// Sends `request` over an already-connected bidirectional stream (`TcpStream` for local guests
/// or upgraded `sw-tcp` stream for Tailnet peers), streaming both bodies and joining upgrades.
#[allow(clippy::too_many_arguments)]
pub(super) async fn forward_stream<S>(
    mut request: Request<Incoming>,
    host: &str,
    parsed: &ParsedHost,
    guest_port: u16,
    host_rewrite: HostRewrite,
    peer: SocketAddr,
    stream: S,
    pool: &Pool,
) -> Result<Response<Body>, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let upgrade = upgrading(request.headers());
    let browser = upgrade.then(|| hyper::upgrade::on(&mut request));
    origin_form(&mut request);
    strip_grant_query_from_uri(request.uri_mut());
    let headers = request.headers_mut();
    strip_hop_by_hop(headers, upgrade);
    // No guest, local or a peer's, ever sees a grant credential, presented or authorised.
    strip_grant_credentials(headers);
    // The browser is the only client: what it claims to forward for is replaced.
    if let Ok(value) = HeaderValue::from_str(&peer.ip().to_string()) {
        headers.insert("x-forwarded-for", value);
    }
    if let Ok(value) = HeaderValue::from_str(host) {
        headers.insert("x-forwarded-host", value);
    }
    headers.insert("x-forwarded-proto", HeaderValue::from_static("http"));
    if host_rewrite == HostRewrite::Localhost {
        rewrite_request_for_localhost(headers, host, guest_port);
    }
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake::<_, Incoming>(TokioIo::new(stream))
        .await
        .map_err(Failure::other)?;
    let _ = pool.send(Box::pin(async move {
        let _ = conn.with_upgrades().await;
    }));
    let mut response = within(HEADER_TIMEOUT, "reading response headers", async move {
        sender
            .send_request(request)
            .await
            .map_err(std::io::Error::other)
    })
    .await?;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(browser) = browser else {
            return Err(Failure::other(
                "it switched protocols for a request that asked for no upgrade",
            ));
        };
        {
            let guest = hyper::upgrade::on(&mut response);
            let _ = pool.send(Box::pin(async move {
                if let (Ok(browser), Ok(guest)) = (browser.await, guest.await) {
                    let mut browser = TokioIo::new(browser);
                    let mut guest = TokioIo::new(guest);
                    let _ = tokio::io::copy_bidirectional(&mut browser, &mut guest).await;
                }
            }));
        }
    } else {
        strip_hop_by_hop(response.headers_mut(), false);
        if host_rewrite == HostRewrite::Localhost {
            rewrite_location_from_localhost(response.headers_mut(), host, guest_port);
        }
        let stripped = strip_broad_cookie_domains(response.headers_mut(), &parsed.hostname);
        if stripped > 0 {
            tracing::debug!(
                machine = %parsed.machine,
                hostname = %parsed.hostname,
                stripped,
                "web-proxy.cookie-domain-stripped"
            );
        }
    }
    Ok(response.map(Body::new))
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderMap;

    use super::*;

    #[test]
    fn hop_by_hop_headers_go_and_an_upgrade_keeps_its_own() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("Upgrade, x-private"),
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        headers.insert("x-private", HeaderValue::from_static("1"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-kept", HeaderValue::from_static("1"));
        assert!(upgrading(&headers));
        let mut upgraded = headers.clone();
        strip_hop_by_hop(&mut upgraded, true);
        assert_eq!(upgraded.get(header::UPGRADE).unwrap(), "websocket");
        assert_eq!(upgraded.get(header::CONNECTION).unwrap(), "upgrade");
        assert!(upgraded.get("x-private").is_none() && upgraded.get("keep-alive").is_none());
        strip_hop_by_hop(&mut headers, false);
        assert!(
            headers.get(header::UPGRADE).is_none() && headers.get(header::CONNECTION).is_none()
        );
        assert_eq!(headers.get("x-kept").unwrap(), "1");
    }
}
