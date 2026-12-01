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
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, oneshot};

use super::proxy::{Change, MuxTarget, Refusal, WebProxy};
use super::routes::{self, HostRewrite};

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

/// A validated `Host` header naming a local machine under `*.sw.localhost` or legacy `*.localhost`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHost {
    pub(crate) machine: String,
    #[allow(dead_code)]
    pub(crate) realm: Option<String>,
    /// Normalized lowercase hostname without port or trailing dot (for `Set-Cookie` domain guard).
    pub(crate) hostname: String,
    #[allow(dead_code)]
    pub(crate) legacy: bool,
}

/// Hands a future to the pool.
pub(crate) type Pool = mpsc::UnboundedSender<BoxFuture<'static, ()>>;

/// How long a guest may take to accept a connection.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a browser may take to send a request's head, and how long a guest may take to
/// return response headers before the proxy times out with `502 Bad Gateway`.
pub(crate) const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// The headers that belong to one connection and are not forwarded (RFC 9110, 7.6.1).
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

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
                    Change::CloseMux => {
                        mux_closers.clear();
                        tracing::info!("web-proxy.close-mux");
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

/// Normalizes a `Host` header value to a lowercase hostname without port or trailing dot.
fn normalize_host(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() || host.starts_with('[') {
        return None;
    }
    let host = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return None,
        None => host,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Parses a `Host` header for a direct guest-port listener:
/// - `<machine>.sw.localhost`
/// - `<machine>.<realm>.sw.localhost`
/// - `<machine>.localhost` (legacy alias)
pub(crate) fn parse_direct_host(host: &str) -> Option<ParsedHost> {
    let hostname = normalize_host(host)?;
    if hostname == "sw.localhost" {
        return None;
    }
    if let Some(prefix) = hostname.strip_suffix(".sw.localhost") {
        let mut labels = prefix.split('.');
        let machine = labels.next()?;
        let realm = labels.next();
        if labels.next().is_some() || !routes::machine_name(machine) {
            return None;
        }
        if let Some(r) = realm
            && !routes::machine_name(r)
        {
            return None;
        }
        return Some(ParsedHost {
            machine: machine.to_owned(),
            realm: realm.map(str::to_owned),
            hostname,
            legacy: false,
        });
    }
    let machine = hostname.strip_suffix(".localhost")?;
    if !routes::machine_name(machine) {
        return None;
    }
    let machine = machine.to_owned();
    Some(ParsedHost {
        machine,
        realm: None,
        hostname,
        legacy: true,
    })
}

/// Parses a `Host` header for the conflict-free loopback mux listener:
/// - `<service>--<machine>.sw.localhost`
/// - `<service>--<machine>.<realm>.sw.localhost`
/// - `<port>--<machine>.sw.localhost` (`port` in `1024..=65535`)
/// - `<port>--<machine>.<realm>.sw.localhost`
pub(crate) fn parse_mux_host(host: &str) -> Option<(ParsedHost, MuxTarget)> {
    let hostname = normalize_host(host)?;
    let prefix = hostname.strip_suffix(".sw.localhost")?;
    let mut labels = prefix.split('.');
    let first = labels.next()?;
    let realm = labels.next();
    if labels.next().is_some() {
        return None;
    }
    if let Some(r) = realm
        && !routes::machine_name(r)
    {
        return None;
    }
    let (selector, machine) = first.split_once("--")?;
    if !routes::machine_name(machine) {
        return None;
    }
    let target = if !selector.is_empty() && selector.bytes().all(|b| b.is_ascii_digit()) {
        let port = selector.parse::<u16>().ok().filter(|p| *p >= 1024)?;
        MuxTarget::Port(port)
    } else if routes::service_name(selector) {
        MuxTarget::Service(selector.to_owned())
    } else {
        return None;
    };
    Some((
        ParsedHost {
            machine: machine.to_owned(),
            realm: realm.map(str::to_owned),
            hostname,
            legacy: false,
        },
        target,
    ))
}

/// The machine a direct-port `Host` header names.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn machine_of(host: &str) -> Option<String> {
    parse_direct_host(host).map(|parsed| parsed.machine)
}

/// Strips any `Set-Cookie` `Domain` attribute broader than `request_hostname` (such as
/// `Domain=.sw.localhost` or `Domain=.acme.sw.localhost`) so sibling machines under the shared
/// `sw.localhost` eTLD+1 can never bleed cookies into one another. Returns how many `Set-Cookie`
/// headers were rewritten to host-only.
pub(crate) fn strip_broad_cookie_domains(headers: &mut HeaderMap, request_hostname: &str) -> usize {
    let mut rewritten: Vec<HeaderValue> = Vec::new();
    let mut stripped = 0usize;
    for value in headers.get_all(header::SET_COOKIE) {
        if let Ok(raw) = value.to_str()
            && let Some(clean) = sanitize_set_cookie(raw, request_hostname)
            && let Ok(clean_value) = HeaderValue::from_str(&clean)
        {
            rewritten.push(clean_value);
            stripped += 1;
            continue;
        }
        rewritten.push(value.clone());
    }
    if stripped > 0 {
        headers.remove(header::SET_COOKIE);
        for value in rewritten {
            headers.append(header::SET_COOKIE, value);
        }
    }
    stripped
}

/// Returns `Some(rewritten)` when a `Set-Cookie` header carries a `Domain` attribute broader than
/// `request_hostname`, stripping that attribute so the cookie becomes host-only.
fn sanitize_set_cookie(raw: &str, request_hostname: &str) -> Option<String> {
    let mut parts = raw.split(';');
    let pair = parts.next()?;
    let mut kept = vec![pair];
    let mut changed = false;
    for attr in parts {
        let drop = attr.split_once('=').is_some_and(|(name, val)| {
            if !name.trim().eq_ignore_ascii_case("domain") {
                return false;
            }
            let domain = val
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            !domain.is_empty() && domain != request_hostname
        });
        if drop {
            changed = true;
        } else {
            kept.push(attr);
        }
    }
    changed.then(|| kept.join(";"))
}

/// Whether a request asks to upgrade its connection, as a WebSocket does.
fn upgrading(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
}

/// Removes the hop-by-hop headers and the ones `Connection` names. An upgrade keeps
/// `Connection: upgrade` and its `Upgrade` header, which the guest must see.
fn strip_hop_by_hop(headers: &mut HeaderMap, upgrade: bool) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
        .collect();
    let kept = upgrade
        .then(|| headers.get(header::UPGRADE).cloned())
        .flatten();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
    if let Some(protocol) = kept {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, protocol);
    }
}

/// Answers one request: refuses it, or forwards it to the machine the host names.
async fn handle(
    proxy: &WebProxy,
    mode: ListenerMode,
    peer: SocketAddr,
    request: Request<Incoming>,
    pool: &Pool,
) -> Response<Body> {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| request.uri().authority().map(|a| a.to_string()))
        .unwrap_or_default();
    let (parsed, resolved) = match mode {
        ListenerMode::Direct(port) => {
            let Some(parsed) = parse_direct_host(&host) else {
                return answer(
                    StatusCode::MISDIRECTED_REQUEST,
                    format!("use http://<machine>.sw.localhost:{port}/"),
                );
            };
            let resolved = proxy
                .resolve_route(&parsed.machine, port)
                .await
                .map(|(target, rewrite)| (target, port, rewrite));
            (parsed, resolved)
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
            let resolved = proxy.resolve_mux(&parsed.machine, &mux_target).await;
            (parsed, resolved)
        }
    };
    let (target, guest_port, host_rewrite) = match resolved {
        Ok(resolved) => resolved,
        Err(Refusal::NotFound(why) | Refusal::Undeclared(why)) => {
            return answer(StatusCode::NOT_FOUND, why);
        }
        Err(Refusal::Unavailable(why)) => return answer(StatusCode::SERVICE_UNAVAILABLE, why),
        Err(Refusal::Unreadable(why) | Refusal::Unroutable(why)) => {
            return answer(StatusCode::BAD_GATEWAY, why);
        }
    };
    match forward(
        request,
        &host,
        &parsed,
        guest_port,
        host_rewrite,
        peer,
        target,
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
async fn connect(target: SocketAddr, keepalive: bool) -> std::io::Result<TcpStream> {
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

/// The request's target in origin form, `/path?query`, as a guest expects it from a browser.
fn origin_form(request: &mut Request<Incoming>) {
    if request.uri().authority().is_some() || request.uri().scheme().is_some() {
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        if let Ok(uri) = path.parse() {
            *request.uri_mut() = uri;
        }
    }
}

/// Rewrites `Host` and a matching browser `Origin` header to `localhost:<guest_port>` for
/// routes that declare `host=localhost`.
fn rewrite_request_for_localhost(headers: &mut HeaderMap, browser_host: &str, guest_port: u16) {
    let upstream_host = format!("localhost:{guest_port}");
    if let Ok(value) = HeaderValue::from_str(&upstream_host) {
        headers.insert(header::HOST, value);
    }
    let expected_origin = format!("http://{browser_host}");
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        && origin.eq_ignore_ascii_case(&expected_origin)
        && let Ok(value) = HeaderValue::from_str(&format!("http://{upstream_host}"))
    {
        headers.insert(header::ORIGIN, value);
    }
}

/// Rewrites an upstream `Location` redirect targeting `http://localhost:<guest_port>...` back to
/// `http://<browser_host>...` for routes that declare `host=localhost`.
fn rewrite_location_from_localhost(headers: &mut HeaderMap, browser_host: &str, guest_port: u16) {
    let Some(location) = headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return;
    };
    let prefix = format!("http://localhost:{guest_port}");
    let Some(rest) = location.get(..prefix.len()).and_then(|head| {
        head.eq_ignore_ascii_case(&prefix)
            .then(|| &location[prefix.len()..])
    }) else {
        return;
    };
    if !rest.is_empty()
        && !rest.starts_with('/')
        && !rest.starts_with('?')
        && !rest.starts_with('#')
    {
        return;
    }
    let rewritten = format!("http://{browser_host}{rest}");
    if let Ok(value) = HeaderValue::from_str(&rewritten) {
        headers.insert(header::LOCATION, value);
    }
}

/// Sends `request` to `target` on a connection of its own, streaming both bodies, and joins
/// an upgraded connection to the guest's.
#[allow(clippy::too_many_arguments)]
async fn forward(
    mut request: Request<Incoming>,
    host: &str,
    parsed: &ParsedHost,
    guest_port: u16,
    host_rewrite: HostRewrite,
    peer: SocketAddr,
    target: SocketAddr,
    pool: &Pool,
) -> Result<Response<Body>, Failure> {
    let upgrade = upgrading(request.headers());
    let browser = upgrade.then(|| hyper::upgrade::on(&mut request));
    origin_form(&mut request);
    let headers = request.headers_mut();
    strip_hop_by_hop(headers, upgrade);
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
    let stream = within(CONNECT_TIMEOUT, "connecting", connect(target, upgrade)).await?;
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
    use super::*;

    #[test]
    fn a_host_names_its_machine_with_or_without_a_port() {
        assert_eq!(
            machine_of("int-9327.sw.localhost:30000").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            machine_of("INT-9327.ACME.SW.LOCALHOST.").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            parse_direct_host("int-9327.acme.sw.localhost:30000"),
            Some(ParsedHost {
                machine: "int-9327".into(),
                realm: Some("acme".into()),
                hostname: "int-9327.acme.sw.localhost".into(),
                legacy: false,
            })
        );
        assert_eq!(
            machine_of("int-9327.localhost:30000").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            machine_of("INT-9327.localhost.").as_deref(),
            Some("int-9327")
        );
        assert_eq!(
            machine_of("int-9327.localhost").as_deref(),
            Some("int-9327")
        );
        assert_eq!(machine_of("sw.localhost:30000"), None);
        assert_eq!(machine_of("int-9327.forge.test:30000"), None);
        assert_eq!(machine_of("a.b.localhost:30000"), None);
        assert_eq!(machine_of("a.b.c.sw.localhost:30000"), None);
        assert_eq!(machine_of("localhost:30000"), None);
        assert_eq!(machine_of("[::1]:30000"), None);
        assert_eq!(machine_of("-bad.localhost"), None);
        assert_eq!(machine_of("-bad.sw.localhost"), None);
        assert_eq!(machine_of("int-1.-bad.sw.localhost"), None);
        assert_eq!(machine_of("int-1.sw.localhost:"), None);
        assert_eq!(machine_of("int-1.sw.localhost:abc"), None);
    }

    #[test]
    fn mux_hosts_parse_service_or_port_with_optional_realm() {
        assert_eq!(
            parse_mux_host("web--int-9327.sw.localhost:7480"),
            Some((
                ParsedHost {
                    machine: "int-9327".into(),
                    realm: None,
                    hostname: "web--int-9327.sw.localhost".into(),
                    legacy: false,
                },
                MuxTarget::Service("web".into()),
            ))
        );
        assert_eq!(
            parse_mux_host("30000--int-9327.acme.sw.localhost:7480"),
            Some((
                ParsedHost {
                    machine: "int-9327".into(),
                    realm: Some("acme".into()),
                    hostname: "30000--int-9327.acme.sw.localhost".into(),
                    legacy: false,
                },
                MuxTarget::Port(30000),
            ))
        );
        assert_eq!(parse_mux_host("80--int-9327.sw.localhost:7480"), None);
        assert_eq!(parse_mux_host("int-9327.sw.localhost:7480"), None);
        assert_eq!(parse_mux_host("web--int-9327.localhost:7480"), None);
        assert_eq!(
            parse_mux_host("Bad--int-9327.sw.localhost:7480"),
            Some((
                ParsedHost {
                    machine: "int-9327".into(),
                    realm: None,
                    hostname: "bad--int-9327.sw.localhost".into(),
                    legacy: false,
                },
                MuxTarget::Service("bad".into()),
            ))
        );
        assert_eq!(parse_mux_host("-bad--int-9327.sw.localhost:7480"), None);
        assert_eq!(parse_mux_host("web---bad.sw.localhost:7480"), None);
    }

    #[test]
    fn broad_set_cookie_domains_are_stripped_to_host_only() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static(
                "sid=abc; Path=/; Domain=.sw.localhost; HttpOnly; SameSite=Lax",
            ),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("realm=xyz; Domain=acme.sw.localhost; Secure"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("exact=ok; Domain=int-1.acme.sw.localhost; Path=/"),
        );
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_static("hostonly=1; Path=/"),
        );
        let stripped = strip_broad_cookie_domains(&mut headers, "int-1.acme.sw.localhost");
        assert_eq!(stripped, 2);
        let values: Vec<&str> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            values,
            vec![
                "sid=abc; Path=/; HttpOnly; SameSite=Lax",
                "realm=xyz; Secure",
                "exact=ok; Domain=int-1.acme.sw.localhost; Path=/",
                "hostonly=1; Path=/",
            ]
        );
    }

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
