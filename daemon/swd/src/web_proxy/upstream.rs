//! Phase 2 unified ingress upstreams for `WebProxy`:
//! - Enrolled Tailnet peer dialing over `GET /v1/peers/tunnel` (`Upgrade: sw-tcp`)
//! - Cloud sandbox HTTP(S) upstream proxying with server-side auth injection, pinned upstream
//!   host, and strict refusal to follow `3xx` redirects with credentials
//! - Explicit CSRF-protected Wake-on-HTTP HTML interstitial (never waking a stopped machine on `GET`)

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use sha2::{Digest as _, Sha256};
use sw_compute::Clock;
use sw_core::DaemonSlot;
use sw_family_machines::PreviewUrlSlot;
use sw_federation::Federation;
use sw_kernel::{CapabilityName, DaemonIdentity, EffectFuture, Intent, IntentKey, Principal};
use tokio::io::{AsyncRead, AsyncWrite};

use super::host::{ParsedHost, strip_broad_cookie_domains};
use super::proxy::{Change, Slot, State, WebProxy, bind};

impl WebProxy {
    pub(crate) fn attach_peer_dialer(&self, dialer: Arc<dyn PeerDialer>) {
        let _ = self.peer_dialer.set(dialer);
    }

    pub(crate) fn attach_cloud_resolver(&self, resolver: Arc<dyn CloudResolver>) {
        let _ = self.cloud_resolver.set(resolver);
    }

    pub(crate) fn attach_wake_controller(&self, controller: Arc<dyn WakeController>) {
        let _ = self.wake_controller.set(controller);
    }

    /// Returns the currently bound conflict-free mux port, if serving and bound.
    pub(crate) fn bound_mux_port(&self) -> Option<u16> {
        let port = self.mux_port_configured()?;
        let state = self.state();
        matches!(state.mux_slot, Some(Slot::Bound)).then_some(port)
    }

    /// Collects every direct-bind loopback port wanted by non-loopback local machines and running
    /// replicated Tailnet peer endpoints. Host-loopback (`allow_loopback`) services already hold
    /// their host port and are served through the mux listener instead.
    pub(super) fn wanted_ports(&self, state: &State) -> std::collections::BTreeSet<u16> {
        let mut wanted: std::collections::BTreeSet<u16> = state
            .known
            .values()
            .filter(|k| !k.allow_loopback)
            .flat_map(|k| k.routes.iter().flatten().map(|r| r.port))
            .collect();
        if let Some(dialer) = self.peer_dialer.get() {
            wanted.extend(
                dialer
                    .peer_endpoint_ports()
                    .into_iter()
                    .filter(|p| *p >= 1024),
            );
        }
        wanted
    }

    /// Startup hook invoked inside `WebProxy::serve()` once the Tokio reactor is live.
    pub(super) async fn on_serve_start(&self) {
        self.recover_shares_on_start().await;
        self.sync_peer_ports();
    }

    /// Reconciles loopback port bindings against currently known local routes and replicated
    /// running Tailnet peer endpoints without waiting for the next local machine poll.
    pub(crate) fn sync_peer_ports(&self) {
        if !self.serving() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut state = self.state();
        let wanted = self.wanted_ports(&state);
        self.reconcile(&mut state, &wanted);
    }

    /// Only advertise direct peer links backed by a running endpoint. Reconciliation
    /// closes on-demand listeners, so other ports need the mux or a dedicated tunnel.
    pub(crate) fn peer_port_bound(&self, port: u16) -> bool {
        matches!(self.state().slots.get(&port), Some(Slot::Bound))
            && self
                .peer_dialer
                .get()
                .is_some_and(|dialer| dialer.peer_endpoint_ports().contains(&port))
    }

    /// Ensures loopback listeners are open on `port` for on-demand cloud proxying.
    /// Returns true if `port` is bound (or already bound), false if reserved/unserving/in use.
    pub(crate) fn ensure_port(&self, port: u16) -> bool {
        if !self.serving() || port < 1024 || self.reserved.contains_key(&port) {
            return false;
        }
        let mut state = self.state();
        if matches!(state.slots.get(&port), Some(Slot::Bound)) {
            return true;
        }
        match bind(port) {
            Ok(listeners) => {
                state.slots.insert(port, Slot::Bound);
                let _ = self.changes.send(Change::Open(port, listeners));
                true
            }
            Err(err) => {
                state.slots.insert(port, Slot::Conflict(err));
                false
            }
        }
    }
}

/// Path accepted for explicit CSRF-protected machine wake form submissions.
pub(crate) const WAKE_PATH: &str = "/__sw_wake";

const CLOUD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_WAKE_BODY_BYTES: usize = 4096;

/// Supertrait combining `AsyncRead + AsyncWrite` for object-safe bidirectional streams.
pub(crate) trait DuplexStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> DuplexStream for T {}

/// Type-erased bidirectional byte stream for local TCP sockets and upgraded Tailnet tunnels.
pub(crate) type BoxStream = Pin<Box<dyn DuplexStream>>;

/// Dials an enrolled Tailnet peer's guest TCP port through `GET /v1/peers/tunnel`.
pub(crate) trait PeerDialer: Send + Sync {
    /// Resolves a DNS label (e.g. `linux-ws`) to `(owner_daemon_id, normalized_label)`.
    fn resolve_peer(&self, label: &str) -> EffectFuture<'_, Option<(String, String)>>;

    /// Looks up the observed `machine_generation` for `(owner, machine, port)` from the
    /// replicated `endpoints` View so peer tunnels fence against stale recreated VMs.
    fn endpoint_generation(&self, _owner: &str, _machine: &str, _port: u16) -> Option<String> {
        None
    }

    /// Returns the guest ports (`>= 1024`) currently advertised by running replicated peer
    /// endpoints so `WebProxy` can bind direct loopback listeners without local VMs.
    fn peer_endpoint_ports(&self) -> Vec<u16> {
        Vec::new()
    }

    /// Opens an authenticated `Upgrade: sw-tcp` stream to `(owner, machine, port)`.
    fn dial_peer(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
    ) -> EffectFuture<'_, Result<BoxStream, String>>;
}

/// Production [`PeerDialer`] backed by [`Federation`].
pub(crate) struct FederationPeerDialer(pub(crate) Arc<Federation>);

impl PeerDialer for FederationPeerDialer {
    fn resolve_peer(&self, label: &str) -> EffectFuture<'_, Option<(String, String)>> {
        let label = label.to_owned();
        Box::pin(async move { self.0.resolve_enrolled_peer_label(&label).await })
    }

    fn endpoint_generation(&self, owner: &str, machine: &str, port: u16) -> Option<String> {
        self.0.peer_endpoint_generation(owner, machine, port)
    }

    fn peer_endpoint_ports(&self) -> Vec<u16> {
        self.0.peer_endpoint_ports()
    }

    fn dial_peer(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
        generation: Option<&str>,
    ) -> EffectFuture<'_, Result<BoxStream, String>> {
        let owner = owner.to_owned();
        let machine = machine.to_owned();
        let instance = instance.map(str::to_owned);
        let generation = generation.map(str::to_owned);
        Box::pin(async move {
            let upgraded = self
                .0
                .open_peer_tunnel_checked(
                    &owner,
                    &machine,
                    port,
                    instance.as_deref(),
                    generation.as_deref(),
                )
                .await
                .map_err(|e| e.message)?;
            Ok(Box::pin(upgraded) as BoxStream)
        })
    }
}

/// Resolved upstream target for a cloud sandbox HTTP(S) preview fronted by `WebProxy`.
#[derive(Debug, Clone)]
pub(crate) struct CloudTarget {
    /// Pinned upstream base URL (scheme, host, port, and any provider-issued query token).
    pub(crate) url: reqwest::Url,
    /// Server-side credential headers injected strictly toward `url`'s pinned host.
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
}

/// Resolves a non-local cloud sandbox machine's upstream HTTP(S) preview binding.
pub(crate) trait CloudResolver: Send + Sync {
    fn resolve_cloud(
        &self,
        machine: &str,
        port: u16,
    ) -> EffectFuture<'_, Result<Option<CloudTarget>, String>>;
}

/// Production [`CloudResolver`] backed by `PreviewUrlSlot` (e.g. Boat, Exe, Daytona, E2B).
pub(crate) struct PreviewCloudResolver {
    pub(crate) slot: Arc<PreviewUrlSlot>,
    pub(crate) daemon: DaemonSlot,
    pub(crate) clock: Arc<dyn Clock>,
}

impl CloudResolver for PreviewCloudResolver {
    fn resolve_cloud(
        &self,
        machine: &str,
        port: u16,
    ) -> EffectFuture<'_, Result<Option<CloudTarget>, String>> {
        let machine = machine.to_owned();
        Box::pin(async move {
            let Some(daemon) = self.daemon.get() else {
                return Ok(None);
            };
            let identity = DaemonIdentity::alone(daemon.info().id);
            let now = self.clock.now();
            let Ok(resolved) = self.slot.resolve(&machine, port, None, identity, now).await else {
                return Ok(None);
            };
            // Local machines with a host-routable TCP target are served via local TCP, not cloud HTTP.
            if resolved.tcp_target.is_some() {
                return Ok(None);
            }
            let raw_url = resolved
                .launch_url
                .as_deref()
                .unwrap_or(resolved.result.url.as_str());
            let Ok(url) = reqwest::Url::parse(raw_url) else {
                return Ok(None);
            };
            if url.scheme() != "http" && url.scheme() != "https" {
                return Ok(None);
            }
            if url.host_str().is_none_or(|h| {
                h.eq_ignore_ascii_case("localhost")
                    || h.ends_with(".localhost")
                    || h == "127.0.0.1"
                    || h == "::1"
            }) {
                return Ok(None);
            }
            let mut headers = Vec::with_capacity(resolved.headers.len());
            for (k, v) in &resolved.headers {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    headers.push((name, value));
                }
            }
            Ok(Some(CloudTarget { url, headers }))
        })
    }
}

/// Proxies one browser HTTP request to a pinned cloud sandbox upstream with server-side auth,
/// stripping broad `Set-Cookie` domains and strictly refusing to follow `3xx` redirects with
/// credentials (`redirect::Policy::none()`).
pub(crate) async fn forward_cloud_http(
    request: Request<Incoming>,
    parsed: &ParsedHost,
    browser_host: &str,
    target: CloudTarget,
) -> Result<Response<Body>, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CLOUD_TIMEOUT)
        .build()
        .map_err(|e| format!("build cloud proxy client: {e}"))?;

    let mut upstream_url = target.url.clone();
    let pinned_host = upstream_url
        .host_str()
        .ok_or_else(|| "cloud upstream URL has no host".to_owned())?
        .to_owned();
    let extra_query: Vec<(String, String)> = upstream_url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    upstream_url.set_path(request.uri().path());
    let sanitized_query =
        super::persona_auth::strip_grant_query(request.uri().path(), request.uri().query());
    upstream_url.set_query(sanitized_query.as_deref());
    if !extra_query.is_empty() {
        let mut pairs = upstream_url.query_pairs_mut();
        for (k, v) in &extra_query {
            pairs.append_pair(k, v);
        }
    }

    let method = reqwest::Method::from_bytes(request.method().as_str().as_bytes())
        .map_err(|e| format!("invalid HTTP method: {e}"))?;
    let (mut parts, body) = request.into_parts();
    // No cloud sandbox ever sees a grant credential.
    super::grant::strip_grant_credentials(&mut parts.headers);
    let body_bytes = body
        .collect()
        .await
        .map_err(|e| format!("read browser request body: {e}"))?
        .to_bytes();

    let mut builder = client.request(method, upstream_url);
    for (name, value) in &parts.headers {
        let lower = name.as_str();
        if matches!(
            lower,
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "authorization"
                | "content-length"
        ) {
            continue;
        }
        if target
            .headers
            .iter()
            .any(|(auth_name, _)| auth_name == name)
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    builder = builder.header(header::HOST, &pinned_host);
    builder = builder.header("x-forwarded-host", browser_host);
    for (auth_name, auth_value) in &target.headers {
        builder = builder.header(auth_name, auth_value);
    }
    if !body_bytes.is_empty() {
        builder = builder.body(body_bytes);
    }

    let upstream_resp = builder
        .send()
        .await
        .map_err(|e| format!("cloud upstream {pinned_host} error: {e}"))?;
    let status =
        StatusCode::from_u16(upstream_resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut resp_headers = upstream_resp.headers().clone();
    let resp_bytes = upstream_resp
        .bytes()
        .await
        .map_err(|e| format!("read cloud upstream response: {e}"))?;

    for hop in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "content-length",
    ] {
        resp_headers.remove(hop);
    }
    strip_broad_cookie_domains(&mut resp_headers, &parsed.hostname);
    strip_token_from_location(&mut resp_headers);

    let mut out = Response::new(Body::from(resp_bytes));
    *out.status_mut() = status;
    *out.headers_mut() = resp_headers;
    Ok(out)
}

fn strip_token_from_location(headers: &mut HeaderMap) {
    let Some(raw) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) else {
        return;
    };
    let Ok(mut url) = reqwest::Url::parse(raw) else {
        return;
    };
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != "_token")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.len() == url.query_pairs().count() {
        return;
    }
    if kept.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(&kept);
    }
    if let Ok(clean) = HeaderValue::from_str(url.as_str()) {
        headers.insert(header::LOCATION, clean);
    }
}

/// Starts a stopped machine when explicitly triggered by a CSRF-verified `POST /__sw_wake`.
pub(crate) trait WakeController: Send + Sync {
    fn start_machine(&self, machine: &str) -> EffectFuture<'_, Result<String, String>>;
}

/// Production [`WakeController`] that submits a real `machine.start.v1` Intent on `swd`.
pub(crate) struct DaemonWakeController {
    pub(crate) daemon: DaemonSlot,
}

impl WakeController for DaemonWakeController {
    fn start_machine(&self, machine: &str) -> EffectFuture<'_, Result<String, String>> {
        let machine = machine.to_owned();
        Box::pin(async move {
            let daemon = self
                .daemon
                .get()
                .ok_or_else(|| "daemon is not ready yet".to_owned())?;
            let capability = CapabilityName::new(sw_names::MACHINE_START_V1)
                .map_err(|e| format!("capability name: {e}"))?;
            let key = IntentKey::new(format!(
                "wake-{}-{}",
                machine,
                daemon.now().as_millisecond()
            ))
            .map_err(|e| format!("intent key: {e}"))?;
            let intent = Intent {
                principal: Principal::Daemon(daemon.info().id),
                delegation: None,
                parent: None,
                key,
                capability,
                arguments: serde_json::json!({ "machine": machine }),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            };
            let answered = daemon
                .submit_read(intent)
                .await
                .map_err(|e| e.to_string())?;
            Ok(answered
                .read
                .map(|r| r.record.id.to_string())
                .unwrap_or_else(|| "accepted".into()))
        })
    }
}

/// Generates a per-proxy secret for wake interstitial CSRF tokens from process identity,
/// stack address entropy, and the proxy clock.
pub(crate) fn new_wake_secret(clock: &dyn Clock) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    let addr = &hasher as *const Sha256 as usize;
    hasher.update(addr.to_le_bytes());
    hasher.update(clock.now().as_nanosecond().to_le_bytes());
    hasher.finalize().into()
}

/// Computes a deterministic per-proxy CSRF token bound to `(secret, hostname, machine)`.
pub(crate) fn wake_csrf_token(secret: &[u8; 32], hostname: &str, machine: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret);
    hasher.update(b":sw-wake:");
    hasher.update(hostname.as_bytes());
    hasher.update(b":");
    hasher.update(machine.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// True when the client accepts HTML (e.g. a browser navigation rather than curl/API JSON).
pub(crate) fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders the `503 Service Unavailable` Wake-on-HTTP HTML interstitial (never wakes on `GET`).
pub(crate) fn wake_interstitial_response(
    secret: &[u8; 32],
    hostname: &str,
    machine: &str,
    detail: &str,
) -> Response<Body> {
    let token = wake_csrf_token(secret, hostname, machine);
    let escaped_machine = html_escape(machine);
    let escaped_detail = html_escape(detail);
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>{escaped_machine} is stopped — Somewhere</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem\">\
         <h1>{escaped_machine} is stopped</h1>\
         <p>{escaped_detail}</p>\
         <p>Somewhere never wakes a stopped machine automatically on a browser <code>GET</code>.</p>\
         <form method=\"POST\" action=\"{WAKE_PATH}\">\
         <input type=\"hidden\" name=\"csrf_token\" value=\"{token}\">\
         <button type=\"submit\">Start {escaped_machine}</button>\
         </form></body></html>"
    );
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// Handles `POST /__sw_wake`, verifying same-origin headers and CSRF token before calling
/// [`WakeController::start_machine`].
pub(crate) async fn handle_wake_post(
    secret: &[u8; 32],
    host: &str,
    hostname: &str,
    machine: &str,
    request: Request<Incoming>,
    controller: Option<&dyn WakeController>,
) -> Response<Body> {
    if request.method() != Method::POST {
        return plain_status(
            StatusCode::METHOD_NOT_ALLOWED,
            "use POST to wake a stopped machine",
        );
    }
    if let Some(fetch_site) = request
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        && !fetch_site.trim().eq_ignore_ascii_case("same-origin")
    {
        return plain_status(
            StatusCode::FORBIDDEN,
            "cross-site wake requests are refused",
        );
    }
    let expected_origin = format!("http://{}", host.trim());
    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        && !origin.trim().eq_ignore_ascii_case(&expected_origin)
    {
        return plain_status(StatusCode::FORBIDDEN, "origin mismatch on wake request");
    }
    let Ok(collected) = request.into_body().collect().await else {
        return plain_status(StatusCode::BAD_REQUEST, "unreadable wake form body");
    };
    let bytes = collected.to_bytes();
    if bytes.len() > MAX_WAKE_BODY_BYTES {
        return plain_status(StatusCode::PAYLOAD_TOO_LARGE, "wake form body too large");
    }
    let form = String::from_utf8_lossy(&bytes);
    let submitted = form.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == "csrf_token").then_some(v.trim())
    });
    let expected = wake_csrf_token(secret, hostname, machine);
    if !submitted.is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.as_bytes())) {
        return plain_status(StatusCode::FORBIDDEN, "invalid or missing CSRF token");
    }
    let Some(controller) = controller else {
        return plain_status(
            StatusCode::SERVICE_UNAVAILABLE,
            "machine wake controller is not attached",
        );
    };
    match controller.start_machine(machine).await {
        Ok(op_id) => {
            let mut resp = Response::new(Body::from(format!(
                "starting {machine} (operation {op_id})\n"
            )));
            *resp.status_mut() = StatusCode::SEE_OTHER;
            resp.headers_mut()
                .insert(header::LOCATION, HeaderValue::from_static("/"));
            resp
        }
        Err(err) => plain_status(
            StatusCode::BAD_GATEWAY,
            &format!("failed to start {machine}: {err}"),
        ),
    }
}

fn plain_status(status: StatusCode, text: &str) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{text}\n")));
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
