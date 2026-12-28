//! Federated Tailnet preview URL resolution and HTTP/1.1 TCP port tunneling.
//!
//! Serves two authenticated peer routes on the host's Tailscale HTTPS listener (`:7443`):
//! - `POST /v1/peers/preview`: resolves a running machine's preview URL on the owning daemon
//!   (for remote cloud sandboxes like Boat/Daytona/E2B as well as host-local VMs).
//! - `GET /v1/peers/tunnel?machine=...&port=...`: authenticates the enrolled Tailnet peer via
//!   `tailscaled` `WhoIs`, connects to the running VM's host-routable guest IP on the owning
//!   daemon, and upgrades the HTTP/1.1 connection (`Upgrade: sw-tcp`) into a raw bidirectional
//!   TCP stream.
//!
//! On the requesting host (for example, a Mac opening a Firecracker VM running on Linux),
//! [`PeerTunnelHub`] binds a local loopback listener (`127.0.0.1:<ephemeral>`) and streams
//! every browser connection over the enrolled Tailnet peer link straight into the VM.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use hyper_util::rt::TokioIo;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_kernel::{Code, DaemonIdentity, EffectError, EffectFuture, Reason, Refusal};
use sw_transport::errors;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::client::PeerError;
use crate::peer_evidence::authenticate;
use crate::peers::{self, Peer, reason};
use crate::{Federation, PeerEvidence};

/// HTTP/1.1 Upgrade protocol token for raw TCP tunneling over the Tailnet peer listener.
pub const TUNNEL_PROTOCOL: &str = "sw-tcp";

const PREVIEW_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const GUEST_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// JSON request body for `POST /v1/peers/preview`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPreviewRequest {
    pub machine: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

/// JSON response envelope for `POST /v1/peers/preview`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerPreviewEnvelope {
    pub preview: PeerPreviewAnswer,
}

/// Preview URL answer returned across the authenticated Tailnet peer link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPreviewAnswer {
    pub machine: String,
    pub provider: String,
    pub provider_instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub port: u16,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_url: Option<String>,
    #[serde(default)]
    pub token_protected: bool,
    #[serde(default)]
    pub requires_forward: bool,
    pub access: String,
    /// True when the owning host can serve raw TCP connections to this machine's guest IP via
    /// `GET /v1/peers/tunnel` (for example Firecracker, Apple, or Docker VMs).
    #[serde(default)]
    pub has_tcp_target: bool,
}

/// Composition-root hook implemented in `swd` so `forge-federation` stays decoupled from
/// `forge-family-machines`.
pub trait PeerPreviewBackend: Send + Sync + std::fmt::Debug {
    fn resolve_preview(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> EffectFuture<'_, Result<PeerPreviewAnswer, EffectError>>;

    fn resolve_tcp_target(
        &self,
        machine: String,
        port: u16,
        instance: Option<String>,
        generation: Option<String>,
        daemon: DaemonIdentity,
        now: Timestamp,
    ) -> EffectFuture<'_, Result<(String, u16), EffectError>>;
}

fn refusal_response(err: EffectError) -> Response {
    let refusal = Refusal::new(err.code, err.reason, err.message);
    errors::raw(errors::status_of(&refusal), &refusal)
}

struct TunnelQuery {
    machine: String,
    port: u16,
    instance: Option<String>,
    generation: Option<String>,
}

fn parse_tunnel_query(query: &str) -> Result<TunnelQuery, Refusal> {
    let mut machine = None;
    let mut port = None;
    let mut instance = None;
    let mut generation = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let decoded = percent_decode(v);
        match k {
            "machine" if !decoded.is_empty() => machine = Some(decoded),
            "port" => port = decoded.parse::<u16>().ok().filter(|p| *p > 0),
            "instance" if !decoded.is_empty() => instance = Some(decoded),
            "generation" if !decoded.is_empty() => generation = Some(decoded),
            _ => {}
        }
    }
    let Some(machine) = machine else {
        return Err(Refusal::new(
            Code::Failed,
            Reason::new("SW_REQUEST_QUERY"),
            "tunnel query must include machine and port",
        ));
    };
    let Some(port) = port else {
        return Err(Refusal::new(
            Code::Failed,
            Reason::new("SW_REQUEST_QUERY"),
            "tunnel query must include a valid port (1..=65535)",
        ));
    };
    Ok(TunnelQuery {
        machine,
        port,
        instance,
        generation,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_forge_tcp_upgrade(headers: &HeaderMap) -> bool {
    let has_upgrade = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case(TUNNEL_PROTOCOL));
    let has_connection = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    has_upgrade && has_connection
}

async fn handle_peer_preview(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerPreviewRequest>,
) -> Response {
    if let Err(err) = authenticate(&fed, evidence, remote, &headers, None).await {
        return refusal_response(err);
    }
    let Some(backend) = fed.preview_backend() else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_PREVIEW_UNSUPPORTED"),
            "this peer daemon has no machine preview backend attached",
        );
        return errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal);
    };
    let daemon_id = match fed.daemon() {
        Ok(d) => DaemonIdentity::alone(d.info().id),
        Err(err) => return refusal_response(err),
    };
    let now = fed.now();
    match backend
        .resolve_preview(req.machine, req.port, req.instance, daemon_id, now)
        .await
    {
        Ok(preview) => {
            (StatusCode::OK, axum::Json(PeerPreviewEnvelope { preview })).into_response()
        }
        Err(err) => refusal_response(err),
    }
}

async fn handle_peer_tunnel(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    mut req: Request,
) -> Response {
    if let Err(err) = authenticate(&fed, evidence, remote, req.headers(), None).await {
        return refusal_response(err);
    }
    if let Err(refusal) = crate::tunnel_client::validate_hop_header(req.headers()) {
        return errors::raw(StatusCode::BAD_REQUEST, &refusal);
    }
    if !is_forge_tcp_upgrade(req.headers()) {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_TUNNEL_UPGRADE_REQUIRED"),
            format!("tunnel requires HTTP/1.1 Upgrade: {TUNNEL_PROTOCOL}"),
        );
        return errors::raw(StatusCode::UPGRADE_REQUIRED, &refusal);
    }
    let query = req.uri().query().unwrap_or("");
    let TunnelQuery {
        machine,
        port,
        instance,
        generation,
    } = match parse_tunnel_query(query) {
        Ok(parsed) => parsed,
        Err(refusal) => return errors::raw(StatusCode::BAD_REQUEST, &refusal),
    };
    let Some(backend) = fed.preview_backend() else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_PREVIEW_UNSUPPORTED"),
            "this peer daemon has no machine tunnel backend attached",
        );
        return errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal);
    };
    let daemon_id = match fed.daemon() {
        Ok(d) => DaemonIdentity::alone(d.info().id),
        Err(err) => return refusal_response(err),
    };
    if let Some(expected) = generation.as_deref()
        && let Err(err) = fed
            .verify_machine_generation_in_instance(&machine, instance.as_deref(), expected)
            .await
    {
        return refusal_response(err);
    }
    let now = fed.now();
    let (target_host, target_port) = match backend
        .resolve_tcp_target(machine.clone(), port, instance, generation, daemon_id, now)
        .await
    {
        Ok(target) => target,
        Err(err) => return refusal_response(err),
    };
    let guest_stream = match tokio::time::timeout(
        GUEST_DIAL_TIMEOUT,
        TcpStream::connect((target_host.as_str(), target_port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new("SW_MACHINE_GUEST_UNREACHABLE"),
                format!("cannot connect to {machine} at {target_host}:{target_port}: {err}"),
            );
            return errors::raw(StatusCode::BAD_GATEWAY, &refusal);
        }
        Err(_) => {
            let refusal = Refusal::new(
                Code::Timeout,
                Reason::new("SW_MACHINE_GUEST_UNREACHABLE"),
                format!("timed out connecting to {machine} at {target_host}:{target_port}"),
            );
            return errors::raw(StatusCode::GATEWAY_TIMEOUT, &refusal);
        }
    };

    let on_upgrade = hyper::upgrade::on(&mut req);
    fed.tunnels.spawn_owned(async move {
        match on_upgrade.await {
            Ok(upgraded) => {
                let mut peer_io = TokioIo::new(upgraded);
                let mut guest_io = guest_stream;
                let _ = tokio::io::copy_bidirectional(&mut peer_io, &mut guest_io).await;
            }
            Err(err) => {
                tracing::debug!(%machine, port, %err, "peer-tunnel.upgrade");
            }
        }
    });

    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, HeaderValue::from_static("upgrade"))
        .header(header::UPGRADE, HeaderValue::from_static(TUNNEL_PROTOCOL))
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) fn peer_tunnel_router(federation: Arc<Federation>) -> Router {
    Router::new()
        .route("/v1/peers/preview", post(handle_peer_preview))
        .route("/v1/peers/tunnel", get(handle_peer_tunnel))
        .with_state(federation)
}

pub(crate) fn peer_error_to_effect(owner: &str, err: PeerError) -> EffectError {
    match err {
        PeerError::Refused { status: 404, .. } => peers::failed(
            Code::Failed,
            Reason::new("SW_PEER_PREVIEW_UNSUPPORTED"),
            format!(
                "peer {owner} does not serve Tailnet preview tunneling yet (404); update swd on that host (make dev-install DEV_PROFILE=gates)"
            ),
        ),
        PeerError::Refused {
            code,
            reason: why,
            message,
            ..
        } => peers::failed(
            serde_json::from_value(serde_json::Value::String(code)).unwrap_or(Code::Failed),
            Reason::read(if why.is_empty() {
                reason::SW_PEER_UNREACHABLE.as_str().to_owned()
            } else {
                why
            }),
            message,
        ),
        other => EffectError {
            retryable: true,
            ..peers::failed(
                Code::AuthorityUnavailable,
                reason::SW_PEER_UNREACHABLE,
                format!("peer {owner} did not answer: {other}"),
            )
        },
    }
}

fn enrolled_target(
    view: Result<Vec<Peer>, EffectError>,
    owner: &str,
    unknown: Reason,
) -> Result<Peer, EffectError> {
    // A failed View read gives no evidence that the peer is absent.
    let peers = view.map_err(|err| EffectError {
        code: Code::AuthorityUnavailable,
        reason: reason::SW_PEER_UNREACHABLE,
        retryable: true,
        ..err
    })?;
    if let (peers::Standing::Enrolled, Some(peer)) = peers::standing(&peers, owner) {
        return Ok(peer.clone());
    }
    let reason = if peers.iter().any(|p| p.daemon == owner) {
        reason::SW_PEER_UNREACHABLE
    } else {
        unknown
    };
    Err(peers::failed(
        Code::AuthorityUnavailable,
        reason,
        format!("{owner} is not an enrolled peer on this daemon"),
    ))
}

impl Federation {
    pub(crate) async fn enrolled_peer_target(
        &self,
        owner: &str,
    ) -> Result<(Peer, String, String), EffectError> {
        self.enrolled_peer_target_with_reason(owner, reason::SW_PEER_UNREACHABLE)
            .await
    }

    pub(crate) async fn enrolled_peer_target_with_reason(
        &self,
        owner: &str,
        unknown: Reason,
    ) -> Result<(Peer, String, String), EffectError> {
        let daemon = self.daemon()?;
        let _ = self.node()?;
        let view = crate::capabilities::peers_now(self).await;
        let peer = enrolled_target(view, owner, unknown)?;
        let address = crate::sync::address_of(&peer)?;
        Ok((peer, address, daemon.info().id.to_string()))
    }

    /// Resolves a machine's preview URL on an enrolled remote peer daemon over Tailscale.
    pub async fn peer_preview(
        &self,
        owner: &str,
        machine: &str,
        port: u16,
        instance: Option<&str>,
    ) -> Result<PeerPreviewAnswer, EffectError> {
        let (peer, address, claim) = self.enrolled_peer_target(owner).await?;
        let node = self.node()?;
        let req = PeerPreviewRequest {
            machine: machine.to_owned(),
            port,
            instance: instance.map(str::to_owned),
        };
        let answer = node
            .client
            .preview_url(&address, &claim, &req, PREVIEW_TIMEOUT)
            .await
            .map_err(|e| peer_error_to_effect(owner, e))?;
        if answer.identity.node != peer.node {
            return Err(peers::failed(
                Code::AuthorityUnavailable,
                reason::SW_PEER_IDENTITY,
                format!(
                    "{owner} was answered by tailscale:{}, not enrolled tailscale:{}",
                    answer.identity.node, peer.node
                ),
            ));
        }
        if answer.body.port != port
            || answer.body.machine != machine
            || instance.is_some_and(|id| id != answer.body.provider_instance)
        {
            return Err(peers::failed(
                Code::AuthorityUnavailable,
                reason::SW_PEER_IDENTITY,
                "The peer answered for a different preview target.",
            ));
        }
        Ok(answer.body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct TunnelKey {
    owner: String,
    machine: String,
    port: u16,
    instance: Option<String>,
}

/// Manages local loopback TCP listeners (`127.0.0.1:<ephemeral>`) on the requesting host that
/// transparently tunnel browser/CLI traffic over the Tailnet peer link to a remote host's VM,
/// and owns all active server-side upgraded tunnel streams so daemon shutdown aborts them cleanly.
#[derive(Debug, Default)]
pub struct PeerTunnelHub {
    active: Mutex<BTreeMap<TunnelKey, u16>>,
    stop: Mutex<Option<watch::Receiver<bool>>>,
    tasks: Mutex<tokio::task::JoinSet<()>>,
}

impl PeerTunnelHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds the daemon shutdown signal so every active local tunnel stops cleanly on exit.
    pub fn attach_stop(&self, stop: watch::Receiver<bool>) {
        if let Ok(mut guard) = self.stop.lock() {
            *guard = Some(stop);
        }
    }

    /// Spawns a tunnel task owned by this hub's `JoinSet`, reaping finished entries first.
    pub(crate) fn spawn_owned<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Ok(mut set) = self.tasks.lock() {
            while set.try_join_next().is_some() {}
            set.spawn(fut);
        }
    }

    /// Aborts all owned tunnel listeners and active upgraded streams.
    pub fn abort_all(&self) {
        if let Ok(mut set) = self.tasks.lock() {
            set.abort_all();
        }
        if let Ok(mut active) = self.active.lock() {
            active.clear();
        }
    }

    /// Returns an active local `127.0.0.1:<port>` listener tunneling to `(owner, machine, port)`,
    /// creating one on demand if none is open yet.
    pub async fn ensure_tunnel(
        self: &Arc<Self>,
        federation: Arc<Federation>,
        owner: String,
        machine: String,
        port: u16,
        instance: Option<String>,
    ) -> Result<u16, EffectError> {
        let key = TunnelKey {
            owner: owner.clone(),
            machine: machine.clone(),
            port,
            instance: instance.clone(),
        };
        if let Ok(guard) = self.active.lock()
            && let Some(&local_port) = guard.get(&key)
        {
            return Ok(local_port);
        }

        // Bind strictly on loopback (127.0.0.1:0) so remote VMs are never exposed on the LAN.
        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            peers::failed(
                Code::Failed,
                Reason::new("SW_FORWARD_FAILED"),
                format!("bind local Tailnet tunnel listener: {err}"),
            )
        })?;
        let local_port = listener
            .local_addr()
            .map_err(|err| {
                peers::failed(
                    Code::Failed,
                    Reason::new("SW_FORWARD_FAILED"),
                    format!("read local Tailnet tunnel port: {err}"),
                )
            })?
            .port();

        if let Ok(mut guard) = self.active.lock() {
            if let Some(&existing) = guard.get(&key) {
                return Ok(existing);
            }
            guard.insert(key.clone(), local_port);
        }

        let stop = self.stop.lock().ok().and_then(|g| g.clone());
        let hub = Arc::clone(self);
        self.spawn_owned(async move {
            let mut stop_rx = stop;
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let accepted = match stop_rx.as_mut() {
                    Some(rx) => {
                        tokio::select! {
                            res = listener.accept() => res,
                            Some(_) = conns.join_next(), if !conns.is_empty() => continue,
                            _ = rx.wait_for(|v| *v) => break,
                        }
                    }
                    None => {
                        tokio::select! {
                            res = listener.accept() => res,
                            Some(_) = conns.join_next(), if !conns.is_empty() => continue,
                        }
                    }
                };
                let (mut inbound, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!(%machine, port, %err, "peer-tunnel.accept");
                        break;
                    }
                };
                let fed = federation.clone();
                let owner_c = owner.clone();
                let machine_c = machine.clone();
                let instance_c = instance.clone();
                conns.spawn(async move {
                    match fed
                        .open_peer_tunnel(&owner_c, &machine_c, port, instance_c.as_deref())
                        .await
                    {
                        Ok(mut upstream) => {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut upstream).await;
                        }
                        Err(err) => {
                            tracing::debug!(
                                owner = %owner_c,
                                machine = %machine_c,
                                port,
                                error = %err.message,
                                "peer-tunnel.dial"
                            );
                        }
                    }
                });
            }
            conns.abort_all();
            if let Ok(mut guard) = hub.active.lock() {
                guard.remove(&key);
            }
        });

        Ok(local_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_peers_view_is_retryable_even_when_the_view_reports_unknown() {
        let failure = peers::failed(
            Code::Failed,
            reason::SW_PEER_UNKNOWN,
            "the peers View: offline",
        );
        let err = enrolled_target(Err(failure), "peer", reason::SW_PEER_UNKNOWN).unwrap_err();
        assert_eq!(err.reason, reason::SW_PEER_UNREACHABLE);
        assert_eq!(err.code, Code::AuthorityUnavailable);
        assert!(err.retryable);
    }

    #[test]
    fn only_a_missing_seat_target_is_unknown() {
        let missing = enrolled_target(Ok(vec![]), "missing", reason::SW_PEER_UNKNOWN).unwrap_err();
        assert_eq!(missing.reason, reason::SW_PEER_UNKNOWN);
        let legacy =
            enrolled_target(Ok(vec![]), "missing", reason::SW_PEER_UNREACHABLE).unwrap_err();
        assert_eq!(legacy.reason, reason::SW_PEER_UNREACHABLE);
        let timeout = peer_error_to_effect(
            "offline",
            PeerError::Timeout {
                address: "peer.test".into(),
                limit: crate::seat::SEAT_STOP_TIMEOUT,
            },
        );
        assert_eq!(timeout.reason, reason::SW_PEER_UNREACHABLE);
        assert!(timeout.retryable);
    }

    #[test]
    fn parses_tunnel_query_and_percent_decodes_machine() {
        let q = parse_tunnel_query(
            "machine=firecracker%2Fint-9327&port=30000&instance=local&generation=res_1%3A4",
        )
        .expect("valid query");
        assert_eq!(q.machine, "firecracker/int-9327");
        assert_eq!(q.port, 30000);
        assert_eq!(q.instance.as_deref(), Some("local"));
        assert_eq!(q.generation.as_deref(), Some("res_1:4"));

        assert!(parse_tunnel_query("machine=int-1&port=0").is_err());
        assert!(parse_tunnel_query("port=30000").is_err());
    }

    #[test]
    fn hop_header_guard_blocks_chained_peer_tunnels() {
        use crate::tunnel_client::{INGRESS_HOP_HEADER, validate_hop_header};
        let mut headers = HeaderMap::new();
        assert_eq!(validate_hop_header(&headers).unwrap(), 0);
        headers.insert(INGRESS_HOP_HEADER, HeaderValue::from_static("1"));
        assert_eq!(validate_hop_header(&headers).unwrap(), 1);
        headers.insert(INGRESS_HOP_HEADER, HeaderValue::from_static("2"));
        let err = validate_hop_header(&headers).unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_INGRESS_HOP_LIMIT");
        headers.insert(INGRESS_HOP_HEADER, HeaderValue::from_static("bogus"));
        assert!(validate_hop_header(&headers).is_err());
    }

    #[test]
    fn recognizes_forge_tcp_upgrade_headers_and_maps_404_upgrade_hint() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        headers.insert(header::UPGRADE, HeaderValue::from_static("sw-tcp"));
        assert!(is_forge_tcp_upgrade(&headers));

        headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(!is_forge_tcp_upgrade(&headers));

        let err = peer_error_to_effect(
            "dmn_linux",
            PeerError::Refused {
                address: "https://linux.ts.net:7443/v1/peers/preview".into(),
                status: 404,
                code: "failed".into(),
                reason: "SW_REQUEST_ROUTE_UNKNOWN".into(),
                message: "not found".into(),
            },
        );
        assert_eq!(err.reason.as_str(), "SW_PEER_PREVIEW_UNSUPPORTED");
        assert!(err.message.contains("dev-install"));
    }
}
