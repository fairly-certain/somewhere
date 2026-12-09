//! Bounded `sw-peers/1` QUIC multiplexed peer tunnel pilot (justified by `WX-04`).
//!
//! Eliminates both per-stream PQ TLS handshakes (`42 -> 1`) and cross-stream TCP
//! head-of-line blocking (`5.6x` WAN HMR degradation measured in `WX-04`) by multiplexing
//! port-forwarded streams directly over native QUIC bi-streams on `b"sw-peers/1"`, while
//! preserving HTTP/1.1 `Upgrade: sw-tcp` fallback on both Tailscale and `iroh` peers.
//!
//! Reuses the exact same admission, `PeerRoutes::enrolled_with_evidence`, duplicate-claim
//! `Quarantine`, `validate_hop_header` (`MAX_INGRESS_HOPS = 1`), machine generation pin,
//! and `PeerPreviewBackend::resolve_tcp_target` pipeline as HTTP/1.1 `Upgrade: sw-tcp`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use sw_contract as wire;
use sw_federation::{INGRESS_HOP_HEADER, PeerRoutes, validate_hop_header};
use sw_kernel::{Code, Reason, Refusal};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::auth::{AuthRefusal, CarrierAuthorizer};
use crate::io::QuicBiStream;
use crate::{APP_ERR_PROTOCOL, APP_ERR_QUOTA_EXCEEDED, APP_ERR_REVOKED};

/// 4-byte prefix distinguishing native QUIC multiplexed tunnel streams from HTTP/1.1
/// requests on `b"sw-peers/1"`.
pub const TUNNEL_STREAM_MAGIC: &[u8; 4] = b"SWT1";

/// Maximum serialized byte size of a tunnel stream request or response header (`4 KiB`).
pub const MAX_TUNNEL_HEADER_BYTES: usize = 4096;

/// Default maximum concurrent active QUIC tunnel streams permitted per peer (`<= 128`).
pub const DEFAULT_MAX_STREAMS_PER_PEER: usize = 128;

const TUNNEL_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const GUEST_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded JSON request header carried at the start of a native `sw-peers/1` QUIC tunnel stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicTunnelRequest {
    /// Claimed daemon ID (`dmn_...`), verified against the connection's `EndpointId`.
    pub claimed_daemon: String,
    /// Target machine name or `<context>/<machine>`.
    pub machine: String,
    /// Target guest TCP port (`1..=65535`).
    pub port: u16,
    /// Optional provider instance hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Optional machine resource generation pin (`<resource_id>:<generation>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// Ingress hop counter (must satisfy `hop_count <= MAX_INGRESS_HOPS = 1`).
    #[serde(default = "default_hop_count")]
    pub hop_count: u8,
}

fn default_hop_count() -> u8 {
    1
}

/// Framed JSON response header sent by the tunnel server before raw stream bytes flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicTunnelResponse {
    pub ok: bool,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl QuicTunnelResponse {
    fn ok() -> Self {
        Self {
            ok: true,
            status: StatusCode::OK.as_u16(),
            code: None,
            reason: None,
            message: None,
        }
    }

    fn refused(status: StatusCode, code: Code, reason: &Reason, message: String) -> Self {
        Self {
            ok: false,
            status: status.as_u16(),
            code: Some(format!("{code:?}")),
            reason: Some(reason.as_str().to_owned()),
            message: Some(message),
        }
    }

    fn from_refusal(status: StatusCode, refusal: &Refusal) -> Self {
        Self::refused(
            status,
            refusal.code,
            &refusal.reason,
            refusal.message.clone(),
        )
    }

    fn from_auth(auth: &AuthRefusal) -> Self {
        Self::refused(auth.status, auth.code, &auth.reason, auth.message.clone())
    }
}

/// Per-peer concurrent QUIC tunnel stream quota tracker.
#[derive(Debug)]
pub struct PeerStreamQuotas {
    max_per_peer: usize,
    peers: Mutex<HashMap<EndpointId, Arc<Semaphore>>>,
}

impl PeerStreamQuotas {
    /// Creates a quota table permitting at most `max_per_peer` concurrent tunnel streams per
    /// peer endpoint.
    #[must_use]
    pub fn new(max_per_peer: usize) -> Self {
        Self {
            max_per_peer: max_per_peer.max(1),
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Configured per-peer stream limit.
    #[must_use]
    pub fn max_per_peer(&self) -> usize {
        self.max_per_peer
    }

    /// Attempts to acquire one stream permit for `peer` without blocking.
    pub fn try_acquire(&self, peer: EndpointId) -> Option<OwnedSemaphorePermit> {
        let sem = {
            let mut map = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(
                map.entry(peer)
                    .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_peer))),
            )
        };
        sem.try_acquire_owned().ok()
    }

    /// Current active stream count for `peer`.
    #[must_use]
    pub fn active_for(&self, peer: EndpointId) -> usize {
        let map = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&peer).map_or(0, |sem| {
            self.max_per_peer.saturating_sub(sem.available_permits())
        })
    }
}

impl Default for PeerStreamQuotas {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_STREAMS_PER_PEER)
    }
}

/// Errors returned when dialing a bounded `sw-peers/1` QUIC multiplexed tunnel stream.
#[derive(Debug, thiserror::Error)]
pub enum TunnelClientError {
    #[error("tunnel request header exceeds {MAX_TUNNEL_HEADER_BYTES} bytes")]
    HeaderTooLarge,
    #[error("failed to serialize tunnel request: {0}")]
    Serialize(String),
    #[error("failed to open QUIC bi-stream: {0}")]
    StreamOpen(String),
    #[error("tunnel I/O error: {0}")]
    Io(String),
    #[error("invalid tunnel response header: {0}")]
    InvalidResponse(String),
    #[error("tunnel refused ({status} {reason}): {message}")]
    Refused {
        status: u16,
        code: String,
        reason: String,
        message: String,
    },
}

async fn write_framed_json<T: Serialize>(
    send: &mut SendStream,
    prefix: Option<&[u8]>,
    value: &T,
) -> Result<(), String> {
    let payload = serde_json::to_vec(value).map_err(|e| e.to_string())?;
    if payload.is_empty() || payload.len() > MAX_TUNNEL_HEADER_BYTES {
        return Err(format!(
            "framed header length {} outside 1..={MAX_TUNNEL_HEADER_BYTES}",
            payload.len()
        ));
    }
    let len = u16::try_from(payload.len()).map_err(|_| "header length overflow".to_owned())?;
    let mut buf = Vec::with_capacity(prefix.map_or(0, <[u8]>::len) + 2 + payload.len());
    if let Some(magic) = prefix {
        buf.extend_from_slice(magic);
    }
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&payload);
    send.write_all(&buf).await.map_err(|e| e.to_string())
}

async fn read_framed_json<T: serde::de::DeserializeOwned>(
    recv: &mut RecvStream,
) -> Result<T, String> {
    let mut len_buf = [0u8; 2];
    tokio::time::timeout(TUNNEL_HEADER_TIMEOUT, recv.read_exact(&mut len_buf))
        .await
        .map_err(|_| "timed out reading tunnel header length".to_owned())?
        .map_err(|e| e.to_string())?;
    let len = usize::from(u16::from_be_bytes(len_buf));
    if len == 0 || len > MAX_TUNNEL_HEADER_BYTES {
        return Err(format!(
            "tunnel header size {len} exceeds maximum {MAX_TUNNEL_HEADER_BYTES} bytes"
        ));
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(TUNNEL_HEADER_TIMEOUT, recv.read_exact(&mut payload))
        .await
        .map_err(|_| "timed out reading tunnel header body".to_owned())?
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&payload).map_err(|e| format!("invalid tunnel JSON header: {e}"))
}

async fn send_refusal_and_finish(
    mut send: SendStream,
    mut recv: RecvStream,
    resp: QuicTunnelResponse,
) {
    let _ = write_framed_json(&mut send, None, &resp).await;
    let _ = send.finish();
    let _ = recv.stop(APP_ERR_PROTOCOL);
}

fn validate_hop_count(hop_count: u8) -> Result<u8, Refusal> {
    let mut headers = HeaderMap::new();
    let header_name = HeaderName::from_static(INGRESS_HOP_HEADER);
    let value = HeaderValue::from_str(&hop_count.to_string()).map_err(|_| {
        Refusal::new(
            Code::Failed,
            Reason::new("SW_INGRESS_HOP_LIMIT"),
            "invalid hop_count value",
        )
    })?;
    headers.insert(header_name, value);
    validate_hop_header(&headers)
}

/// Handles one accepted `b"sw-peers/1"` native QUIC tunnel stream (after the 4-byte
/// `TUNNEL_STREAM_MAGIC` prefix has already been consumed).
pub(crate) async fn handle_quic_tunnel_stream(
    mut send: SendStream,
    mut recv: RecvStream,
    remote_id: EndpointId,
    remote_addr: Option<SocketAddr>,
    authorizer: Arc<CarrierAuthorizer>,
    quotas: Arc<PeerStreamQuotas>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let Some(_permit) = quotas.try_acquire(remote_id) else {
        let resp = QuicTunnelResponse::refused(
            StatusCode::TOO_MANY_REQUESTS,
            Code::Failed,
            &Reason::new("SW_TUNNEL_QUOTA_EXCEEDED"),
            format!(
                "peer tunnel concurrent stream quota ({}) exceeded",
                quotas.max_per_peer()
            ),
        );
        let _ = write_framed_json(&mut send, None, &resp).await;
        let _ = send.finish();
        let _ = recv.stop(APP_ERR_QUOTA_EXCEEDED);
        return;
    };

    let req: QuicTunnelRequest = match read_framed_json(&mut recv).await {
        Ok(req) => req,
        Err(msg) => {
            let resp = QuicTunnelResponse::refused(
                StatusCode::BAD_REQUEST,
                Code::Failed,
                &Reason::new("SW_REQUEST_QUERY"),
                msg,
            );
            send_refusal_and_finish(send, recv, resp).await;
            return;
        }
    };

    if *cancel_rx.borrow() {
        let _ = send.reset(APP_ERR_REVOKED);
        let _ = recv.stop(APP_ERR_REVOKED);
        return;
    }

    // 1. Validate hop limit via sw_federation::validate_hop_header (MAX_INGRESS_HOPS = 1).
    if let Err(refusal) = validate_hop_count(req.hop_count) {
        send_refusal_and_finish(
            send,
            recv,
            QuicTunnelResponse::from_refusal(StatusCode::BAD_REQUEST, &refusal),
        )
        .await;
        return;
    }

    // 2. Validate claimed daemon ID and run live per-stream peer authorization + quarantine +
    //    explicit owner-grant check + PeerRoutes::enrolled_with_evidence parity check.
    let claimed_wire: wire::DaemonId =
        match serde_json::from_value(serde_json::Value::String(req.claimed_daemon.clone())) {
            Ok(id) => id,
            Err(_) => {
                let resp = QuicTunnelResponse::refused(
                    StatusCode::FORBIDDEN,
                    Code::DecisionDenied,
                    &sw_federation::peers::reason::SW_PEER_UNKNOWN,
                    "tunnel request must include a valid claimed_daemon (dmn_...)".into(),
                );
                send_refusal_and_finish(send, recv, resp).await;
                return;
            }
        };

    let (_peer, evidence) = match authorizer
        .authorize_peer_stream(remote_id, Some(&req.claimed_daemon), remote_addr)
        .await
    {
        Ok(pair) => pair,
        Err(refusal) => {
            send_refusal_and_finish(send, recv, QuicTunnelResponse::from_auth(&refusal)).await;
            return;
        }
    };

    let fed = authorizer.federation();
    if let Err((err, _)) = PeerRoutes::new(Arc::clone(fed))
        .enrolled_with_evidence(&evidence, Some(&claimed_wire), None)
        .await
    {
        let refusal = Refusal::new(err.code, err.reason, err.message);
        let status = sw_transport::errors::status_of(&refusal);
        send_refusal_and_finish(
            send,
            recv,
            QuicTunnelResponse::from_refusal(status, &refusal),
        )
        .await;
        return;
    }

    // 3. Validate machine & port query fields.
    if req.machine.trim().is_empty() || req.port == 0 {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_REQUEST_QUERY"),
            "tunnel request must include a non-empty machine and port (1..=65535)",
        );
        send_refusal_and_finish(
            send,
            recv,
            QuicTunnelResponse::from_refusal(StatusCode::BAD_REQUEST, &refusal),
        )
        .await;
        return;
    }

    let Some(backend) = fed.preview_backend_for_carrier() else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_PREVIEW_UNSUPPORTED"),
            "this peer daemon has no machine tunnel backend attached",
        );
        send_refusal_and_finish(
            send,
            recv,
            QuicTunnelResponse::from_refusal(StatusCode::NOT_IMPLEMENTED, &refusal),
        )
        .await;
        return;
    };

    let daemon_id = match fed.daemon_identity() {
        Ok(id) => id,
        Err(err) => {
            let refusal = Refusal::new(err.code, err.reason, err.message);
            let status = sw_transport::errors::status_of(&refusal);
            send_refusal_and_finish(
                send,
                recv,
                QuicTunnelResponse::from_refusal(status, &refusal),
            )
            .await;
            return;
        }
    };

    // 4. Verify optional resource generation pin.
    if let Some(expected) = req.generation.as_deref()
        && let Err(err) = fed
            .verify_machine_generation_for_carrier(&req.machine, expected)
            .await
    {
        let refusal = Refusal::new(err.code, err.reason, err.message);
        let status = sw_transport::errors::status_of(&refusal);
        send_refusal_and_finish(
            send,
            recv,
            QuicTunnelResponse::from_refusal(status, &refusal),
        )
        .await;
        return;
    }

    // 5. Resolve guest TCP target via PeerPreviewBackend::resolve_tcp_target.
    let now = fed.clock_now();
    let (target_host, target_port) = match backend
        .resolve_tcp_target(
            req.machine.clone(),
            req.port,
            req.instance,
            req.generation,
            daemon_id,
            now,
        )
        .await
    {
        Ok(target) => target,
        Err(err) => {
            let refusal = Refusal::new(err.code, err.reason, err.message);
            let status = sw_transport::errors::status_of(&refusal);
            send_refusal_and_finish(
                send,
                recv,
                QuicTunnelResponse::from_refusal(status, &refusal),
            )
            .await;
            return;
        }
    };

    // 6. Dial target TCP endpoint with bounded timeout and TCP_NODELAY.
    let mut guest_stream = match tokio::time::timeout(
        GUEST_DIAL_TIMEOUT,
        TcpStream::connect((target_host.as_str(), target_port)),
    )
    .await
    {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            stream
        }
        Ok(Err(err)) => {
            let refusal = Refusal::new(
                Code::Failed,
                Reason::new("SW_MACHINE_GUEST_UNREACHABLE"),
                format!(
                    "cannot connect to {} at {target_host}:{target_port}: {err}",
                    req.machine
                ),
            );
            send_refusal_and_finish(
                send,
                recv,
                QuicTunnelResponse::from_refusal(StatusCode::BAD_GATEWAY, &refusal),
            )
            .await;
            return;
        }
        Err(_) => {
            let refusal = Refusal::new(
                Code::Timeout,
                Reason::new("SW_MACHINE_GUEST_UNREACHABLE"),
                format!(
                    "timed out connecting to {} at {target_host}:{target_port}",
                    req.machine
                ),
            );
            send_refusal_and_finish(
                send,
                recv,
                QuicTunnelResponse::from_refusal(StatusCode::GATEWAY_TIMEOUT, &refusal),
            )
            .await;
            return;
        }
    };

    if write_framed_json(&mut send, None, &QuicTunnelResponse::ok())
        .await
        .is_err()
    {
        let _ = send.reset(APP_ERR_PROTOCOL);
        let _ = recv.stop(APP_ERR_PROTOCOL);
        return;
    }

    // 7. Full-duplex bridge with QUIC half-close (finish) and immediate revocation teardown.
    let mut quic_io = QuicBiStream::new(send, recv);
    let cancelled = tokio::select! {
        res = tokio::io::copy_bidirectional(&mut quic_io, &mut guest_stream) => {
            if let Err(err) = res {
                tracing::debug!(machine = %req.machine, port = req.port, %err, "iroh-tunnel.copy");
            }
            quic_io.finish_send();
            false
        }
        _ = cancel_rx.wait_for(|cancelled| *cancelled) => {
            true
        }
    };
    if cancelled {
        quic_io.abort(APP_ERR_REVOKED);
        let _ = guest_stream.shutdown().await;
    }
}

/// Opens one bounded multiplexed QUIC tunnel stream over an established `b"sw-peers/1"`
/// connection.
pub async fn open_quic_tunnel(
    conn: &Connection,
    request: &QuicTunnelRequest,
) -> Result<QuicBiStream, TunnelClientError> {
    let encoded =
        serde_json::to_vec(request).map_err(|e| TunnelClientError::Serialize(e.to_string()))?;
    if encoded.len() > MAX_TUNNEL_HEADER_BYTES {
        return Err(TunnelClientError::HeaderTooLarge);
    }
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| TunnelClientError::StreamOpen(e.to_string()))?;
    write_framed_json(&mut send, Some(TUNNEL_STREAM_MAGIC), request)
        .await
        .map_err(TunnelClientError::Io)?;
    let resp: QuicTunnelResponse = read_framed_json(&mut recv)
        .await
        .map_err(TunnelClientError::InvalidResponse)?;
    if !resp.ok {
        let _ = send.finish();
        let _ = recv.stop(APP_ERR_PROTOCOL);
        return Err(TunnelClientError::Refused {
            status: resp.status,
            code: resp.code.unwrap_or_default(),
            reason: resp.reason.unwrap_or_default(),
            message: resp.message.unwrap_or_default(),
        });
    }
    Ok(QuicBiStream::new(send, recv))
}
