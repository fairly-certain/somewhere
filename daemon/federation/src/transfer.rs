//! Authenticated federated peer transfer data plane (`/v1/peers/transfers/...`, Phase 5).
//!
//! Serves bounded binary range streaming over both Tailscale HTTPS (`:7443`) and the sovereign
//! Iroh QUIC carrier (`sw-peers/1`) via `carrier::peer_app_with_clients`:
//! - `POST /v1/peers/transfers/sessions`: opens a short-lived, scope-bound, generation-bound
//!   session and issues an opaque `X-Sw-Transfer-Proof` (never placed in URLs, SQLite, or logs).
//! - `GET /v1/peers/transfers/{id}/ranges`: streams bounded verified binary ranges with live
//!   peer revocation interruption on every chunk.
//! - `PUT /v1/peers/transfers/{id}/ranges`: accepts bounded SHA-256-verified binary ranges into
//!   private staging.
//! - `POST /v1/peers/transfers/{id}/commit`: verifies final length/SHA-256 and commits atomically.
//! - `POST /v1/peers/transfers/{id}/abort`: cancels staging cleanly with zero orphaned files.

use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use jiff::SignedDuration;
use rand::Rng as _;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use sw_kernel::{Code, EffectError, Reason, Refusal};
use sw_transport::errors;
use tokio::sync::watch;

use crate::peer_evidence::authenticate;
use crate::{Federation, PeerEvidence};

pub(crate) use crate::transfer_types::{ActiveSession, PeerTransferSessions};
pub use crate::transfer_types::{
    DEFAULT_PEER_TRANSFER_CHUNK_BYTES, DEFAULT_PEER_TRANSFER_TTL_SECS,
    MAX_ACTIVE_PEER_TRANSFER_SESSIONS, MAX_PEER_TRANSFER_CHUNK_BYTES, MAX_PEER_TRANSFER_TTL_SECS,
    OpenedPeerTransfer, PeerTransferBackend, PeerTransferCommitReceipt, PeerTransferCommitRequest,
    PeerTransferDirection, PeerTransferOpenRequest, PeerTransferOpenResponse,
    PeerTransferRangeData, PeerTransferTarget, TRANSFER_CHUNK_SHA_HEADER, TRANSFER_EOF_HEADER,
    TRANSFER_PROOF_HEADER, TRANSFER_TOTAL_SIZE_HEADER, reason,
};

/// Sub-chunk size yielded by streamed range responses so mid-stream revocation aborts quickly.
const STREAM_YIELD_BYTES: usize = 64 * 1024;

impl Federation {
    /// Attaches the composition-root federated file/artefact transfer backend served on
    /// `/v1/peers/transfers/*`.
    pub fn set_transfer_backend(&self, backend: Arc<dyn PeerTransferBackend>) {
        let _ = self.transfer_backend.set(backend);
    }

    pub fn transfer_backend(&self) -> Option<&Arc<dyn PeerTransferBackend>> {
        self.transfer_backend.get()
    }
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::make_rng::<rand::rngs::StdRng>().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn transfer_refusal(status: StatusCode, reason_code: Reason, msg: impl Into<String>) -> Response {
    let refusal = Refusal::new(Code::Failed, reason_code, msg.into());
    errors::raw(status, &refusal)
}

fn effect_response(err: EffectError) -> Response {
    let refusal = Refusal::new(err.code, err.reason, err.message);
    let status = if refusal.reason == reason::SW_TRANSFER_REVOKED
        || refusal.reason == reason::SW_TRANSFER_NETWORK_FORBIDDEN
    {
        StatusCode::FORBIDDEN
    } else if refusal.reason == reason::SW_TRANSFER_RESUME_EXPIRED {
        StatusCode::GONE
    } else {
        errors::status_of(&refusal)
    };
    errors::raw(status, &refusal)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRangeQuery {
    offset: u64,
    length: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteRangeQuery {
    offset: u64,
    chunk_sha256: String,
}

fn extract_proof(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(TRANSFER_PROOF_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn authorize_session(
    fed: &Federation,
    session_id: &str,
    peer_daemon: &str,
    headers: &HeaderMap,
    expected_direction: Option<PeerTransferDirection>,
) -> Result<(ActiveSession, watch::Receiver<bool>), Box<Response>> {
    let Some(proof) = extract_proof(headers) else {
        return Err(Box::new(transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_REVOKED,
            "missing X-Sw-Transfer-Proof header",
        )));
    };
    let now = fed.now();
    let guard = fed
        .transfer_sessions
        .sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(session) = guard.get(session_id) else {
        return Err(Box::new(transfer_refusal(
            StatusCode::GONE,
            reason::SW_TRANSFER_RESUME_EXPIRED,
            "transfer session expired, revoked, or unknown",
        )));
    };
    if session.expires_at <= now {
        return Err(Box::new(transfer_refusal(
            StatusCode::GONE,
            reason::SW_TRANSFER_RESUME_EXPIRED,
            "transfer session expired",
        )));
    }
    if session.peer_daemon != peer_daemon || !ct_eq(&session.proof, proof) {
        return Err(Box::new(transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_REVOKED,
            "transfer proof does not match calling peer session",
        )));
    }
    if let Some(dir) = expected_direction
        && session.direction != dir
    {
        return Err(Box::new(transfer_refusal(
            StatusCode::BAD_REQUEST,
            reason::SW_TRANSFER_UNSUPPORTED,
            "transfer direction does not match opened session",
        )));
    }
    let rx = session.revoked_tx.subscribe();
    if *rx.borrow() {
        return Err(Box::new(transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_REVOKED,
            "peer transfer session was revoked",
        )));
    }
    Ok((session.clone(), rx))
}

async fn handle_open_session(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    axum::Json(req): axum::Json<PeerTransferOpenRequest>,
) -> Response {
    let (peer, _) = match authenticate(&fed, evidence, remote, &headers, None).await {
        Ok(ok) => ok,
        Err(err) => return effect_response(err),
    };
    if req.network_scope.trim().eq_ignore_ascii_case("local_only") {
        return transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_NETWORK_FORBIDDEN,
            "federated peer transfer is forbidden under local_only (--no-network) policy",
        );
    }
    let Some(backend) = fed.transfer_backend() else {
        return transfer_refusal(
            StatusCode::NOT_IMPLEMENTED,
            reason::SW_TRANSFER_UNSUPPORTED,
            "this peer daemon has no federated transfer backend attached",
        );
    };

    let now = fed.now();
    for (expired_id, expired_target) in fed.transfer_sessions.prune_expired(now) {
        let _ = backend.abort_session(&expired_id, &expired_target).await;
    }
    if fed.transfer_sessions.active_count() >= MAX_ACTIVE_PEER_TRANSFER_SESSIONS {
        return transfer_refusal(
            StatusCode::TOO_MANY_REQUESTS,
            reason::SW_TRANSFER_UNSUPPORTED,
            "too many active peer transfer sessions",
        );
    }

    let session_id = format!("ptx_{}", random_hex(12));
    let opened = match backend.open_session(&peer, &session_id, &req).await {
        Ok(o) => o,
        Err(err) => return effect_response(err),
    };
    let ttl_secs = req
        .ttl_secs
        .unwrap_or(DEFAULT_PEER_TRANSFER_TTL_SECS)
        .clamp(10, MAX_PEER_TRANSFER_TTL_SECS);
    let expires_at = now
        .checked_add(SignedDuration::from_secs(ttl_secs))
        .unwrap_or(now);
    let chunk_bytes = req
        .chunk_bytes
        .unwrap_or(DEFAULT_PEER_TRANSFER_CHUNK_BYTES)
        .min(opened.max_chunk_bytes.max(4096))
        .clamp(4096, MAX_PEER_TRANSFER_CHUNK_BYTES);
    let proof = random_hex(32);
    let (revoked_tx, _) = watch::channel(false);

    {
        let mut guard = fed
            .transfer_sessions
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            session_id.clone(),
            ActiveSession {
                peer_daemon: peer.daemon.to_string(),
                proof: proof.clone(),
                direction: req.direction,
                target: req.target,
                generation: opened.generation,
                chunk_bytes,
                expires_at,
                revoked_tx,
            },
        );
    }

    (
        StatusCode::OK,
        axum::Json(PeerTransferOpenResponse {
            session_id,
            transfer_proof: proof,
            direction: req.direction,
            chunk_bytes,
            expires_at: expires_at.to_string(),
            total_size: opened.total_size,
            sha256: opened.sha256,
            generation: opened.generation,
            mode: opened.mode,
        }),
    )
        .into_response()
}

async fn handle_read_range(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Query(query): Query<ReadRangeQuery>,
) -> Response {
    let (peer, _) = match authenticate(&fed, evidence, remote, &headers, None).await {
        Ok(ok) => ok,
        Err(err) => return effect_response(err),
    };
    let (session, revoked_rx) = match authorize_session(
        &fed,
        &session_id,
        &peer.daemon.to_string(),
        &headers,
        Some(PeerTransferDirection::Pull),
    ) {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    let Some(backend) = fed.transfer_backend() else {
        return transfer_refusal(
            StatusCode::NOT_IMPLEMENTED,
            reason::SW_TRANSFER_UNSUPPORTED,
            "no federated transfer backend attached",
        );
    };
    let want = query.length.clamp(1, session.chunk_bytes);
    let data = match backend
        .read_range(
            &session_id,
            &session.target,
            session.generation,
            query.offset,
            want,
        )
        .await
    {
        Ok(d) => d,
        Err(err) => return effect_response(err),
    };
    if *revoked_rx.borrow() {
        return transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_REVOKED,
            "peer was revoked before range transmission",
        );
    }

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(v) = HeaderValue::from_str(&data.bytes.len().to_string()) {
        resp_headers.insert(header::CONTENT_LENGTH, v);
    }
    if let Ok(v) = HeaderValue::from_str(&data.chunk_sha256) {
        resp_headers.insert(TRANSFER_CHUNK_SHA_HEADER, v);
    }
    if let Ok(v) = HeaderValue::from_str(&data.total_size.to_string()) {
        resp_headers.insert(TRANSFER_TOTAL_SIZE_HEADER, v);
    }
    resp_headers.insert(
        TRANSFER_EOF_HEADER,
        HeaderValue::from_static(if data.eof { "true" } else { "false" }),
    );

    // Stream in bounded 64 KiB slices checking live peer revocation on every slice!
    let raw = Bytes::from(data.bytes);
    let body = Body::new(RevokableSliceStream {
        raw,
        pos: 0,
        revoked_rx,
    });
    (StatusCode::OK, resp_headers, body).into_response()
}

struct RevokableSliceStream {
    raw: Bytes,
    pos: usize,
    revoked_rx: watch::Receiver<bool>,
}

impl hyper::body::Body for RevokableSliceStream {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if *this.revoked_rx.borrow() {
            return std::task::Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "SW_TRANSFER_REVOKED: peer revoked mid-stream",
            ))));
        }
        if this.pos >= this.raw.len() {
            return std::task::Poll::Ready(None);
        }
        let end = (this.pos + STREAM_YIELD_BYTES).min(this.raw.len());
        let slice = this.raw.slice(this.pos..end);
        this.pos = end;
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(slice))))
    }
}

async fn handle_write_range(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Query(query): Query<WriteRangeQuery>,
    body: Bytes,
) -> Response {
    let (peer, _) = match authenticate(&fed, evidence, remote, &headers, None).await {
        Ok(ok) => ok,
        Err(err) => return effect_response(err),
    };
    let (session, revoked_rx) = match authorize_session(
        &fed,
        &session_id,
        &peer.daemon.to_string(),
        &headers,
        Some(PeerTransferDirection::Push),
    ) {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    if body.len() as u64 > session.chunk_bytes {
        return transfer_refusal(
            StatusCode::PAYLOAD_TOO_LARGE,
            reason::SW_TRANSFER_UNSUPPORTED,
            format!(
                "range body {} exceeds negotiated chunk_bytes {}",
                body.len(),
                session.chunk_bytes
            ),
        );
    }
    let actual_sha = sha256_hex_bytes(&body);
    if actual_sha != query.chunk_sha256.trim().to_ascii_lowercase() {
        return transfer_refusal(
            StatusCode::BAD_REQUEST,
            reason::SW_TRANSFER_INTEGRITY,
            "uploaded range chunk SHA-256 mismatch",
        );
    }
    let Some(backend) = fed.transfer_backend() else {
        return transfer_refusal(
            StatusCode::NOT_IMPLEMENTED,
            reason::SW_TRANSFER_UNSUPPORTED,
            "no federated transfer backend attached",
        );
    };
    if *revoked_rx.borrow() {
        return transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_REVOKED,
            "peer revoked before range write",
        );
    }
    match backend
        .stage_write_range(
            &session_id,
            &session.target,
            session.generation,
            query.offset,
            body.to_vec(),
        )
        .await
    {
        Ok(()) => (
            StatusCode::OK,
            axum::Json(serde_json::json!({
                "bytes_written": body.len(),
                "chunk_sha256": actual_sha,
            })),
        )
            .into_response(),
        Err(err) => effect_response(err),
    }
}

async fn handle_commit_session(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    axum::Json(commit): axum::Json<PeerTransferCommitRequest>,
) -> Response {
    let (peer, _) = match authenticate(&fed, evidence, remote, &headers, None).await {
        Ok(ok) => ok,
        Err(err) => return effect_response(err),
    };
    let (session, revoked_rx) = match authorize_session(
        &fed,
        &session_id,
        &peer.daemon.to_string(),
        &headers,
        Some(PeerTransferDirection::Push),
    ) {
        Ok(ok) => ok,
        Err(resp) => return *resp,
    };
    let Some(backend) = fed.transfer_backend() else {
        return transfer_refusal(
            StatusCode::NOT_IMPLEMENTED,
            reason::SW_TRANSFER_UNSUPPORTED,
            "no federated transfer backend attached",
        );
    };
    if *revoked_rx.borrow() {
        return transfer_refusal(
            StatusCode::FORBIDDEN,
            reason::SW_TRANSFER_REVOKED,
            "peer revoked before commit",
        );
    }
    let result = backend
        .commit_session(&session_id, &session.target, session.generation, &commit)
        .await;
    match result {
        Ok(receipt) => {
            fed.transfer_sessions
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&session_id);
            (StatusCode::OK, axum::Json(receipt)).into_response()
        }
        Err(err) => {
            // Finding #5: clean up staged bytes on failed commit; keep the session handle intact
            // if backend abort fails so client /abort, expiry prune, or peer revocation can retry.
            if backend
                .abort_session(&session_id, &session.target)
                .await
                .is_ok()
            {
                fed.transfer_sessions
                    .sessions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&session_id);
            }
            effect_response(err)
        }
    }
}

async fn handle_abort_session(
    State(fed): State<Arc<Federation>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    evidence: Option<Extension<PeerEvidence>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Response {
    let (peer, _) = match authenticate(&fed, evidence, remote, &headers, None).await {
        Ok(ok) => ok,
        Err(err) => return effect_response(err),
    };
    let (session, _) =
        match authorize_session(&fed, &session_id, &peer.daemon.to_string(), &headers, None) {
            Ok(ok) => ok,
            Err(resp) => return *resp,
        };
    if let Some(backend) = fed.transfer_backend()
        && let Err(err) = backend.abort_session(&session_id, &session.target).await
    {
        return effect_response(err);
    }
    fed.transfer_sessions
        .sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&session_id);
    StatusCode::NO_CONTENT.into_response()
}

/// Builds the authenticated federated peer transfer sub-router merged into `carrier::peer_app`.
pub(crate) fn peer_transfer_router(federation: Arc<Federation>) -> Router {
    Router::new()
        .route("/v1/peers/transfers/sessions", post(handle_open_session))
        .route(
            "/v1/peers/transfers/{session_id}/ranges",
            get(handle_read_range).put(handle_write_range),
        )
        .route(
            "/v1/peers/transfers/{session_id}/commit",
            post(handle_commit_session),
        )
        .route(
            "/v1/peers/transfers/{session_id}/abort",
            post(handle_abort_session),
        )
        .with_state(federation)
}

#[cfg(test)]
#[path = "transfer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "transfer_edge_tests.rs"]
mod edge_tests;
