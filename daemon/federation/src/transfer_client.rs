//! Federated peer transfer client and cross-host copy orchestrator (Phase 5).
//!
//! Streams bounded verified ranges between enrolled peer daemons over any authenticated
//! [`PeerTransferTransport`] (Tailscale HTTPS, sovereign Iroh QUIC `sw-peers/1`, or in-process
//! Axum router in tests) without buffering whole files in RAM:
//! - Linux-to-Mac container/machine copy (`copy_peer_to_peer`).
//! - Boat-to-Linux-to-Mac two-hop relay (`relay_reader_to_peer`).
//! - Strict `local_only` (`--no-network`) enforcement with zero network calls.
//! - Automatic `/abort` cleanup on mid-stream revocation or failure (zero orphaned staging).

use std::fmt;
use std::io::Read;

use axum::http::{HeaderMap, Method, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_kernel::{Code, EffectError, EffectFuture, Reason};

use crate::transfer::{
    DEFAULT_PEER_TRANSFER_CHUNK_BYTES, PeerTransferCommitReceipt, PeerTransferCommitRequest,
    PeerTransferDirection, PeerTransferOpenRequest, PeerTransferOpenResponse, PeerTransferTarget,
    TRANSFER_CHUNK_SHA_HEADER, TRANSFER_EOF_HEADER, TRANSFER_PROOF_HEADER,
    TRANSFER_TOTAL_SIZE_HEADER, reason,
};

/// Single HTTP exchange sent over an authenticated peer transport (Tailscale or Iroh QUIC).
pub struct PeerTransferHttpRequest {
    pub method: Method,
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl fmt::Debug for PeerTransferHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let base_path = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or(&self.path_and_query);
        f.debug_struct("PeerTransferHttpRequest")
            .field("method", &self.method)
            .field("path", &base_path)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Raw HTTP response returned by [`PeerTransferTransport`].
pub struct PeerTransferHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl fmt::Debug for PeerTransferHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerTransferHttpResponse")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Transport seam for speaking `/v1/peers/transfers/...` to one remote peer daemon.
pub trait PeerTransferTransport: Send + Sync + fmt::Debug {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>>;
}

/// Summary receipt returned by a completed cross-host peer copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossHostCopyReceipt {
    pub bytes_copied: u64,
    pub chunks_transferred: u32,
    pub sha256: String,
    pub mode: u32,
    pub route: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_generation: Option<u64>,
}

fn err_with(reason_code: Reason, msg: impl Into<String>) -> EffectError {
    EffectError {
        code: Code::Failed,
        reason: reason_code,
        message: msg.into(),
        chain: Vec::new(),
        retryable: false,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn check_peer_network_scope(network_scope: &str) -> Result<(), EffectError> {
    if network_scope.trim().eq_ignore_ascii_case("local_only") {
        return Err(err_with(
            reason::SW_TRANSFER_NETWORK_FORBIDDEN,
            "cross-host peer transfer is forbidden under local_only (--no-network) policy",
        ));
    }
    Ok(())
}

fn map_peer_http_error(status: StatusCode, body: &[u8], context: &str) -> EffectError {
    let text = String::from_utf8_lossy(body);
    let reason_code = if text.contains("SW_TRANSFER_REVOKED") || status == StatusCode::FORBIDDEN {
        reason::SW_TRANSFER_REVOKED
    } else if text.contains("SW_TRANSFER_NETWORK_FORBIDDEN") {
        reason::SW_TRANSFER_NETWORK_FORBIDDEN
    } else if text.contains("SW_TRANSFER_RESUME_EXPIRED") || status == StatusCode::GONE {
        reason::SW_TRANSFER_RESUME_EXPIRED
    } else if text.contains("SW_TRANSFER_INTEGRITY") {
        reason::SW_TRANSFER_INTEGRITY
    } else if text.contains("SW_TRANSFER_GENERATION_CHANGED") {
        reason::SW_TRANSFER_GENERATION_CHANGED
    } else {
        reason::SW_TRANSFER_UNSUPPORTED
    };
    err_with(
        reason_code,
        format!("{context} failed with HTTP {}", status.as_u16()),
    )
}

async fn open_remote_session(
    transport: &dyn PeerTransferTransport,
    req: &PeerTransferOpenRequest,
) -> Result<PeerTransferOpenResponse, EffectError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let body = serde_json::to_vec(req)
        .map_err(|e| err_with(reason::SW_TRANSFER_UNSUPPORTED, format!("encode open: {e}")))?;
    let resp = transport
        .exchange(PeerTransferHttpRequest {
            method: Method::POST,
            path_and_query: "/v1/peers/transfers/sessions".into(),
            headers,
            body,
        })
        .await?;
    if !resp.status.is_success() {
        return Err(map_peer_http_error(
            resp.status,
            &resp.body,
            "peer transfer open",
        ));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|e| err_with(reason::SW_TRANSFER_INTEGRITY, format!("decode open: {e}")))
}

async fn abort_remote_session(
    transport: &dyn PeerTransferTransport,
    session_id: &str,
    proof: &str,
) {
    let mut headers = HeaderMap::new();
    if let Ok(v) = axum::http::HeaderValue::from_str(proof) {
        headers.insert(TRANSFER_PROOF_HEADER, v);
    }
    let _ = transport
        .exchange(PeerTransferHttpRequest {
            method: Method::POST,
            path_and_query: format!("/v1/peers/transfers/{session_id}/abort"),
            headers,
            body: Vec::new(),
        })
        .await;
}

async fn push_remote_range(
    transport: &dyn PeerTransferTransport,
    session_id: &str,
    proof: &str,
    offset: u64,
    chunk: Vec<u8>,
    chunk_sha: &str,
) -> Result<(), EffectError> {
    let mut headers = HeaderMap::new();
    if let Ok(v) = axum::http::HeaderValue::from_str(proof) {
        headers.insert(TRANSFER_PROOF_HEADER, v);
    }
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/octet-stream"),
    );
    let resp = transport
        .exchange(PeerTransferHttpRequest {
            method: Method::PUT,
            path_and_query: format!(
                "/v1/peers/transfers/{session_id}/ranges?offset={offset}&chunk_sha256={chunk_sha}"
            ),
            headers,
            body: chunk,
        })
        .await?;
    if !resp.status.is_success() {
        return Err(map_peer_http_error(
            resp.status,
            &resp.body,
            "peer transfer write range",
        ));
    }
    Ok(())
}

async fn commit_remote_session(
    transport: &dyn PeerTransferTransport,
    session_id: &str,
    proof: &str,
    commit: &PeerTransferCommitRequest,
) -> Result<PeerTransferCommitReceipt, EffectError> {
    let mut headers = HeaderMap::new();
    if let Ok(v) = axum::http::HeaderValue::from_str(proof) {
        headers.insert(TRANSFER_PROOF_HEADER, v);
    }
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    let body = serde_json::to_vec(commit).map_err(|e| {
        err_with(
            reason::SW_TRANSFER_UNSUPPORTED,
            format!("encode commit: {e}"),
        )
    })?;
    let resp = transport
        .exchange(PeerTransferHttpRequest {
            method: Method::POST,
            path_and_query: format!("/v1/peers/transfers/{session_id}/commit"),
            headers,
            body,
        })
        .await?;
    if !resp.status.is_success() {
        return Err(map_peer_http_error(
            resp.status,
            &resp.body,
            "peer transfer commit",
        ));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|e| err_with(reason::SW_TRANSFER_INTEGRITY, format!("decode commit: {e}")))
}

/// Streams a regular file directly from `src_transport` (e.g. Linux container host) to
/// `dst_transport` (e.g. Mac Apple container host) in bounded SHA-256-verified chunks.
///
/// Automatically aborts both sessions on any error or mid-stream peer revocation.
#[allow(clippy::too_many_arguments)]
pub async fn copy_peer_to_peer(
    src_transport: &dyn PeerTransferTransport,
    src_target: PeerTransferTarget,
    dst_transport: &dyn PeerTransferTransport,
    dst_target: PeerTransferTarget,
    mode: Option<u32>,
    network_scope: &str,
    chunk_bytes: Option<u64>,
) -> Result<CrossHostCopyReceipt, EffectError> {
    check_peer_network_scope(network_scope)?;

    let src_open = open_remote_session(
        src_transport,
        &PeerTransferOpenRequest {
            direction: PeerTransferDirection::Pull,
            target: src_target,
            network_scope: network_scope.to_owned(),
            expected_size: None,
            expected_sha256: None,
            mode: None,
            chunk_bytes,
            ttl_secs: None,
        },
    )
    .await?;

    let effective_mode = match mode {
        Some(explicit) => explicit & 0o777,
        None => src_open
            .mode
            .map(|m| m & 0o777)
            .filter(|m| *m != 0)
            .unwrap_or(0o644),
    };
    let dst_open = match open_remote_session(
        dst_transport,
        &PeerTransferOpenRequest {
            direction: PeerTransferDirection::Push,
            target: dst_target,
            network_scope: network_scope.to_owned(),
            expected_size: src_open.total_size,
            expected_sha256: src_open.sha256.clone(),
            mode: Some(effective_mode),
            chunk_bytes: Some(src_open.chunk_bytes),
            ttl_secs: None,
        },
    )
    .await
    {
        Ok(d) => d,
        Err(err) => {
            abort_remote_session(
                src_transport,
                &src_open.session_id,
                &src_open.transfer_proof,
            )
            .await;
            return Err(err);
        }
    };

    let step = src_open
        .chunk_bytes
        .min(dst_open.chunk_bytes)
        .clamp(4096, DEFAULT_PEER_TRANSFER_CHUNK_BYTES);

    let copy_res: Result<(PeerTransferCommitReceipt, u32), EffectError> = async {
        let mut offset = 0u64;
        let mut chunks = 0u32;
        let mut hasher = Sha256::new();
        let expected_total = src_open.total_size;
        let mut observed_total: Option<u64> = None;
        loop {
            let mut headers = HeaderMap::new();
            if let Ok(v) = axum::http::HeaderValue::from_str(&src_open.transfer_proof) {
                headers.insert(TRANSFER_PROOF_HEADER, v);
            }
            let resp = src_transport
                .exchange(PeerTransferHttpRequest {
                    method: Method::GET,
                    path_and_query: format!(
                        "/v1/peers/transfers/{}/ranges?offset={offset}&length={step}",
                        src_open.session_id
                    ),
                    headers,
                    body: Vec::new(),
                })
                .await?;
            if !resp.status.is_success() {
                return Err(map_peer_http_error(
                    resp.status,
                    &resp.body,
                    "peer transfer read range",
                ));
            }
            let actual_sha = sha256_hex(&resp.body);
            if let Some(claimed) = resp
                .headers
                .get(TRANSFER_CHUNK_SHA_HEADER)
                .and_then(|v| v.to_str().ok())
                && claimed != actual_sha
            {
                return Err(err_with(
                    reason::SW_TRANSFER_INTEGRITY,
                    "peer range response chunk SHA-256 mismatch",
                ));
            }
            let eof = resp
                .headers
                .get(TRANSFER_EOF_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some("true");
            let total_hdr = resp
                .headers
                .get(TRANSFER_TOTAL_SIZE_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            if let Some(t) = total_hdr {
                if expected_total.is_some_and(|exp| exp != t)
                    || observed_total.is_some_and(|obs| obs != t)
                {
                    return Err(err_with(
                        reason::SW_TRANSFER_INTEGRITY,
                        "peer source total size changed mid-transfer",
                    ));
                }
                observed_total = Some(t);
            }

            hasher.update(&resp.body);
            let n = resp.body.len() as u64;
            if n > 0 || offset == 0 {
                push_remote_range(
                    dst_transport,
                    &dst_open.session_id,
                    &dst_open.transfer_proof,
                    offset,
                    resp.body,
                    &actual_sha,
                )
                .await?;
                chunks = chunks.saturating_add(1);
            }
            offset = offset.saturating_add(n);
            if eof
                || (total_hdr.is_some_and(|t| offset >= t) && (offset > 0 || total_hdr == Some(0)))
            {
                break;
            }
            if n == 0 {
                return Err(err_with(
                    reason::SW_TRANSFER_INTEGRITY,
                    "peer source returned empty non-EOF range",
                ));
            }
        }

        if let Some(exp_len) = expected_total.or(observed_total)
            && offset != exp_len
        {
            return Err(err_with(
                reason::SW_TRANSFER_INTEGRITY,
                format!("cross-host source truncated: read {offset} bytes, expected {exp_len}"),
            ));
        }

        let mut final_sha = String::with_capacity(64);
        for b in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(final_sha, "{b:02x}");
        }
        if let Some(exp) = &src_open.sha256
            && exp != &final_sha
        {
            return Err(err_with(
                reason::SW_TRANSFER_INTEGRITY,
                "cross-host source final SHA-256 mismatch",
            ));
        }
        let receipt = commit_remote_session(
            dst_transport,
            &dst_open.session_id,
            &dst_open.transfer_proof,
            &PeerTransferCommitRequest {
                expected_size: offset,
                expected_sha256: final_sha.clone(),
                mode: effective_mode,
            },
        )
        .await?;
        if receipt.size_bytes != offset || !receipt.sha256.eq_ignore_ascii_case(&final_sha) {
            return Err(err_with(
                reason::SW_TRANSFER_INTEGRITY,
                "destination commit receipt length or SHA-256 mismatch",
            ));
        }
        Ok((receipt, chunks))
    }
    .await;

    match copy_res {
        Ok((receipt, chunks)) => {
            abort_remote_session(
                src_transport,
                &src_open.session_id,
                &src_open.transfer_proof,
            )
            .await;
            Ok(CrossHostCopyReceipt {
                bytes_copied: receipt.size_bytes,
                chunks_transferred: chunks,
                sha256: receipt.sha256,
                mode: receipt.mode,
                route: "federated_peer_stream".into(),
                destination_generation: receipt.generation,
            })
        }
        Err(err) => {
            abort_remote_session(
                dst_transport,
                &dst_open.session_id,
                &dst_open.transfer_proof,
            )
            .await;
            abort_remote_session(
                src_transport,
                &src_open.session_id,
                &src_open.transfer_proof,
            )
            .await;
            Err(err)
        }
    }
}

/// Streams bytes from a local/cloud source reader (e.g. Boat sandbox pulled onto Linux) directly
/// into an enrolled remote peer (e.g. Mac) in bounded verified chunks, forming the two-hop
/// Boat-to-Linux-to-Mac relay without buffering the whole payload in RAM.
#[allow(clippy::too_many_arguments)]
pub async fn relay_reader_to_peer<R: Read>(
    reader: &mut R,
    dst_transport: &dyn PeerTransferTransport,
    dst_target: PeerTransferTarget,
    mode: u32,
    network_scope: &str,
    chunk_bytes: Option<u64>,
) -> Result<CrossHostCopyReceipt, EffectError> {
    check_peer_network_scope(network_scope)?;

    let dst_open = open_remote_session(
        dst_transport,
        &PeerTransferOpenRequest {
            direction: PeerTransferDirection::Push,
            target: dst_target,
            network_scope: network_scope.to_owned(),
            expected_size: None,
            expected_sha256: None,
            mode: Some(mode),
            chunk_bytes,
            ttl_secs: None,
        },
    )
    .await?;

    let step = dst_open
        .chunk_bytes
        .clamp(4096, DEFAULT_PEER_TRANSFER_CHUNK_BYTES) as usize;
    let outcome: Result<(PeerTransferCommitReceipt, u32), EffectError> = async {
        let mut offset = 0u64;
        let mut chunks = 0u32;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; step];
        loop {
            let mut filled = 0usize;
            while filled < step {
                match reader.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(err_with(
                            reason::SW_TRANSFER_INTEGRITY,
                            format!("relay source read failed: {e}"),
                        ));
                    }
                }
            }
            if filled == 0 && offset > 0 {
                break;
            }
            let slice = buf[..filled].to_vec();
            let csha = sha256_hex(&slice);
            hasher.update(&slice);
            push_remote_range(
                dst_transport,
                &dst_open.session_id,
                &dst_open.transfer_proof,
                offset,
                slice,
                &csha,
            )
            .await?;
            offset = offset.saturating_add(filled as u64);
            chunks = chunks.saturating_add(1);
            if filled == 0 {
                break;
            }
        }
        let mut final_sha = String::with_capacity(64);
        for b in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(final_sha, "{b:02x}");
        }
        let receipt = commit_remote_session(
            dst_transport,
            &dst_open.session_id,
            &dst_open.transfer_proof,
            &PeerTransferCommitRequest {
                expected_size: offset,
                expected_sha256: final_sha.clone(),
                mode,
            },
        )
        .await?;
        if receipt.size_bytes != offset || !receipt.sha256.eq_ignore_ascii_case(&final_sha) {
            return Err(err_with(
                reason::SW_TRANSFER_INTEGRITY,
                "destination commit receipt length or SHA-256 mismatch",
            ));
        }
        Ok((receipt, chunks))
    }
    .await;

    match outcome {
        Ok((receipt, chunks)) => Ok(CrossHostCopyReceipt {
            bytes_copied: receipt.size_bytes,
            chunks_transferred: chunks,
            sha256: receipt.sha256,
            mode: receipt.mode,
            route: "cloud_to_host_to_peer_relay".into(),
            destination_generation: receipt.generation,
        }),
        Err(err) => {
            abort_remote_session(
                dst_transport,
                &dst_open.session_id,
                &dst_open.transfer_proof,
            )
            .await;
            Err(err)
        }
    }
}
