//! Tailscale HTTPS [`PeerTransferTransport`] built directly on [`PeerClient`] with per-exchange
//! `tailscaled` `whois` verification and `Sw-Daemon` identity claiming.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use sw_kernel::{Code, EffectError, EffectFuture};

use crate::Federation;
use crate::client::{CLAIM_HEADER, PeerClient};
use crate::transfer::reason as transfer_reason;
use crate::transfer_client::{
    PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport,
};

const PEER_TRANSFER_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(120);
/// Upper bound on non-range responses (open/commit/error JSON) buffered into memory.
const MAX_CONTROL_RESPONSE_BYTES: usize = 1 << 20;
/// Upper bound on error JSON body buffered for a rejected range request.
const MAX_ERROR_RESPONSE_BYTES: usize = 64 << 10;

/// Extracts the requested `length` query parameter from a `GET .../ranges?...` path.
fn requested_range_length(method: &Method, path_and_query: &str) -> Option<u64> {
    if method != Method::GET {
        return None;
    }
    let (path, query) = path_and_query.split_once('?')?;
    if !path.ends_with("/ranges") {
        return None;
    }
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == "length").then(|| v.parse::<u64>().ok()).flatten()
    })
}

/// Authenticated Tailscale HTTPS transport speaking `/v1/peers/transfers/*` to one peer daemon.
#[derive(Debug, Clone)]
pub struct TailscalePeerTransferTransport {
    client: PeerClient,
    address: String,
    expected_node: Option<String>,
    claim_daemon: String,
}

impl TailscalePeerTransferTransport {
    /// Builds a transport targeting `address` (optionally pinning `expected_node` via `whois`).
    #[must_use]
    pub fn new(
        client: PeerClient,
        address: String,
        expected_node: Option<String>,
        claim_daemon: String,
    ) -> Self {
        Self {
            client,
            address,
            expected_node,
            claim_daemon,
        }
    }
}

impl PeerTransferTransport for TailscalePeerTransferTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let client = self.client.clone();
        let address = self.address.clone();
        let expected_node = self.expected_node.clone();
        let claim = self.claim_daemon.clone();
        Box::pin(async move {
            let base = client.base(&address).await.map_err(|e| EffectError {
                code: Code::Failed,
                reason: transfer_reason::SW_TRANSFER_UNSUPPORTED,
                message: format!("resolve peer transfer address: {e}"),
                chain: Vec::new(),
                retryable: true,
            })?;
            let url = format!("{base}{}", req.path_and_query);
            let range_limit = requested_range_length(&req.method, &req.path_and_query);
            let method =
                reqwest::Method::from_bytes(req.method.as_str().as_bytes()).map_err(|e| {
                    EffectError {
                        code: Code::Failed,
                        reason: transfer_reason::SW_TRANSFER_UNSUPPORTED,
                        message: format!("invalid peer transfer method: {e}"),
                        chain: Vec::new(),
                        retryable: false,
                    }
                })?;
            let mut builder = client
                .http
                .request(method, &url)
                .timeout(PEER_TRANSFER_EXCHANGE_TIMEOUT)
                .header(CLAIM_HEADER, claim);
            for (k, v) in &req.headers {
                if let Ok(s) = v.to_str() {
                    builder = builder.header(k.as_str(), s);
                }
            }
            if !req.body.is_empty() {
                builder = builder.body(req.body);
            }
            let mut resp = builder.send().await.map_err(|e| EffectError {
                code: Code::Failed,
                reason: transfer_reason::SW_TRANSFER_REVOKED,
                message: format!("peer transfer request failed: {e}"),
                chain: Vec::new(),
                retryable: true,
            })?;
            let remote = resp.remote_addr().ok_or_else(|| EffectError {
                code: Code::Failed,
                reason: transfer_reason::SW_TRANSFER_REVOKED,
                message: "peer transfer connection had no remote address".into(),
                chain: Vec::new(),
                retryable: false,
            })?;
            let who = client
                .api
                .whois(remote)
                .await
                .map_err(|e| EffectError {
                    code: Code::Failed,
                    reason: transfer_reason::SW_TRANSFER_REVOKED,
                    message: format!("peer transfer whois failed: {e}"),
                    chain: Vec::new(),
                    retryable: false,
                })?
                .identity();
            if let Some(exp) = expected_node.as_deref()
                && !crate::peers::nodes_match(&who.node, exp)
            {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: transfer_reason::SW_TRANSFER_REVOKED,
                    message: "peer transfer tailnet node identity mismatch".into(),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            let status = StatusCode::from_u16(resp.status().as_u16()).map_err(|e| EffectError {
                code: Code::Failed,
                reason: transfer_reason::SW_TRANSFER_INTEGRITY,
                message: format!("invalid peer HTTP status: {e}"),
                chain: Vec::new(),
                retryable: false,
            })?;
            let mut headers = HeaderMap::new();
            for (k, v) in resp.headers() {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_str().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    headers.insert(name, val);
                }
            }
            let max_bytes = match (status.is_success(), range_limit) {
                (true, Some(limit)) => usize::try_from(limit).unwrap_or(usize::MAX),
                (false, Some(_)) => MAX_ERROR_RESPONSE_BYTES,
                _ => MAX_CONTROL_RESPONSE_BYTES,
            };
            if let Some(len) = resp.content_length()
                && len > max_bytes as u64
            {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: transfer_reason::SW_TRANSFER_INTEGRITY,
                    message: format!("peer transfer response size {len} exceeds bound {max_bytes}"),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| EffectError {
                code: Code::Failed,
                reason: transfer_reason::SW_TRANSFER_REVOKED,
                message: format!("peer transfer stream interrupted: {e}"),
                chain: Vec::new(),
                retryable: true,
            })? {
                if body.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(EffectError {
                        code: Code::Failed,
                        reason: transfer_reason::SW_TRANSFER_INTEGRITY,
                        message: format!(
                            "peer transfer response body exceeded bound {max_bytes} bytes"
                        ),
                        chain: Vec::new(),
                        retryable: false,
                    });
                }
                body.extend_from_slice(&chunk);
            }
            Ok(PeerTransferHttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

impl Federation {
    /// Builds an authenticated Tailscale HTTPS transfer transport targeting an enrolled peer.
    pub fn peer_transfer_transport(
        &self,
        address: &str,
        expected_node: Option<String>,
    ) -> Result<TailscalePeerTransferTransport, EffectError> {
        let node = self.node()?;
        let claim = self
            .own_daemon_id()
            .map(|id| id.to_string())
            .ok_or_else(|| EffectError {
                code: Code::Failed,
                reason: transfer_reason::SW_TRANSFER_UNSUPPORTED,
                message: "local daemon identity is not ready".into(),
                chain: Vec::new(),
                retryable: false,
            })?;
        Ok(TailscalePeerTransferTransport::new(
            node.client.clone(),
            address.to_owned(),
            expected_node,
            claim,
        ))
    }
}
