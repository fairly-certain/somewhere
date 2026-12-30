//! Tailscale HTTPS [`PeerTransferTransport`] delegating directly to [`TailscaleTransport`].

use std::time::Duration;

use axum::http::Method;
use bytes::Bytes;
use sw_kernel::{Code, EffectError, EffectFuture};
use sw_peer_transport::PeerRequest;

use crate::Federation;
use crate::client::PeerClient;
use crate::transfer::reason as transfer_reason;
use crate::transfer_client::{
    PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport,
};
use crate::transport_client::TailscaleTransport;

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
    transport: TailscaleTransport,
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
            transport: TailscaleTransport::new(client, address, expected_node, Some(claim_daemon))
                .with_timeout(PEER_TRANSFER_EXCHANGE_TIMEOUT),
        }
    }

    /// Returns the underlying [`TailscaleTransport`].
    pub fn transport(&self) -> &TailscaleTransport {
        &self.transport
    }
}

impl PeerTransferTransport for TailscalePeerTransferTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let range_limit = requested_range_length(&req.method, &req.path_and_query);
        let max_bytes = range_limit
            .map(|limit| {
                usize::try_from(limit)
                    .unwrap_or(usize::MAX)
                    .max(MAX_ERROR_RESPONSE_BYTES)
            })
            .unwrap_or(MAX_CONTROL_RESPONSE_BYTES);
        Box::pin(async move {
            let resp = self
                .transport
                .exchange_bounded(
                    PeerRequest {
                        method: req.method,
                        path_and_query: req.path_and_query,
                        headers: req.headers,
                        body: Bytes::from(req.body),
                    },
                    max_bytes,
                    PEER_TRANSFER_EXCHANGE_TIMEOUT,
                    transfer_reason::SW_TRANSFER_REVOKED,
                )
                .await?;
            if resp.status.is_success()
                && let Some(limit) = range_limit
                && resp.body.len() > usize::try_from(limit).unwrap_or(usize::MAX)
            {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: transfer_reason::SW_TRANSFER_INTEGRITY,
                    message: format!(
                        "peer transfer response body exceeded requested range {limit} bytes"
                    ),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            if !resp.status.is_success()
                && range_limit.is_some()
                && resp.body.len() > MAX_ERROR_RESPONSE_BYTES
            {
                return Err(EffectError {
                    code: Code::Failed,
                    reason: transfer_reason::SW_TRANSFER_INTEGRITY,
                    message: format!(
                        "peer transfer error body exceeded bound {MAX_ERROR_RESPONSE_BYTES} bytes"
                    ),
                    chain: Vec::new(),
                    retryable: false,
                });
            }
            Ok(PeerTransferHttpResponse {
                status: resp.status,
                headers: resp.headers,
                body: resp.body.to_vec(),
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
