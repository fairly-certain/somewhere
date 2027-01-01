//! Authenticated Tailscale HTTPS [`sw_peer_transport::PeerTransport`] implementation backed by
//! [`PeerClient`], plus the [`TransportTransfer`] adapter bridging any [`PeerTransport`] to
//! [`PeerTransferTransport`].

use std::time::Duration;

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use bytes::Bytes;
use sw_kernel::{Code, EffectError, EffectFuture, Reason};
use sw_peer_transport::{
    PeerIdentity, PeerRequest, PeerResponse, PeerStream, PeerTransport, RawIo,
};

use crate::client::{CLAIM_HEADER, PeerClient, REPLICATION_TIMEOUT};
use crate::peers;
use crate::transfer::reason as transfer_reason;
use crate::transfer_client::{
    PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport,
};
use crate::transport_client::{decode_http_error, effect_err};

/// Default maximum buffered response size for non-streaming [`TailscaleTransport::exchange`].
pub(crate) const DEFAULT_MAX_EXCHANGE_BYTES: usize = crate::blobs::MAX_BLOB_BYTES;
/// Bounded chunk queue depth between the `reqwest` body pump and [`ChannelStreamReader`].
const STREAM_CHANNEL_CAPACITY: usize = 8;

struct ChannelStreamReader {
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    pending: Bytes,
    _pump: tokio::task::JoinSet<()>,
}

impl tokio::io::AsyncRead for ChannelStreamReader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let take = this.pending.len().min(buf.remaining());
                let chunk = this.pending.split_to(take);
                buf.put_slice(&chunk);
                return std::task::Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                std::task::Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        this.pending = chunk.slice(take..);
                    }
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Some(Err(err))) => return std::task::Poll::Ready(Err(err)),
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ok(())),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

pub(crate) fn stream_from_receiver(
    status: StatusCode,
    headers: HeaderMap,
    rx: tokio::sync::mpsc::Receiver<std::io::Result<Bytes>>,
    pump: tokio::task::JoinSet<()>,
) -> PeerStream {
    PeerStream {
        status,
        headers,
        body: Box::pin(ChannelStreamReader {
            rx,
            pending: Bytes::new(),
            _pump: pump,
        }),
    }
}

/// Authenticated Tailscale HTTPS [`PeerTransport`] backed by [`PeerClient`].
///
/// Every request resolves the peer's tailnet name through `tailscaled`, verifies the
/// responding socket with `LocalApi::whois` (and pins `expected_node` when configured), and
/// attaches `Sw-Daemon` when `claim_daemon` is set.
#[derive(Debug, Clone)]
pub struct TailscaleTransport {
    client: PeerClient,
    address: String,
    expected_node: Option<String>,
    claim_daemon: Option<String>,
    timeout: Duration,
    identity: PeerIdentity,
}

impl TailscaleTransport {
    /// Builds a Tailscale transport targeting `address` with an optional pinned node ID and
    /// claimed local daemon ID.
    #[must_use]
    pub fn new(
        client: PeerClient,
        address: String,
        expected_node: Option<String>,
        claim_daemon: Option<String>,
    ) -> Self {
        let identity = PeerIdentity {
            daemon_id: String::new(),
            node_id: expected_node.clone().unwrap_or_default(),
            scheme: "tailscale".into(),
        };
        Self {
            client,
            address,
            expected_node,
            claim_daemon,
            timeout: REPLICATION_TIMEOUT,
            identity,
        }
    }

    /// Overrides the per-request timeout used by [`PeerTransport`] calls.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the verified remote daemon ID stored in [`PeerTransport::identity`].
    #[must_use]
    pub fn with_daemon_id(mut self, daemon_id: impl Into<String>) -> Self {
        self.identity.daemon_id = daemon_id.into();
        self
    }

    /// Sends one request and buffers its response up to `max_bytes`.
    pub async fn exchange_bounded(
        &self,
        req: PeerRequest,
        max_bytes: usize,
        timeout: Duration,
        failure_reason: Reason,
    ) -> Result<PeerResponse, EffectError> {
        let (mut resp, _) = self.send_raw(req, timeout, failure_reason.clone()).await?;
        let status = map_status(resp.status(), &failure_reason)?;
        let headers = copy_headers(resp.headers());
        if let Some(len) = resp.content_length()
            && len > max_bytes as u64
        {
            return Err(effect_err(
                Code::Failed,
                failure_reason,
                format!("peer response size {len} exceeds bound {max_bytes}"),
                false,
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            effect_err(
                Code::Failed,
                failure_reason.clone(),
                format!("peer response stream interrupted: {e}"),
                true,
            )
        })? {
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(effect_err(
                    Code::Failed,
                    failure_reason,
                    format!("peer response body exceeded bound {max_bytes} bytes"),
                    false,
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(PeerResponse {
            status,
            headers,
            body: Bytes::from(body),
        })
    }

    async fn send_raw(
        &self,
        req: PeerRequest,
        timeout: Duration,
        failure_reason: Reason,
    ) -> Result<(reqwest::Response, crate::peers::PeerIdentity), EffectError> {
        let base = self.client.base(&self.address).await.map_err(|e| {
            effect_err(
                Code::AuthorityUnavailable,
                peers::reason::SW_PEER_UNREACHABLE,
                format!("resolve peer address: {e}"),
                true,
            )
        })?;
        let url = format!("{base}{}", req.path_and_query);
        let method = reqwest::Method::from_bytes(req.method.as_str().as_bytes()).map_err(|e| {
            effect_err(
                Code::Failed,
                failure_reason.clone(),
                format!("invalid peer HTTP method: {e}"),
                false,
            )
        })?;
        let mut builder = self
            .client
            .http
            .request(method, &url)
            .version(reqwest::Version::HTTP_11)
            .timeout(timeout);
        if let Some(claim) = self.claim_daemon.as_deref()
            && !req.headers.contains_key(CLAIM_HEADER)
        {
            builder = builder.header(CLAIM_HEADER, claim);
        }
        for (name, value) in &req.headers {
            if let Ok(text) = value.to_str() {
                builder = builder.header(name.as_str(), text);
            }
        }
        if !req.body.is_empty() {
            builder = builder.body(req.body);
        }
        let resp = builder.send().await.map_err(|e| {
            effect_err(
                if e.is_timeout() {
                    Code::Timeout
                } else {
                    Code::AuthorityUnavailable
                },
                failure_reason.clone(),
                format!("peer request failed: {e}"),
                true,
            )
        })?;
        let remote = resp.remote_addr().ok_or_else(|| {
            effect_err(
                Code::AuthorityUnavailable,
                failure_reason.clone(),
                "peer connection had no remote address",
                false,
            )
        })?;
        let who = self
            .client
            .api
            .whois(remote)
            .await
            .map_err(|e| {
                effect_err(
                    Code::AuthorityUnavailable,
                    peers::reason::SW_PEER_IDENTITY,
                    format!("peer whois failed: {e}"),
                    false,
                )
            })?
            .identity();
        if let Some(expected) = self.expected_node.as_deref()
            && !peers::nodes_match(&who.node, expected)
        {
            return Err(effect_err(
                Code::AuthorityUnavailable,
                peers::reason::SW_PEER_IDENTITY,
                format!(
                    "peer tailnet node identity mismatch: got {}, expected {expected}",
                    who.node
                ),
                false,
            ));
        }
        Ok((resp, who))
    }
}

impl PeerTransport for TailscaleTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerResponse, EffectError>> {
        let timeout = self.timeout;
        Box::pin(async move {
            self.exchange_bounded(
                req,
                DEFAULT_MAX_EXCHANGE_BYTES,
                timeout,
                peers::reason::SW_PEER_UNREACHABLE,
            )
            .await
        })
    }

    fn exchange_stream<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerStream, EffectError>> {
        let timeout = self.timeout;
        Box::pin(async move {
            let (mut resp, _) = self
                .send_raw(req, timeout, peers::reason::SW_PEER_UNREACHABLE)
                .await?;
            let status = map_status(resp.status(), &peers::reason::SW_PEER_UNREACHABLE)?;
            let headers = copy_headers(resp.headers());
            let (tx, rx) = tokio::sync::mpsc::channel(STREAM_CHANNEL_CAPACITY);
            let mut pump = tokio::task::JoinSet::new();
            pump.spawn(async move {
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            if tx.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = tx
                                .send(Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionReset,
                                    format!("peer stream interrupted: {err}"),
                                )))
                                .await;
                            break;
                        }
                    }
                }
            });
            Ok(stream_from_receiver(status, headers, rx, pump))
        })
    }

    fn open_raw<'a>(&'a self, req: PeerRequest) -> EffectFuture<'a, Result<RawIo, EffectError>> {
        let timeout = self.timeout;
        Box::pin(async move {
            let (resp, _) = self
                .send_raw(req, timeout, peers::reason::SW_PEER_UNREACHABLE)
                .await?;
            let status = map_status(resp.status(), &peers::reason::SW_PEER_UNREACHABLE)?;
            if status != StatusCode::SWITCHING_PROTOCOLS {
                let body = resp.bytes().await.unwrap_or_default();
                return Err(decode_http_error(status, &body, "peer tunnel upgrade"));
            }
            let upgraded = resp.upgrade().await.map_err(|e| {
                effect_err(
                    Code::AuthorityUnavailable,
                    peers::reason::SW_PEER_UNREACHABLE,
                    format!("HTTP/1.1 upgrade failed: {e}"),
                    true,
                )
            })?;
            Ok(Box::pin(upgraded) as RawIo)
        })
    }

    fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    fn carrier(&self) -> &str {
        "tailscale"
    }
}

/// Adapter exposing any [`PeerTransport`] as a [`PeerTransferTransport`].
#[derive(Debug, Clone)]
pub struct TransportTransfer<T: PeerTransport>(pub T);

impl<T: PeerTransport> PeerTransferTransport for TransportTransfer<T> {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        Box::pin(async move {
            let resp = self
                .0
                .exchange(PeerRequest {
                    method: req.method,
                    path_and_query: req.path_and_query,
                    headers: req.headers,
                    body: Bytes::from(req.body),
                })
                .await?;
            Ok(PeerTransferHttpResponse {
                status: resp.status,
                headers: resp.headers,
                body: resp.body.to_vec(),
            })
        })
    }
}

impl PeerTransferTransport for TailscaleTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let max_bytes = DEFAULT_MAX_EXCHANGE_BYTES;
        let timeout = Duration::from_secs(120);
        Box::pin(async move {
            let resp = self
                .exchange_bounded(
                    PeerRequest {
                        method: req.method,
                        path_and_query: req.path_and_query,
                        headers: req.headers,
                        body: Bytes::from(req.body),
                    },
                    max_bytes,
                    timeout,
                    transfer_reason::SW_TRANSFER_REVOKED,
                )
                .await?;
            Ok(PeerTransferHttpResponse {
                status: resp.status,
                headers: resp.headers,
                body: resp.body.to_vec(),
            })
        })
    }
}

fn map_status(status: reqwest::StatusCode, reason: &Reason) -> Result<StatusCode, EffectError> {
    StatusCode::from_u16(status.as_u16()).map_err(|e| {
        effect_err(
            Code::Failed,
            reason.clone(),
            format!("invalid peer HTTP status: {e}"),
            false,
        )
    })
}

fn copy_headers(src: &reqwest::header::HeaderMap) -> HeaderMap {
    let mut dst = HeaderMap::new();
    for (k, v) in src {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_str().as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            dst.insert(name, val);
        }
    }
    dst
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    #[tokio::test]
    async fn stream_reader_propagates_upstream_errors_instead_of_eof() {
        let (tx, rx) = tokio::sync::mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let mut pump = tokio::task::JoinSet::new();
        pump.spawn(async move {
            let _ = tx.send(Ok(Bytes::from_static(b"hello "))).await;
            let _ = tx.send(Ok(Bytes::from_static(b"world"))).await;
            let _ = tx
                .send(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "upstream truncated",
                )))
                .await;
        });
        let mut stream = stream_from_receiver(StatusCode::OK, HeaderMap::new(), rx, pump);
        let mut small = [0u8; 4];
        let n1 = stream.body.read(&mut small).await.unwrap();
        assert_eq!(&small[..n1], b"hell");
        let n2 = stream.body.read(&mut small).await.unwrap();
        assert_eq!(&small[..n2], b"o ");
        let n3 = stream.body.read(&mut small).await.unwrap();
        assert_eq!(&small[..n3], &b"world"[..4]);
        let n4 = stream.body.read(&mut small).await.unwrap();
        assert_eq!(&small[..n4], b"d");
        let err = stream
            .body
            .read(&mut small)
            .await
            .expect_err("mid-stream failure must surface as Err, not Ok(0)");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        assert!(err.to_string().contains("upstream truncated"));
    }

    #[tokio::test]
    async fn stream_reader_returns_eof_after_clean_close() {
        let (tx, rx) = tokio::sync::mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let mut pump = tokio::task::JoinSet::new();
        pump.spawn(async move {
            let _ = tx.send(Ok(Bytes::from_static(b"ok"))).await;
        });
        let mut stream = stream_from_receiver(StatusCode::OK, HeaderMap::new(), rx, pump);
        let mut out = Vec::new();
        stream.body.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"ok");
    }
}
