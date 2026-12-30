//! Transport-neutral authenticated peer HTTP and raw stream interface.
//!
//! Decouples peer RPC, replication, streaming blobs, transfers, tunnels, and ordered
//! pre-sleep lifecycle announcements from any concrete carrier (Tailscale HTTPS, sovereign
//! Iroh QUIC, or in-process test routers).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use sw_kernel_types::{EffectError, EffectFuture};
use tokio::io::{AsyncRead, AsyncWrite};

/// Bidirectional async byte stream returned by [`PeerTransport::open_raw`].
pub trait AsyncIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> AsyncIo for T {}

impl fmt::Debug for dyn AsyncIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawIo(..)")
    }
}

/// Boxed bidirectional raw stream carried over an authenticated peer link.
pub type RawIo = Pin<Box<dyn AsyncIo>>;

/// Boxed streaming response body returned by [`PeerTransport::exchange_stream`].
pub type PeerBody = Pin<Box<dyn AsyncRead + Send + Unpin>>;

/// Carrier-verified identity of the peer daemon at the far end of a transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub daemon_id: String,
    pub node_id: String,
    pub scheme: String,
}

/// One HTTP-shaped request sent over an authenticated [`PeerTransport`].
pub struct PeerRequest {
    pub method: Method,
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl fmt::Debug for PeerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or(&self.path_and_query);
        f.debug_struct("PeerRequest")
            .field("method", &self.method)
            .field("path", &path)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Buffered HTTP-shaped response returned by [`PeerTransport::exchange`].
pub struct PeerResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl fmt::Debug for PeerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerResponse")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Streaming HTTP-shaped response returned by [`PeerTransport::exchange_stream`].
pub struct PeerStream {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: PeerBody,
}

impl fmt::Debug for PeerStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerStream")
            .field("status", &self.status)
            .finish()
    }
}

/// Authenticated transport speaking peer routes to one remote daemon.
pub trait PeerTransport: Send + Sync + fmt::Debug {
    /// Executes a request and returns its buffered status, headers, and body.
    fn exchange<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerResponse, EffectError>>;

    /// Executes a request and returns its status, headers, and unread streaming body.
    fn exchange_stream<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerStream, EffectError>>;

    /// Opens a raw bidirectional stream (for example via HTTP/1.1 `Upgrade: sw-tcp` or a
    /// multiplexed QUIC stream).
    fn open_raw<'a>(&'a self, req: PeerRequest) -> EffectFuture<'a, Result<RawIo, EffectError>>;

    /// Carrier-verified identity of the remote peer daemon.
    fn identity(&self) -> &PeerIdentity;

    /// Short carrier scheme identifier (for example `"tailscale"` or `"iroh"`).
    fn carrier(&self) -> &str;
}

impl<T: PeerTransport + ?Sized> PeerTransport for Arc<T> {
    fn exchange<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerResponse, EffectError>> {
        (**self).exchange(req)
    }

    fn exchange_stream<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerStream, EffectError>> {
        (**self).exchange_stream(req)
    }

    fn open_raw<'a>(&'a self, req: PeerRequest) -> EffectFuture<'a, Result<RawIo, EffectError>> {
        (**self).open_raw(req)
    }

    fn identity(&self) -> &PeerIdentity {
        (**self).identity()
    }

    fn carrier(&self) -> &str {
        (**self).carrier()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_request_debug_redacts_query_and_body() {
        let req = PeerRequest {
            method: Method::POST,
            path_and_query: "/v1/peers/tunnel?token=secret-value&machine=app".into(),
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"top-secret-payload"),
        };
        let rendered = format!("{req:?}");
        assert!(rendered.contains("/v1/peers/tunnel"));
        assert!(!rendered.contains("secret-value"));
        assert!(!rendered.contains("top-secret-payload"));
        assert!(rendered.contains("body_bytes: 18"));
    }

    #[test]
    fn peer_response_debug_omits_body_contents() {
        let resp = PeerResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(b"sensitive-bytes"),
        };
        let rendered = format!("{resp:?}");
        assert!(rendered.contains("200"));
        assert!(!rendered.contains("sensitive-bytes"));
        assert!(rendered.contains("body_bytes: 15"));
    }
}
