//! Direct sovereign `iroh` QUIC implementation of [`sw_peer_transport::PeerTransport`] (and
//! backwards-compatible [`sw_federation::PeerTransferTransport`]).
//!
//! Speaks `/v1/peers/*` over `sw-peers/1` QUIC bi-streams with zero public relay traffic, opens
//! upgraded `/v1/peers/tunnel` streams via HTTP/1.1 `Upgrade: sw-tcp` (`101 Switching Protocols`),
//! and maps `APP_ERR_REVOKED` connection teardown directly to `SW_TRANSFER_REVOKED`.

use axum::http::{HeaderMap, HeaderValue, Method, Request, header};
use bytes::Bytes;
use iroh::endpoint::{Connection, ConnectionError};
use sw_federation::client::CLAIM_HEADER;
use sw_federation::transfer::reason as transfer_reason;
use sw_federation::{PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport};
use sw_kernel_types::{Code, EffectError, EffectFuture, Reason};
use sw_peer_transport::{
    PeerIdentity, PeerRequest, PeerResponse, PeerStream, PeerTransport, RawIo,
};

use crate::client::{ClientStreamError, open_http_stream, open_upgrade_stream, send_http_request};
use crate::{APP_ERR_REVOKED, IROH_CARRIER, iroh_node_id};

const PEER_HOST_HEADER: &str = "peer.iroh.local";
const TUNNEL_UPGRADE_PROTOCOL: &str = "sw-tcp";

/// Backwards-compatible alias for [`IrohPeerTransport`].
pub type IrohPeerTransferTransport = IrohPeerTransport;

/// Authenticated `iroh` QUIC peer transport implementing [`PeerTransport`] and
/// [`PeerTransferTransport`].
#[derive(Debug, Clone)]
pub struct IrohPeerTransport {
    conn: Connection,
    claimed_daemon: String,
    identity: PeerIdentity,
}

impl IrohPeerTransport {
    /// Wraps an already-authenticated `sw-peers/1` QUIC [`Connection`] for `claimed_daemon`.
    #[must_use]
    pub fn new(conn: Connection, claimed_daemon: impl Into<String>) -> Self {
        let remote_id = conn.remote_id();
        Self {
            conn,
            claimed_daemon: claimed_daemon.into(),
            identity: PeerIdentity {
                daemon_id: String::new(),
                node_id: iroh_node_id(remote_id),
                scheme: IROH_CARRIER.to_owned(),
            },
        }
    }

    /// Records the verified remote peer daemon ID on [`Self::identity`].
    #[must_use]
    pub fn with_peer_daemon_id(mut self, daemon_id: impl Into<String>) -> Self {
        self.identity.daemon_id = daemon_id.into();
        self
    }

    /// Underlying `sw-peers/1` QUIC [`Connection`].
    #[must_use]
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Claimed local daemon ID sent in the `Sw-Daemon` header.
    #[must_use]
    pub fn claimed_daemon(&self) -> &str {
        &self.claimed_daemon
    }

    fn build_http_request(
        &self,
        method: Method,
        path_and_query: String,
        headers: &HeaderMap,
        body: Bytes,
    ) -> Result<Request<Bytes>, EffectError> {
        let mut builder = Request::builder().method(method).uri(path_and_query);
        if !headers.contains_key(header::HOST) {
            builder = builder.header(header::HOST, PEER_HOST_HEADER);
        }
        if !headers.contains_key(CLAIM_HEADER) {
            builder = builder.header(CLAIM_HEADER, &self.claimed_daemon);
        }
        for (k, v) in headers {
            builder = builder.header(k, v);
        }
        builder.body(body).map_err(|e| self.map_err(e))
    }

    fn is_revoked(&self) -> bool {
        matches!(
            self.conn.close_reason(),
            Some(ConnectionError::ApplicationClosed(app)) if app.error_code == APP_ERR_REVOKED
        )
    }

    fn map_err(&self, err: impl std::fmt::Display) -> EffectError {
        let revoked = self.is_revoked();
        EffectError {
            code: Code::Failed,
            reason: if revoked {
                transfer_reason::SW_TRANSFER_REVOKED
            } else {
                transfer_reason::SW_TRANSFER_UNSUPPORTED
            },
            message: format!("iroh peer exchange failed: {err}"),
            chain: Vec::new(),
            retryable: !revoked,
        }
    }

    fn map_upgrade_err(&self, err: ClientStreamError) -> EffectError {
        if self.is_revoked() {
            return self.map_err(err);
        }
        match err {
            ClientStreamError::UpgradeRefused {
                status,
                reason,
                message,
            } => {
                let code = match status {
                    403 => Code::DecisionDenied,
                    409 => Code::DuplicateIdentity,
                    503 => Code::AuthorityUnavailable,
                    504 => Code::Timeout,
                    _ => Code::Failed,
                };
                let reason = if reason.is_empty() {
                    transfer_reason::SW_TRANSFER_UNSUPPORTED
                } else {
                    Reason::read(reason)
                };
                EffectError {
                    code,
                    reason,
                    message,
                    chain: Vec::new(),
                    retryable: status == 429 || status == 503 || status == 504,
                }
            }
            other => self.map_err(other),
        }
    }
}

impl PeerTransport for IrohPeerTransport {
    fn carrier(&self) -> &str {
        IROH_CARRIER
    }

    fn identity(&self) -> &PeerIdentity {
        &self.identity
    }

    fn exchange<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerResponse, EffectError>> {
        let this = self.clone();
        Box::pin(async move {
            let http_req =
                this.build_http_request(req.method, req.path_and_query, &req.headers, req.body)?;
            let resp = send_http_request(&this.conn, http_req)
                .await
                .map_err(|e| this.map_err(e))?;
            Ok(PeerResponse {
                status: resp.status(),
                headers: resp.headers().clone(),
                body: resp.into_body(),
            })
        })
    }

    fn exchange_stream<'a>(
        &'a self,
        req: PeerRequest,
    ) -> EffectFuture<'a, Result<PeerStream, EffectError>> {
        let this = self.clone();
        Box::pin(async move {
            let http_req =
                this.build_http_request(req.method, req.path_and_query, &req.headers, req.body)?;
            let stream = open_http_stream(&this.conn, http_req)
                .await
                .map_err(|e| this.map_err(e))?;
            let status = stream.status();
            let headers = stream.headers().clone();
            Ok(PeerStream {
                status,
                headers,
                body: Box::pin(stream.into_body_reader()),
            })
        })
    }

    fn open_raw<'a>(&'a self, req: PeerRequest) -> EffectFuture<'a, Result<RawIo, EffectError>> {
        let this = self.clone();
        Box::pin(async move {
            let mut headers = req.headers;
            if !headers.contains_key(header::CONNECTION) {
                headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            }
            if !headers.contains_key(header::UPGRADE) {
                headers.insert(
                    header::UPGRADE,
                    HeaderValue::from_static(TUNNEL_UPGRADE_PROTOCOL),
                );
            }
            let http_req =
                this.build_http_request(req.method, req.path_and_query, &headers, req.body)?;
            let upgraded = open_upgrade_stream(&this.conn, http_req)
                .await
                .map_err(|e| this.map_upgrade_err(e))?;
            Ok(Box::pin(upgraded) as RawIo)
        })
    }
}

impl PeerTransferTransport for IrohPeerTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let this = self.clone();
        Box::pin(async move {
            let resp = PeerTransport::exchange(
                &this,
                PeerRequest {
                    method: req.method,
                    path_and_query: req.path_and_query,
                    headers: req.headers,
                    body: Bytes::from(req.body),
                },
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
