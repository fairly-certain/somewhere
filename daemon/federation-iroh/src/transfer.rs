//! Direct sovereign `iroh` QUIC implementation of [`sw_federation::PeerTransferTransport`].
//!
//! Speaks `/v1/peers/transfers/...` over `sw-peers/1` QUIC bi-streams with zero public relay
//! traffic and maps `APP_ERR_REVOKED` connection teardown directly to `SW_TRANSFER_REVOKED`.

use axum::http::Request;
use bytes::Bytes;
use iroh::endpoint::{Connection, ConnectionError};
use sw_federation::client::CLAIM_HEADER;
use sw_federation::transfer::reason as transfer_reason;
use sw_federation::{PeerTransferHttpRequest, PeerTransferHttpResponse, PeerTransferTransport};
use sw_kernel::{Code, EffectError, EffectFuture};

use crate::APP_ERR_REVOKED;
use crate::client::send_http_request;

/// Authenticated `iroh` QUIC peer transport implementing [`PeerTransferTransport`].
#[derive(Debug, Clone)]
pub struct IrohPeerTransferTransport {
    conn: Connection,
    claimed_daemon: String,
}

impl IrohPeerTransferTransport {
    /// Wraps an already-authenticated `sw-peers/1` QUIC [`Connection`] for `claimed_daemon`.
    #[must_use]
    pub fn new(conn: Connection, claimed_daemon: impl Into<String>) -> Self {
        Self {
            conn,
            claimed_daemon: claimed_daemon.into(),
        }
    }

    fn map_err(&self, err: impl std::fmt::Display) -> EffectError {
        let is_revoked = matches!(
            self.conn.close_reason(),
            Some(ConnectionError::ApplicationClosed(app)) if app.error_code == APP_ERR_REVOKED
        );
        EffectError {
            code: Code::Failed,
            reason: if is_revoked {
                transfer_reason::SW_TRANSFER_REVOKED
            } else {
                transfer_reason::SW_TRANSFER_UNSUPPORTED
            },
            message: format!("iroh peer transfer exchange failed: {err}"),
            chain: Vec::new(),
            retryable: !is_revoked,
        }
    }
}

impl PeerTransferTransport for IrohPeerTransferTransport {
    fn exchange<'a>(
        &'a self,
        req: PeerTransferHttpRequest,
    ) -> EffectFuture<'a, Result<PeerTransferHttpResponse, EffectError>> {
        let this = self.clone();
        Box::pin(async move {
            let mut builder = Request::builder()
                .method(req.method)
                .uri(req.path_and_query)
                .header(axum::http::header::HOST, "peer.iroh.local")
                .header(CLAIM_HEADER, &this.claimed_daemon);
            for (k, v) in &req.headers {
                builder = builder.header(k, v);
            }
            let http_req = builder
                .body(Bytes::from(req.body))
                .map_err(|e| this.map_err(e))?;
            let resp = send_http_request(&this.conn, http_req)
                .await
                .map_err(|e| this.map_err(e))?;
            Ok(PeerTransferHttpResponse {
                status: resp.status(),
                headers: resp.headers().clone(),
                body: resp.into_body().to_vec(),
            })
        })
    }
}
