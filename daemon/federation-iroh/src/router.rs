//! 3-ALPN QUIC accept loop and unified HTTP/1.1 (+ `Upgrade: sw-tcp`) stream dispatcher.
//!
//! Security invariants enforced on every accepted connection and stream:
//! 1. Full 1-RTT TLS 1.3 handshake required — any stream reporting
//!    [`iroh::endpoint::RecvStream::is_0rtt`] is immediately reset/stopped before reading a
//!    single byte, and no request is dispatched until `handshake_completed()` succeeds.
//! 2. Per-stream AND per-HTTP-request re-authorization against live `peers_now_cached`
//!    (`sw-hello/1`, `sw-peers/1`) or uncached [`ClientDevices`] (`sw-client/1`).
//! 3. `sw-hello/1` serves ONLY `GET /v1/peers/hello` (every other route returns `403`).
//! 4. `PeerRoutes` (`peer_router`, served on `sw-hello/1` and `sw-peers/1`) and `ClientRoutes`
//!    (`remote_client_router`, served on `sw-client/1`) remain strictly separate [`Router`]s
//!    and are never merged.
//! 5. Per-peer concurrent stream quotas ([`PeerStreamQuotas`]) are enforced on every
//!    `sw-peers/1` bi-stream before dispatching to `peer_router` (including upgraded
//!    `/v1/peers/tunnel` streams).
//! 6. Every active connection is registered in [`ConnectionRegistry`]; revocation immediately
//!    cancels active HTTP/SSE/tunnel streams and calls `conn.close()`.

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use hyper::body::Incoming as HyperIncoming;
use hyper::server::conn::http1;
use hyper::service::{Service as HyperService, service_fn};
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use iroh::EndpointId;
use iroh::endpoint::{Connection, Endpoint, RecvStream, SendStream};
use sw_kernel_types::{Code, Reason, Refusal};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::auth::CarrierAuthorizer;
use crate::io::QuicBiStream;
use crate::p256_client::{P256ClientMode, serve_p256_request};
use crate::quotas::PeerStreamQuotas;
use crate::registry::{ConnectionRegistry, ConnectionSubject};
use crate::{
    ALPN_SW_CLIENT_V1, ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1, APP_ERR_PROTOCOL, APP_ERR_REVOKED,
    APP_ERR_UNAUTHORIZED, APP_ERR_ZERO_RTT_REJECTED,
};

pub(crate) const SYNTHETIC_REMOTE_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

/// Serves incoming `iroh` connections across `sw-hello/1`, `sw-peers/1`, and `sw-client/1`
/// until `stop` becomes `true`.
#[derive(Clone)]
pub struct IrohCarrierRouter {
    authorizer: Arc<CarrierAuthorizer>,
    registry: Arc<ConnectionRegistry>,
    quotas: Arc<PeerStreamQuotas>,
    peer_router: Router,
    remote_client_router: Option<Router>,
    p256_clients: Option<P256ClientMode>,
}

impl std::fmt::Debug for IrohCarrierRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohCarrierRouter")
            .field(
                "has_remote_client_router",
                &self.remote_client_router.is_some(),
            )
            .field("max_streams_per_peer", &self.quotas.max_per_peer())
            .finish_non_exhaustive()
    }
}

impl IrohCarrierRouter {
    /// Builds a carrier router over strictly separate `peer_router` (`sw_federation::peer_app`)
    /// and optional `remote_client_router` (`sw_transport::remote_client_app`).
    #[must_use]
    pub fn new(
        authorizer: Arc<CarrierAuthorizer>,
        registry: Arc<ConnectionRegistry>,
        quotas: Arc<PeerStreamQuotas>,
        peer_router: Router,
        remote_client_router: Option<Router>,
    ) -> Self {
        Self {
            authorizer,
            registry,
            quotas,
            peer_router,
            remote_client_router,
            p256_clients: None,
        }
    }

    /// Serves P-256 controllers on `sw-client/1` whose endpoint is not itself enrolled: the
    /// pairing redemption, and requests channel-bound to the connection's TLS exporter.
    #[must_use]
    pub fn with_p256_clients(mut self, mode: Option<P256ClientMode>) -> Self {
        self.p256_clients = mode;
        self
    }

    /// Whether a refused `sw-client/1` endpoint may still speak as a P-256 controller.
    fn p256_fallback(&self, refusal: &crate::auth::AuthRefusal) -> bool {
        self.p256_clients.is_some()
            && refusal.reason == sw_transport::client_devices::SW_CLIENT_DEVICE_UNKNOWN
    }

    /// Runs the accept loop on `endpoint` until `stop` signals `true` or the endpoint closes.
    pub async fn serve(self, endpoint: Endpoint, mut stop: watch::Receiver<bool>) {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.wait_for(|s| *s) => {
                    break;
                }
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        break;
                    };
                    let router = self.clone();
                    conns.spawn(async move {
                        let Ok(accepting) = incoming.accept() else {
                            return;
                        };
                        // Reject 0-RTT early data unconditionally: trap any stream opened before
                        // full 1-RTT TLS 1.3 handshake completion and reset it with 425, while
                        // never dispatching any request until `handshake_completed()` succeeds.
                        let zrtt = accepting.into_0rtt();
                        let mut hs = std::pin::pin!(zrtt.handshake_completed());
                        let mut first_1rtt_stream = None;
                        let conn = loop {
                            tokio::select! {
                                biased;
                                accepted = zrtt.accept_bi() => {
                                    match accepted {
                                        Ok((mut send, mut recv)) if recv.is_0rtt() => {
                                            let _ = send.reset(APP_ERR_ZERO_RTT_REJECTED);
                                            let _ = recv.stop(APP_ERR_ZERO_RTT_REJECTED);
                                        }
                                        Ok((send, recv)) => {
                                            first_1rtt_stream = Some((send, recv));
                                            match hs.await {
                                                Ok(conn) => break conn,
                                                Err(_) => return,
                                            }
                                        }
                                        Err(_) => return,
                                    }
                                }
                                res = &mut hs => {
                                    match res {
                                        Ok(conn) => break conn,
                                        Err(_) => return,
                                    }
                                }
                            }
                        };
                        router.handle_connection(conn, first_1rtt_stream).await;
                    });
                }
            }
            while conns.try_join_next().is_some() {}
        }
        self.registry.close_all(b"carrier shutdown");
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    }

    async fn handle_connection(
        self,
        conn: Connection,
        mut pending_stream: Option<(SendStream, RecvStream)>,
    ) {
        let alpn = conn.alpn().to_vec();
        let remote_id = conn.remote_id();
        let remote_addr = direct_remote_addr(&conn);

        let subject = if alpn.as_slice() == ALPN_SW_HELLO_V1 {
            if self
                .authorizer
                .authorize_hello_stream(remote_id, remote_addr)
                .await
                .is_err()
            {
                conn.close(APP_ERR_REVOKED, b"peer revoked");
                return;
            }
            ConnectionSubject::Hello
        } else if alpn.as_slice() == ALPN_SW_PEERS_V1 {
            match self
                .authorizer
                .authorize_peer_stream(remote_id, None, remote_addr)
                .await
            {
                Ok((peer, _)) => ConnectionSubject::PeerDaemon {
                    daemon_id: peer.daemon,
                },
                Err(refusal) => {
                    conn.close(refusal.quic_code, refusal.message.as_bytes());
                    return;
                }
            }
        } else if alpn.as_slice() == ALPN_SW_CLIENT_V1 {
            match self
                .authorizer
                .authorize_client_stream(remote_id, remote_addr)
                .await
            {
                Ok((device, _)) => ConnectionSubject::ClientDevice {
                    device_id: device.device_id,
                    device_key: device.device_key,
                },
                // Each request proves its controller key; the guard looks it up every time.
                Err(refusal) if self.p256_fallback(&refusal) => ConnectionSubject::ClientDevice {
                    device_id: format!("p256-controller:{remote_id}"),
                    device_key: String::new(),
                },
                Err(refusal) => {
                    conn.close(refusal.quic_code, refusal.message.as_bytes());
                    return;
                }
            }
        } else {
            conn.close(APP_ERR_PROTOCOL, b"unsupported ALPN");
            return;
        };

        let mut exported = [0u8; 32];
        let exporter = conn
            .export_keying_material(
                &mut exported,
                sw_transport::seat_crypto::TAILNET_EXPORTER_LABEL,
                &[],
            )
            .ok()
            .map(|()| exported);
        let cancel_rx = self.registry.register(&conn, subject);
        let mut loop_cancel = cancel_rx.clone();
        let mut streams = JoinSet::new();

        if let Some((mut send, mut recv)) = pending_stream.take() {
            if recv.is_0rtt() {
                let _ = send.reset(APP_ERR_ZERO_RTT_REJECTED);
                let _ = recv.stop(APP_ERR_ZERO_RTT_REJECTED);
            } else {
                let router = self.clone();
                let alpn = alpn.clone();
                let stream_cancel = cancel_rx.clone();
                streams.spawn(async move {
                    router
                        .dispatch_bi_stream(
                            &alpn,
                            remote_id,
                            remote_addr,
                            exporter,
                            (send, recv),
                            stream_cancel,
                        )
                        .await;
                });
            }
        }

        loop {
            tokio::select! {
                _ = loop_cancel.wait_for(|c| *c) => {
                    break;
                }
                accepted = conn.accept_bi() => {
                    let Ok((mut send, mut recv)) = accepted else {
                        break;
                    };
                    // Reject 0-RTT early data unconditionally on all streams.
                    if recv.is_0rtt() {
                        let _ = send.reset(APP_ERR_ZERO_RTT_REJECTED);
                        let _ = recv.stop(APP_ERR_ZERO_RTT_REJECTED);
                        continue;
                    }
                    let router = self.clone();
                    let alpn = alpn.clone();
                    let stream_cancel = cancel_rx.clone();
                    streams.spawn(async move {
                        router
                            .dispatch_bi_stream(
                                &alpn,
                                remote_id,
                                remote_addr,
                                exporter,
                                (send, recv),
                                stream_cancel,
                            )
                            .await;
                    });
                }
            }
            while streams.try_join_next().is_some() {}
        }

        streams.abort_all();
        while streams.join_next().await.is_some() {}
    }

    async fn dispatch_bi_stream(
        self,
        alpn: &[u8],
        remote_id: EndpointId,
        remote_addr: Option<SocketAddr>,
        exporter: Option<[u8; 32]>,
        (mut send, mut recv): (SendStream, RecvStream),
        cancel_rx: watch::Receiver<bool>,
    ) {
        let connect_addr = remote_addr.unwrap_or(SYNTHETIC_REMOTE_ADDR);
        if alpn == ALPN_SW_HELLO_V1 {
            if let Err(refusal) = self
                .authorizer
                .authorize_hello_stream(remote_id, remote_addr)
                .await
            {
                let _ = send.reset(refusal.quic_code);
                let _ = recv.stop(refusal.quic_code);
                return;
            }
            let authorizer = Arc::clone(&self.authorizer);
            let peer_router = self.peer_router;
            serve_http_over(
                QuicBiStream::new(send, recv),
                false,
                false,
                cancel_rx,
                move |mut req| {
                    let authorizer = Arc::clone(&authorizer);
                    let peer_router = peer_router.clone();
                    async move {
                        if req.method() != Method::GET || req.uri().path() != "/v1/peers/hello" {
                            let refusal = Refusal::new(
                                Code::DecisionDenied,
                                Reason::new("SW_PEER_HELLO_ONLY"),
                                "sw-hello/1 serves only GET /v1/peers/hello",
                            );
                            return sw_transport::errors::raw(StatusCode::FORBIDDEN, &refusal);
                        }
                        let evidence = match authorizer
                            .authorize_hello_stream(remote_id, remote_addr)
                            .await
                        {
                            Ok(ev) => ev,
                            Err(refusal) => return refusal.into_http_response(),
                        };
                        req.extensions_mut().insert(ConnectInfo(connect_addr));
                        req.extensions_mut().insert(evidence);
                        call_axum(peer_router, req).await
                    }
                },
            )
            .await;
        } else if alpn == ALPN_SW_PEERS_V1 {
            if let Err(refusal) = self
                .authorizer
                .authorize_peer_stream(remote_id, None, remote_addr)
                .await
            {
                let _ = send.reset(refusal.quic_code);
                let _ = recv.stop(refusal.quic_code);
                return;
            }
            let Some(permit) = self.quotas.try_acquire(remote_id) else {
                let max_per_peer = self.quotas.max_per_peer();
                serve_http_over(
                    QuicBiStream::new(send, recv),
                    false,
                    false,
                    cancel_rx,
                    move |_| async move {
                        let refusal = Refusal::new(
                            Code::Failed,
                            Reason::new("SW_TUNNEL_QUOTA_EXCEEDED"),
                            format!(
                                "peer tunnel concurrent stream quota ({max_per_peer}) exceeded"
                            ),
                        );
                        sw_transport::errors::raw(StatusCode::TOO_MANY_REQUESTS, &refusal)
                    },
                )
                .await;
                return;
            };
            let authorizer = Arc::clone(&self.authorizer);
            let peer_router = self.peer_router;
            serve_http_over(
                QuicBiStream::new(send, recv).with_permit(permit),
                true,
                true,
                cancel_rx,
                move |mut req| {
                    let authorizer = Arc::clone(&authorizer);
                    let peer_router = peer_router.clone();
                    async move {
                        let claimed = req
                            .headers()
                            .get("Sw-Daemon")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let (_, evidence) = match authorizer
                            .authorize_peer_stream(remote_id, claimed.as_deref(), remote_addr)
                            .await
                        {
                            Ok(pair) => pair,
                            Err(refusal) => return refusal.into_http_response(),
                        };
                        req.extensions_mut().insert(ConnectInfo(connect_addr));
                        req.extensions_mut().insert(evidence);
                        call_axum(peer_router, req).await
                    }
                },
            )
            .await;
        } else if alpn == ALPN_SW_CLIENT_V1 {
            let Some(remote_client_router) = self.remote_client_router.clone() else {
                let _ = send.reset(APP_ERR_UNAUTHORIZED);
                let _ = recv.stop(APP_ERR_UNAUTHORIZED);
                return;
            };
            if let Err(refusal) = self
                .authorizer
                .authorize_client_stream(remote_id, remote_addr)
                .await
            {
                if self.p256_fallback(&refusal)
                    && let Some(mode) = self.p256_clients.clone()
                {
                    serve_http_over(
                        QuicBiStream::new(send, recv),
                        true,
                        false,
                        cancel_rx,
                        move |req| {
                            let mode = mode.clone();
                            let router = remote_client_router.clone();
                            async move {
                                serve_p256_request(req, exporter, remote_addr, &mode, router).await
                            }
                        },
                    )
                    .await;
                    return;
                }
                let _ = send.reset(refusal.quic_code);
                let _ = recv.stop(refusal.quic_code);
                return;
            }
            let authorizer = Arc::clone(&self.authorizer);
            serve_http_over(
                QuicBiStream::new(send, recv),
                true,
                false,
                cancel_rx,
                move |mut req| {
                    let authorizer = Arc::clone(&authorizer);
                    let remote_client_router = remote_client_router.clone();
                    async move {
                        let (_, evidence) = match authorizer
                            .authorize_client_stream(remote_id, remote_addr)
                            .await
                        {
                            Ok(pair) => pair,
                            Err(refusal) => return refusal.into_http_response(),
                        };
                        req.extensions_mut().insert(ConnectInfo(connect_addr));
                        req.extensions_mut().insert(evidence);
                        call_axum(remote_client_router, req).await
                    }
                },
            )
            .await;
        } else {
            let _ = send.reset(APP_ERR_PROTOCOL);
            let _ = recv.stop(APP_ERR_PROTOCOL);
        }
    }
}

fn direct_remote_addr(conn: &Connection) -> Option<SocketAddr> {
    conn.paths().into_iter().find_map(|path| {
        if let iroh::TransportAddr::Ip(addr) = path.remote_addr() {
            Some(*addr)
        } else {
            None
        }
    })
}

pub(crate) async fn call_axum(router: Router, request: Request<Body>) -> Response {
    let svc = TowerToHyperService::new(router);
    match svc.call(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

/// Serves HTTP/1.1 requests over a single `iroh` QUIC bidirectional stream through `handler`,
/// preserving per-ALPN `keep_alive` and `with_upgrades` settings and cancelling immediately when
/// `cancel_rx` turns `true`.
pub(crate) async fn serve_http_over<F, Fut>(
    io: QuicBiStream,
    keep_alive: bool,
    with_upgrades: bool,
    mut cancel_rx: watch::Receiver<bool>,
    handler: F,
) where
    F: Fn(Request<Body>) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let svc = service_fn(move |req: Request<HyperIncoming>| {
        let handler = handler.clone();
        async move { Ok::<Response, Infallible>(handler(req.map(Body::new)).await) }
    });
    let mut builder = http1::Builder::new();
    builder.keep_alive(keep_alive);
    if with_upgrades {
        let conn = builder
            .serve_connection(TokioIo::new(io), svc)
            .with_upgrades();
        tokio::select! {
            _ = conn => {}
            _ = cancel_rx.wait_for(|c| *c) => {}
        }
    } else {
        let conn = builder.serve_connection(TokioIo::new(io), svc);
        tokio::select! {
            _ = conn => {}
            _ = cancel_rx.wait_for(|c| *c) => {}
        }
    }
}
