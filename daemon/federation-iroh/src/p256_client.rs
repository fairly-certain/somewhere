//! Hardware-anchored P-256 controllers on `sw-client/1` (Wave 6), opt-in per carrier.
//!
//! A controller enrolled by its P-256 key (`p256:<sha256(spki)>`, through a pairing
//! redemption) rather than by its `iroh` endpoint key reaches the client routes over `iroh`
//! the same way it does over the tailnet listener: every request carries
//! `X-Sw-Client-Key-Id`, `X-Sw-Client-Timestamp`, `X-Sw-Client-Bind-Sig` and, when no seat
//! grant records its key yet, `X-Sw-Client-Spki`. The signature binds the request to this
//! QUIC connection's TLS 1.3 exporter (`EXPORTER-sw-tailnet-client-v1`, empty context), so a
//! signature lifted from another connection never verifies. `POST /v1/devices/seat/redeem`
//! is served before enrolment and proves itself with its single-use token and signature.
//!
//! The transport's enrolment guard still looks the proven key up on every request, so a
//! revoked controller is refused on its very next request.

use std::convert::Infallible;
use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use hyper::body::Incoming as HyperIncoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use sw_federation::tailnet_clients::{SpkiResolver, UnixNow, verify_client_binding};
use sw_kernel::{Code, Reason, Refusal};
use sw_transport::devices_seat::SEAT_REDEEM_PATH;
use tokio::sync::watch;

use crate::io::QuicBiStream;
use crate::router::call_axum;

/// The carrier name a P-256 controller's `iroh` evidence carries.
pub const IROH_P256_CARRIER: &str = "iroh-p256";

/// What a carrier needs to serve P-256 controllers on `sw-client/1`.
#[derive(Clone)]
pub struct P256ClientMode {
    /// `sw_transport::seat_redeem_app`.
    pub redeem: Router,
    pub spki: SpkiResolver,
    pub now: UnixNow,
}

impl std::fmt::Debug for P256ClientMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P256ClientMode").finish_non_exhaustive()
    }
}

fn refuse(reason: &'static str, message: impl Into<String>) -> Response {
    sw_transport::errors::raw(
        StatusCode::FORBIDDEN,
        &Refusal::new(Code::DecisionDenied, Reason::new(reason), message.into()),
    )
}

/// One request of a P-256 controller's stream: redemption, or a channel-bound client request.
pub(crate) async fn serve_p256_request(
    req: Request<Body>,
    exporter: Option<[u8; 32]>,
    remote_addr: Option<SocketAddr>,
    mode: &P256ClientMode,
    remote_client_router: Router,
) -> Response {
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(
        remote_addr.unwrap_or(crate::router::SYNTHETIC_REMOTE_ADDR),
    ));
    if req.uri().path() == SEAT_REDEEM_PATH {
        return call_axum(mode.redeem.clone(), req).await;
    }
    let Some(exporter) = exporter else {
        return refuse(
            "SW_REQUEST_PRINCIPAL",
            "this connection exports no keying material to bind a controller signature to",
        );
    };
    let now = (mode.now)();
    match verify_client_binding(&req, &exporter, None, remote_addr, &*mode.spki, now) {
        Ok(mut evidence) => {
            IROH_P256_CARRIER.clone_into(&mut evidence.carrier);
            req.extensions_mut().insert(evidence);
            call_axum(remote_client_router, req).await
        }
        Err((reason, message)) => refuse(reason, message),
    }
}

/// Serves one `sw-client/1` stream of a connection whose endpoint is not itself enrolled.
pub(crate) async fn serve_p256_client_http_stream(
    io: QuicBiStream,
    remote_addr: Option<SocketAddr>,
    exporter: Option<[u8; 32]>,
    mode: P256ClientMode,
    remote_client_router: Router,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let svc = service_fn(move |req: Request<HyperIncoming>| {
        let mode = mode.clone();
        let router = remote_client_router.clone();
        async move {
            let req = req.map(Body::new);
            Ok::<Response, Infallible>(
                serve_p256_request(req, exporter, remote_addr, &mode, router).await,
            )
        }
    });
    let conn = http1::Builder::new()
        .keep_alive(true)
        .serve_connection(TokioIo::new(io), svc);
    tokio::select! {
        _ = conn => {}
        _ = cancel_rx.wait_for(|c| *c) => {}
    }
}
