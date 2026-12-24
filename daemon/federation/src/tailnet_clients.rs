//! Enrolled client devices on the tailnet listener (G3, dual evidence with an RFC 9266-style
//! TLS exporter channel binding).
//!
//! The tailnet listener serves `sw_transport::remote_client_app` beside the peer routes.
//! A client request must carry both:
//!
//! 1. `tailscaled`'s `whois` for the connection's far end (its node and login), and
//! 2. a P-256 signature by the client's hardware key over
//!    `sw-tailnet-bind-v1\n{METHOD}\n{path_and_query}\n{timestamp}\n{hex(exporter)}`, where the
//!    exporter is 32 bytes of this very TLS 1.3 connection's keying material under
//!    `EXPORTER-sw-tailnet-client-v1`. A signature lifted from another connection binds
//!    another exporter, so it never verifies here.
//!
//! The headers are `X-Sw-Client-Key-Id`, `X-Sw-Client-Timestamp`, `X-Sw-Client-Bind-Sig` and,
//! for a client that holds no seat grant yet, `X-Sw-Client-Spki`. The proven key becomes the
//! [`RemoteClientEvidence`] whose enrolment the transport's guard looks up on every request.
//! `POST /v1/devices/seat/redeem` enrols its caller, so it is served ahead of that guard and
//! proves itself with its single-use token and signature.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::IncomingStream;
use sw_kernel::{Code, Reason, Refusal};
use sw_transport::RemoteClientEvidence;
use sw_transport::seat_crypto::{
    self, ControllerKey, MAX_SIGNED_TIMESTAMP_AGE_S, TAILNET_EXPORTER_LABEL,
};

use crate::listener::Incoming;
use crate::peer_evidence::PeerEvidence;

/// The carrier name a tailnet client's evidence carries.
pub const TAILNET_P256_CARRIER: &str = "tailnet-tls-p256";
pub const HEADER_CLIENT_KEY_ID: &str = "X-Sw-Client-Key-Id";
pub const HEADER_CLIENT_TIMESTAMP: &str = "X-Sw-Client-Timestamp";
pub const HEADER_CLIENT_BIND_SIG: &str = "X-Sw-Client-Bind-Sig";
pub const HEADER_CLIENT_SPKI: &str = "X-Sw-Client-Spki";

/// The enrolled SPKI (Base64) of a controller key ID, from the host's seat grants.
pub type SpkiResolver = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
/// The daemon's clock, in Unix seconds.
pub type UnixNow = Arc<dyn Fn() -> i64 + Send + Sync>;

/// What the composition root hands the tailnet listener to serve client devices.
#[derive(Clone)]
pub struct TailnetClientApp {
    /// `sw_transport::remote_client_app`, behind its enrolment guard.
    pub client: Router,
    /// `sw_transport::seat_redeem_app`, served before enrolment.
    pub redeem: Router,
    pub spki: SpkiResolver,
    pub now: UnixNow,
}

impl std::fmt::Debug for TailnetClientApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailnetClientApp").finish_non_exhaustive()
    }
}

/// One accepted tailnet TLS connection: its far end, local socket address, and 32-byte TLS exporter.
#[derive(Debug, Clone, Copy)]
pub struct TailnetConnection {
    pub remote: SocketAddr,
    pub local: Option<SocketAddr>,
    pub exporter: Option<[u8; 32]>,
}

/// This connection's TLS exporter, as a request extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsExporter(pub [u8; 32]);

/// The request's path and query as the client sent and signed it, before any layer rewrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPathAndQuery(pub String);

impl axum::extract::connect_info::Connected<IncomingStream<'_, Incoming>> for TailnetConnection {
    fn connect_info(stream: IncomingStream<'_, Incoming>) -> Self {
        let (tcp, tls) = stream.io().get_ref();
        let local = tcp.local_addr().ok();
        let exporter = tls
            .export_keying_material([0u8; 32], TAILNET_EXPORTER_LABEL, None)
            .ok();
        Self {
            remote: *stream.remote_addr(),
            local,
            exporter,
        }
    }
}

/// Outermost layer on the tailnet listener: hands every request its far end as
/// `ConnectInfo<SocketAddr>`, as the peer routes read it, and its TLS exporter.
pub(crate) async fn bind_connection(mut request: Request, next: Next) -> Response {
    if let Some(ConnectInfo(conn)) = request
        .extensions()
        .get::<ConnectInfo<TailnetConnection>>()
        .copied()
    {
        request.extensions_mut().insert(ConnectInfo(conn.remote));
        if let Some(local) = conn.local {
            request
                .extensions_mut()
                .insert(sw_transport::RemoteLocalAddr(local));
        }
        if let Some(exporter) = conn.exporter {
            request.extensions_mut().insert(TlsExporter(exporter));
        }
    }
    let signed = request.uri().path_and_query().map_or_else(
        || request.uri().path().to_owned(),
        |pq| pq.as_str().to_owned(),
    );
    request.extensions_mut().insert(SignedPathAndQuery(signed));
    next.run(request).await
}

fn refuse(status: StatusCode, reason: &'static str, message: impl Into<String>) -> Response {
    sw_transport::errors::raw(
        status,
        &Refusal::new(Code::DecisionDenied, Reason::new(reason), message.into()),
    )
}

fn header<'r>(request: &'r Request, name: &str) -> Option<&'r str> {
    request
        .headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Verifies a client request's dual evidence: `tailscaled`'s `whois` for the connection and
/// the client key's signature over this connection's exporter.
pub fn verify_client_binding(
    request: &Request,
    exporter: &[u8; 32],
    whois_login: Option<String>,
    remote: Option<SocketAddr>,
    spki_for: &dyn Fn(&str) -> Option<String>,
    now: i64,
) -> Result<RemoteClientEvidence, (&'static str, String)> {
    let need = |name: &str| {
        header(request, name).ok_or(("SW_REQUEST_PRINCIPAL", format!("missing {name}")))
    };
    let key_id = seat_crypto::normalize_key_id(need(HEADER_CLIENT_KEY_ID)?)
        .map_err(|e| ("SW_REQUEST_PRINCIPAL", e.to_string()))?;
    let timestamp: i64 = need(HEADER_CLIENT_TIMESTAMP)?.parse().map_err(|_| {
        (
            "SW_REQUEST_PRINCIPAL",
            format!("{HEADER_CLIENT_TIMESTAMP} is not an integer"),
        )
    })?;
    if !seat_crypto::fresh(now, timestamp, MAX_SIGNED_TIMESTAMP_AGE_S) {
        return Err((
            "SW_SEAT_REQUEST_EXPIRED",
            "the channel binding timestamp is stale".into(),
        ));
    }
    let signature = need(HEADER_CLIENT_BIND_SIG)?;
    let spki = header(request, HEADER_CLIENT_SPKI)
        .map(str::to_owned)
        .or_else(|| spki_for(&key_id))
        .ok_or((
            "SW_REQUEST_PRINCIPAL",
            format!("no public key is known for {key_id}; send {HEADER_CLIENT_SPKI}"),
        ))?;
    let key = ControllerKey::from_spki_b64(&spki)
        .map_err(|e| ("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
    key.expect_key_id(&key_id)
        .map_err(|e| ("SW_SEAT_REQUEST_SIGNATURE", e.to_string()))?;
    let path = match request.extensions().get::<SignedPathAndQuery>() {
        Some(SignedPathAndQuery(signed)) => signed.clone(),
        None => request.uri().path_and_query().map_or_else(
            || request.uri().path().to_owned(),
            |pq| pq.as_str().to_owned(),
        ),
    };
    let message =
        seat_crypto::tailnet_bind_message(request.method().as_str(), &path, timestamp, exporter);
    key.verify(message.as_bytes(), signature).map_err(|e| {
        (
            "SW_SEAT_REQUEST_SIGNATURE",
            format!("the channel binding does not verify: {e}"),
        )
    })?;
    Ok(RemoteClientEvidence {
        device_key: key.key_id,
        carrier: TAILNET_P256_CARRIER.into(),
        peer_login: whois_login,
        remote_addr: remote,
    })
}

/// The client half of the tailnet listener, ahead of the enrolment guard.
async fn client_evidence(
    State(app): State<Arc<TailnetClientApp>>,
    mut request: Request,
    next: Next,
) -> Response {
    if request.uri().path().starts_with("/v1/peers") {
        return crate::unknown_route().await;
    }
    let Some(TlsExporter(exporter)) = request.extensions().get::<TlsExporter>().copied() else {
        return refuse(
            StatusCode::FORBIDDEN,
            "SW_REQUEST_PRINCIPAL",
            "client device routes are served only on the tailnet TLS listener",
        );
    };
    let (remote, login) = match request.extensions().get::<PeerEvidence>() {
        Some(PeerEvidence::Tailscale { remote_addr, whois }) => {
            (Some(*remote_addr), whois.identity().login)
        }
        _ => {
            return refuse(
                StatusCode::FORBIDDEN,
                "SW_REQUEST_PRINCIPAL",
                "tailscaled could not identify this connection's node",
            );
        }
    };
    let now = (app.now)();
    let spki = app.spki.clone();
    match verify_client_binding(&request, &exporter, login, remote, &*spki, now) {
        Ok(evidence) => {
            request.extensions_mut().insert(evidence);
            next.run(request).await
        }
        Err((reason, message)) => refuse(StatusCode::FORBIDDEN, reason, message),
    }
}

/// The fallback service the tailnet listener serves client devices through: the redemption
/// route before enrolment, every other client route behind dual evidence and the guard.
pub(crate) fn client_router(app: TailnetClientApp) -> Router {
    let state = Arc::new(app.clone());
    let guarded = app
        .client
        .layer(axum::middleware::from_fn_with_state(state, client_evidence));
    Router::new()
        // `into_service`: axum refuses a bare `Router` as a route's service.
        .route_service(
            sw_transport::devices_seat::SEAT_REDEEM_PATH,
            app.redeem.into_service(),
        )
        .fallback_service(guarded)
}

#[cfg(test)]
mod tests;
