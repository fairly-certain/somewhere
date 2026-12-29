//! Unix peer-credential, Origin, protocol-header, shutdown-drain, and tracing middleware.

use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use sw_machined_core::protocol::PROTOCOL_HEADER;
use tracing::info;

use crate::error::{ServerError, protocol_version_str};
use crate::state::AppState;

/// Authenticated local Unix peer UID attached to each accepted connection's requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerUid(pub u32);

struct InFlightGuard {
    state: AppState,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.state.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.state.drained.notify_waiters();
        }
    }
}

struct GuardedBodyStream<S> {
    inner: Pin<Box<S>>,
    _guard: InFlightGuard,
}

impl<S> Stream for GuardedBodyStream<S>
where
    S: Stream<Item = Result<Bytes, axum::Error>>,
{
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Enforces closing drain, `SO_PEERCRED`, non-empty `Origin` refusal,
/// `X-Sw-Runtime-Protocol: 1`, and stamps the protocol header on every response.
///
/// The `InFlightGuard` is moved into the response body stream so shutdown drain
/// waits until streaming responses finish or drop.
pub async fn runtime_guard(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if state.closing.load(Ordering::Acquire) {
        return ServerError::service_unavailable("runtime-stopping", "runtime is stopping")
            .into_response();
    }

    state.in_flight.fetch_add(1, Ordering::AcqRel);
    let guard = InFlightGuard {
        state: state.clone(),
    };

    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    let peer = request.extensions().get::<PeerUid>().copied();
    let origin = request
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let mut response = if peer.is_none() || !origin.is_empty() {
        ServerError::forbidden(
            "local-peer-required",
            "runtime requests require an authorised local Unix peer",
        )
        .into_response()
    } else {
        let proto = request
            .headers()
            .get(PROTOCOL_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if proto != protocol_version_str() {
            ServerError::upgrade_required(
                "protocol-mismatch",
                "client and runtime protocols differ",
            )
            .into_response()
        } else {
            next.run(request).await
        }
    };

    response.headers_mut().insert(
        PROTOCOL_HEADER,
        HeaderValue::from_static(protocol_version_str()),
    );

    info!(
        method = %method,
        path = %path,
        status = response.status().as_u16(),
        uid = peer.map(|p| p.0).unwrap_or(u32::MAX),
        "runtime request"
    );

    let (parts, body) = response.into_parts();
    let guarded = GuardedBodyStream {
        inner: Box::pin(body.into_data_stream()),
        _guard: guard,
    };
    Response::from_parts(parts, Body::from_stream(guarded))
}
