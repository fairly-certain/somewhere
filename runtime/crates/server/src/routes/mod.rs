//! Router wiring all 42 v1 route groups and shared HTTP request/response helpers.

pub mod artifacts;
pub mod base;
pub mod base_verify;
pub mod captures;
pub mod checkpoints;
pub mod cleanup;
pub mod clones;
pub mod generations;
pub mod guest;
pub mod lifecycle;
pub mod machines;
pub mod network;
pub mod public_base;
pub mod status;
pub mod storage;
pub mod suspend;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sw_machined_core::protocol::PROTOCOL_HEADER;
use sw_machined_store::is_hex_id;

use crate::error::{ServerError, ServerResult, protocol_version_str};
use crate::middleware::{PeerUid, runtime_guard};
use crate::state::AppState;

/// Default maximum JSON request body size for control endpoints (16 KiB).
pub const SMALL_JSON_LIMIT: usize = 16 << 10;

/// Builds the complete `sw-machined` Axum router with all 42 v1 route groups and middleware.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .merge(status::router())
        .merge(artifacts::router())
        .merge(machines::router())
        .merge(lifecycle::router())
        .merge(suspend::router())
        .merge(storage::router())
        .merge(generations::router())
        .merge(clones::router())
        .merge(checkpoints::router())
        .merge(captures::router())
        .merge(network::router())
        .merge(cleanup::router())
        .merge(base::router())
        .merge(base_verify::router())
        .merge(public_base::router())
        .merge(guest::router())
        .layer(middleware::from_fn_with_state(state.clone(), runtime_guard))
        .with_state(state)
}

/// Returns HTTP 200 JSON from pre-serialized `Bytes` with `X-Sw-Runtime-Protocol: 1`.
pub fn json_bytes_ok(payload: Bytes) -> Response {
    let mut response = (StatusCode::OK, payload).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response.headers_mut().insert(
        PROTOCOL_HEADER,
        HeaderValue::from_static(protocol_version_str()),
    );
    response
}

/// Serializes `value` as HTTP 200 JSON with `X-Sw-Runtime-Protocol: 1`.
pub fn json_ok<T: Serialize>(value: &T) -> ServerResult<Response> {
    Ok(json_bytes_ok(Bytes::from(serde_json::to_vec(value)?)))
}

/// Strictly decodes a single JSON object from `body`, rejecting trailing tokens and excess size.
pub fn strict_json<T: DeserializeOwned>(
    body: &Bytes,
    limit: usize,
    code: &'static str,
    message: &'static str,
) -> ServerResult<T> {
    if body.len() > limit {
        return Err(ServerError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            code,
            message,
        ));
    }
    let mut de = serde_json::Deserializer::from_slice(body);
    let value = T::deserialize(&mut de)
        .map_err(|err| ServerError::bad_request(code, message).with_detail(err.to_string()))?;
    de.end().map_err(|err| {
        ServerError::bad_request(code, "request must contain a single JSON object")
            .with_detail(err.to_string())
    })?;
    Ok(value)
}

/// Extracts the authenticated local Unix peer UID injected per accepted connection.
pub fn peer_uid<B>(request: &Request<B>) -> ServerResult<u32> {
    request
        .extensions()
        .get::<PeerUid>()
        .map(|p| p.0)
        .ok_or_else(|| {
            ServerError::forbidden(
                "local-peer-required",
                "runtime requests require an authorised local Unix peer",
            )
        })
}

/// Extracts the peer UID from request extensions inside an Axum handler.
pub fn extract_peer_uid(ext: &axum::http::Extensions) -> ServerResult<u32> {
    ext.get::<PeerUid>().map(|p| p.0).ok_or_else(|| {
        ServerError::forbidden(
            "local-peer-required",
            "runtime requests require an authorised local Unix peer",
        )
    })
}

/// Validates a 32-character lowercase hexadecimal ID, returning 404 on mismatch.
pub fn require_id_or_404(id: &str, code: &'static str, message: &'static str) -> ServerResult<()> {
    if !is_hex_id(id) {
        return Err(ServerError::not_found(code, message));
    }
    Ok(())
}

/// Runs a synchronous blocking closure on Tokio's blocking thread pool so reactor
/// workers never starve on either single-threaded or multi-threaded runtimes.
pub(crate) async fn run_blocking<F, T>(f: F) -> ServerResult<T>
where
    F: FnOnce() -> ServerResult<T> + Send + 'static,
    T: Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    set.spawn_blocking(f);
    set.join_next()
        .await
        .ok_or_else(|| ServerError::internal("blocking-task-failed", "blocking task missing"))?
        .map_err(|err| ServerError::internal("blocking-task-failed", err.to_string()))?
}

/// Validates a 32-character lowercase hexadecimal ID, returning 400 on mismatch.
pub fn require_id_or_400(id: &str, code: &'static str, message: &'static str) -> ServerResult<()> {
    if !is_hex_id(id) {
        return Err(ServerError::bad_request(code, message));
    }
    Ok(())
}
