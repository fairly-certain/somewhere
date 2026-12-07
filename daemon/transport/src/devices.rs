//! Non-journaled ephemeral device-seat control routes (`/v1/devices/*`).
//!
//! Bridges local desktop/CLI clients (authenticated by `guard`) to the composition root's
//! [`DeviceSeats`] backend (which talks to the single-owner local `plugged-in-agent` and
//! relays ephemeral offers over `sw-federation`) without writing ephemeral focus/session
//! traffic into the SQLite Operation journal.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::{Code, EffectError, EffectFuture, Reason, Refusal};

use crate::errors;
use crate::server::Transport;

/// Composition-root hook backing `/v1/devices/*`.
pub trait DeviceSeats: Send + Sync + std::fmt::Debug {
    fn seats(&self) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn share(
        &self,
        peer: String,
        edge: String,
        enable_clipboard: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn focus(&self, remote: bool) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn permission(&self, kind: String) -> EffectFuture<'_, Result<Value, EffectError>>;
}

impl Transport {
    /// Attaches the non-journaled Plugged-In device seat coordinator for `/v1/devices/*`.
    #[must_use]
    pub fn with_device_seats(mut self, device_seats: Arc<dyn DeviceSeats>) -> Self {
        self.device_seats = Some(device_seats);
        self
    }
}

#[derive(Debug)]
struct Routes {
    daemon: Daemon,
    device_seats: Arc<dyn DeviceSeats>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareRequest {
    peer: String,
    edge: String,
    #[serde(default = "default_true")]
    enable_clipboard: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StopRequest {
    #[serde(default)]
    peer: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FocusRequest {
    remote: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionRequest {
    kind: String,
}

fn refusal_response(daemon: &Daemon, error: EffectError) -> Response {
    let hint = daemon.hints().get(error.reason.as_str()).map(str::to_owned);
    let refusal = Refusal::new(error.code, error.reason, error.message);
    let refusal = match hint {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    };
    errors::raw(errors::status_of(&refusal), &refusal)
}

fn bad_request(msg: impl Into<String>) -> Response {
    let refusal = Refusal::new(Code::Failed, Reason::new("SW_INTENT_ARGUMENTS"), msg.into());
    errors::raw(StatusCode::BAD_REQUEST, &refusal)
}

fn refuse_if_delegated(headers: &HeaderMap) -> Option<Response> {
    if headers.contains_key(crate::mcp::HEADER_DELEGATION) {
        let refusal = Refusal::new(
            Code::DecisionDenied,
            Reason::new("SW_DEVICE_DELEGATION_FORBIDDEN"),
            "delegated agent runs cannot control physical device input sharing",
        );
        return Some(errors::raw(StatusCode::FORBIDDEN, &refusal));
    }
    None
}

fn ok_json(mut val: Value) -> Response {
    match val.as_object_mut() {
        Some(obj) => {
            let _ = obj.insert(
                "contract_version".to_owned(),
                json!(sw_contract::CONTRACT_VERSION),
            );
            (StatusCode::OK, axum::Json(val)).into_response()
        }
        None => (
            StatusCode::OK,
            axum::Json(json!({
                "contract_version": sw_contract::CONTRACT_VERSION,
                "value": val,
            })),
        )
            .into_response(),
    }
}

async fn get_seats(State(routes): State<Arc<Routes>>, headers: HeaderMap) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    match routes.device_seats.seats().await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_share(
    State(routes): State<Arc<Routes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req: ShareRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device share request: {e}")),
    };
    match routes
        .device_seats
        .share(req.peer, req.edge, req.enable_clipboard)
        .await
    {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_stop(
    State(routes): State<Arc<Routes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req: StopRequest = if body.is_empty() {
        StopRequest {
            peer: None,
            session_id: None,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return bad_request(format!("invalid device stop request: {e}")),
        }
    };
    match routes.device_seats.stop(req.peer, req.session_id).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_focus(
    State(routes): State<Arc<Routes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req: FocusRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device focus request: {e}")),
    };
    match routes.device_seats.focus(req.remote).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_permission(
    State(routes): State<Arc<Routes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req: PermissionRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device permission request: {e}")),
    };
    match routes.device_seats.permission(req.kind).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn not_configured() -> Response {
    let refusal = Refusal::new(
        Code::Failed,
        Reason::new("SW_DEVICE_SEAT_UNSUPPORTED"),
        "this daemon has no Plugged-In device seat coordinator attached",
    );
    errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal)
}

pub(crate) fn router(daemon: Daemon, device_seats: Option<Arc<dyn DeviceSeats>>) -> Router {
    let Some(device_seats) = device_seats else {
        return Router::new()
            .route("/v1/devices/seats", get(not_configured))
            .route("/v1/devices/share", post(not_configured))
            .route("/v1/devices/stop", post(not_configured))
            .route("/v1/devices/focus", post(not_configured))
            .route("/v1/devices/permission", post(not_configured));
    };
    let routes = Arc::new(Routes {
        daemon,
        device_seats,
    });
    Router::new()
        .route("/v1/devices/seats", get(get_seats))
        .route("/v1/devices/share", post(post_share))
        .route("/v1/devices/stop", post(post_stop))
        .route("/v1/devices/focus", post(post_focus))
        .route("/v1/devices/permission", post(post_permission))
        .with_state(routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn ok_json_stamps_contract_version_on_object() {
        let resp = ok_json(json!({ "local": { "agent_running": true }, "peers": [] }));
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
        let parsed: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            parsed.get("contract_version").and_then(Value::as_u64),
            Some(u64::from(sw_contract::CONTRACT_VERSION))
        );
        assert_eq!(
            parsed.pointer("/local/agent_running").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn delegated_header_is_refused() {
        let mut headers = HeaderMap::new();
        assert!(refuse_if_delegated(&headers).is_none());
        let _ = headers.insert(
            crate::mcp::HEADER_DELEGATION,
            axum::http::HeaderValue::from_static("grant-1"),
        );
        let resp = refuse_if_delegated(&headers).expect("delegated must be refused");
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}
