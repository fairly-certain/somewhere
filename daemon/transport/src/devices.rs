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

/// `POST /v1/devices/screen/start` arguments, Seat Wire Protocol v2 (ADR-004 `W1-07a`).
/// Every v2 field is optional so a v1 caller's JSON keeps working.
#[derive(Debug, Clone, Default)]
pub struct ScreenStartParams {
    pub peer: String,
    pub source_mode: String,
    pub allow_input: bool,
    pub viewer_node_id: Option<String>,
    pub viewer_media_node_id: Option<String>,
    pub pin_scheme: Option<String>,
    pub direction: Option<String>,
    pub permissions: Option<String>,
    pub control_candidates: Vec<Value>,
    pub media_candidates: Vec<Value>,
}

/// Composition-root hook backing `/v1/devices/*`.
pub trait DeviceSeats: Send + Sync + std::fmt::Debug {
    fn seats(&self) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn share(
        &self,
        peer: String,
        edge: String,
        enable_clipboard: bool,
        switch_direction: bool,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn focus(&self, remote: bool) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn permission(&self, kind: String) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn screen_start(
        &self,
        params: ScreenStartParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    fn screen_stop(
        &self,
        peer: Option<String>,
        session_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;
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
    /// Take over a seat the peer currently controls (`SW_DEVICE_REVERSE_CONTROL_ACTIVE`).
    #[serde(default)]
    switch_direction: bool,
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScreenStartRequest {
    peer: String,
    #[serde(default = "default_display_source")]
    source_mode: String,
    #[serde(default)]
    allow_input: bool,
    #[serde(default)]
    viewer_node_id: Option<String>,
    #[serde(default)]
    viewer_media_node_id: Option<String>,
    #[serde(default)]
    pin_scheme: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    permissions: Option<String>,
    #[serde(default)]
    control_candidates: Vec<Value>,
    #[serde(default)]
    media_candidates: Vec<Value>,
}

impl From<ScreenStartRequest> for ScreenStartParams {
    fn from(req: ScreenStartRequest) -> Self {
        Self {
            peer: req.peer,
            source_mode: req.source_mode,
            allow_input: req.allow_input,
            viewer_node_id: req.viewer_node_id,
            viewer_media_node_id: req.viewer_media_node_id,
            pin_scheme: req.pin_scheme,
            direction: req.direction,
            permissions: req.permissions,
            control_candidates: req.control_candidates,
            media_candidates: req.media_candidates,
        }
    }
}

fn default_display_source() -> String {
    "display".to_owned()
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
        .share(
            req.peer,
            req.edge,
            req.enable_clipboard,
            req.switch_direction,
        )
        .await
    {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_stop(State(routes): State<Arc<Routes>>, headers: HeaderMap, body: Bytes) -> Response {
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

async fn post_screen_start(
    State(routes): State<Arc<Routes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let req: ScreenStartRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device screen start request: {e}")),
    };
    match routes.device_seats.screen_start(req.into()).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_screen_stop(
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
            Err(e) => return bad_request(format!("invalid device screen stop request: {e}")),
        }
    };
    match routes
        .device_seats
        .screen_stop(req.peer, req.session_id)
        .await
    {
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
            .route("/v1/devices/permission", post(not_configured))
            .route("/v1/devices/screen/start", post(not_configured))
            .route("/v1/devices/screen/stop", post(not_configured));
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
        .route("/v1/devices/screen/start", post(post_screen_start))
        .route("/v1/devices/screen/stop", post(post_screen_stop))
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
            parsed
                .pointer("/local/agent_running")
                .and_then(Value::as_bool),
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

    #[test]
    fn screen_start_request_defaults_and_rejects_unknown_fields() {
        let req: ScreenStartRequest =
            serde_json::from_str(r#"{"peer":"dmn_peer1"}"#).expect("defaults");
        assert_eq!(req.peer, "dmn_peer1");
        assert_eq!(req.source_mode, "display");
        assert!(!req.allow_input);
        assert!(req.viewer_node_id.is_none());

        let full: ScreenStartRequest = serde_json::from_str(
            r#"{"peer":"dmn_peer1","source_mode":"virtual","allow_input":true,"viewer_node_id":"abcd"}"#,
        )
        .expect("full");
        assert_eq!(full.source_mode, "virtual");
        assert!(full.allow_input);
        assert_eq!(full.viewer_node_id.as_deref(), Some("abcd"));

        let err =
            serde_json::from_str::<ScreenStartRequest>(r#"{"peer":"dmn_peer1","unexpected":1}"#)
                .expect_err("unknown fields must be rejected");
        assert!(err.to_string().contains("unknown field"));
    }

    #[test]
    fn share_request_switch_direction_defaults_false() {
        let req: ShareRequest =
            serde_json::from_str(r#"{"peer":"dmn_peer1","edge":"left"}"#).expect("defaults");
        assert!(req.enable_clipboard);
        assert!(!req.switch_direction);
        let req: ShareRequest =
            serde_json::from_str(r#"{"peer":"dmn_peer1","edge":"left","switch_direction":true}"#)
                .expect("explicit");
        assert!(req.switch_direction);
        assert!(
            serde_json::from_str::<ShareRequest>(r#"{"peer":"p","edge":"left","x":1}"#).is_err()
        );
    }

    #[test]
    fn screen_start_request_accepts_seat_v2_fields() {
        let req: ScreenStartRequest =
            serde_json::from_str(r#"{"peer":"dmn_peer1"}"#).expect("v1 defaults");
        let params = ScreenStartParams::from(req);
        assert!(params.viewer_media_node_id.is_none() && params.direction.is_none());
        assert!(params.control_candidates.is_empty() && params.media_candidates.is_empty());

        let req: ScreenStartRequest = serde_json::from_value(json!({
            "peer": "dmn_peer1",
            "viewer_node_id": "a".repeat(64),
            "viewer_media_node_id": "b".repeat(64),
            "pin_scheme": "spki_der_sha256_v2",
            "direction": "host_dials_viewer",
            "permissions": "interactive",
            "allow_input": true,
            "control_candidates": [{ "addr": "192.168.1.2:5000", "kind": "direct_lan" }],
            "media_candidates": [{ "addr": "192.168.1.2:5001", "kind": "direct_lan" }],
        }))
        .expect("v2");
        let params = ScreenStartParams::from(req);
        assert_eq!(params.viewer_media_node_id, Some("b".repeat(64)));
        assert_eq!(params.pin_scheme.as_deref(), Some("spki_der_sha256_v2"));
        assert_eq!(params.direction.as_deref(), Some("host_dials_viewer"));
        assert_eq!(params.permissions.as_deref(), Some("interactive"));
        assert_eq!(params.control_candidates[0]["addr"], "192.168.1.2:5000");
        assert_eq!(params.media_candidates[0]["addr"], "192.168.1.2:5001");
    }

    #[tokio::test]
    async fn reverse_control_conflict_is_http_409() {
        let refusal = Refusal::new(
            Code::LeaseHeld,
            Reason::new("SW_DEVICE_REVERSE_CONTROL_ACTIVE"),
            "seat is already controlled by dmn_a",
        );
        assert_eq!(errors::status_of(&refusal), StatusCode::CONFLICT);
        let resp = errors::raw(errors::status_of(&refusal), &refusal);
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("SW_DEVICE_REVERSE_CONTROL_ACTIVE"), "{text}");
    }

    #[derive(Debug)]
    struct StubDeviceSeats;

    impl DeviceSeats for StubDeviceSeats {
        fn seats(&self) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async { Ok(json!({ "local": {}, "peers": [] })) })
        }
        fn share(
            &self,
            _peer: String,
            _edge: String,
            _enable_clipboard: bool,
            switch_direction: bool,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move { Ok(json!({ "ok": true, "switch_direction": switch_direction })) })
        }
        fn stop(
            &self,
            _peer: Option<String>,
            _session_id: Option<String>,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async { Ok(json!({ "ok": true })) })
        }
        fn focus(&self, _remote: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async { Ok(json!({ "ok": true })) })
        }
        fn permission(&self, _kind: String) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async { Ok(json!({ "ok": true })) })
        }
        fn screen_start(
            &self,
            params: ScreenStartParams,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move {
                Ok(json!({
                    "peer": params.peer,
                    "source_mode": params.source_mode,
                    "allow_input": params.allow_input,
                    "viewer_node_id": params.viewer_node_id,
                    "direction": params.direction,
                    "media_candidates": params.media_candidates,
                }))
            })
        }
        fn screen_stop(
            &self,
            peer: Option<String>,
            session_id: Option<String>,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move {
                Ok(json!({
                    "peer": peer,
                    "session_id": session_id,
                }))
            })
        }
    }

    #[tokio::test]
    async fn screen_routes_refuse_delegated_and_accept_local_requests() {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-11-20T12:00:00Z".parse().expect("ts"),
        ));
        let composition = sw_core::Composer::new().compose(1).expect("compose");
        let started = sw_core::driver::open(
            &composition,
            sw_core::driver::Open {
                path: &dir.path().join("swd.db"),
                policy: sw_kernel::policy::Policy {
                    layers: vec![sw_kernel::policy::Layer::shipped("test").expect("layer")],
                    ceilings: std::collections::BTreeMap::new(),
                    saved: sw_kernel::policy::Saved::new("test", Vec::new()).expect("saved"),
                    evaluator: sw_digest::digest("{}").expect("digest"),
                },
                kernel: sw_kernel::KernelConfig::default(),
                ids: Box::new(sw_kernel::RngIds::seeded(7)),
                clock,
                runtime: tokio::runtime::Handle::current(),
                driver: sw_core::DriverConfig::default(),
            },
        )
        .expect("open daemon");
        let routes = Arc::new(Routes {
            daemon: started.daemon.clone(),
            device_seats: Arc::new(StubDeviceSeats),
        });

        let mut delegated = HeaderMap::new();
        let _ = delegated.insert(
            crate::mcp::HEADER_DELEGATION,
            axum::http::HeaderValue::from_static("grant-1"),
        );

        // Delegated request to /v1/devices/screen/start must be refused with 403.
        let resp = post_screen_start(
            State(routes.clone()),
            delegated.clone(),
            Bytes::from_static(br#"{"peer":"dmn_peer"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Delegated request to /v1/devices/screen/stop must be refused with 403.
        let resp = post_screen_stop(State(routes.clone()), delegated, Bytes::new()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Non-delegated /v1/devices/screen/start succeeds with defaults applied.
        let resp = post_screen_start(
            State(routes.clone()),
            HeaderMap::new(),
            Bytes::from_static(br#"{"peer":"dmn_peer"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
        let parsed: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(parsed["peer"], "dmn_peer");
        assert_eq!(parsed["source_mode"], "display");
        assert_eq!(parsed["allow_input"], false);

        // Invalid JSON body to screen/start returns 400.
        let resp = post_screen_start(
            State(routes.clone()),
            HeaderMap::new(),
            Bytes::from_static(br#"{"peer":123}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Non-delegated /v1/devices/screen/stop accepts an empty body.
        let resp = post_screen_stop(State(routes), HeaderMap::new(), Bytes::new()).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Unconfigured handler returns 501.
        let _unconfigured = router(started.daemon, None);
        assert_eq!(not_configured().await.status(), StatusCode::NOT_IMPLEMENTED);
    }
}
