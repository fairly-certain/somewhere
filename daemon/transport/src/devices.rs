//! Non-journaled ephemeral device-seat control routes (`/v1/devices/*`).
//!
//! Bridges local desktop/CLI clients (authenticated by `guard`) to the composition root's
//! [`DeviceSeats`] backend (which talks to the single-owner local `plugged-in-agent` and
//! relays ephemeral offers over `sw-federation`) without writing ephemeral focus/session
//! traffic into the SQLite Operation journal.
//!
//! Every route refuses a delegated run (`Sw-Delegation`) with `403` except
//! `GET /v1/devices/status`, which a run may read when it also names the read-only scope
//! (`Sw-Device-Scope: diagnostics:read`) and its grant's ceiling is a diagnostics ceiling.
//! The read is recorded on the run's grant.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::{Code, EffectError, EffectFuture, Reason, Refusal};

pub use crate::devices_auth::{
    DEVICES_STATUS_VIEW, DIAGNOSTIC_DELEGATION_CEILINGS, HEADER_DEVICE_SCOPE,
    SCOPE_DIAGNOSTICS_READ, is_diagnostic_delegation_ceiling,
};
use crate::devices_auth::{
    delegation_forbidden, names_diagnostics_scope, refuse_if_delegated,
    validate_remote_screen_start, validate_remote_screen_stop,
};
use crate::errors;
use crate::guard::Caller;
use crate::seat_wire::{IrohMediaEndpointsWire, SeatAdminOp, SeatSessionRequestWire};
use crate::server::Transport;
use crate::views;

/// Optional Seat v2 PIFS virtual filesystem capability flags negotiated on screen offers/answers.
///
/// Matches `plugged-in-protocol`'s `PifsCapabilities`: missing flags default to `false`,
/// unknown future fields are ignored for N+1 forward compatibility, and non-object JSON
/// (including arrays like `[]`) is rejected fail-closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScreenPifsCapabilities {
    #[serde(default)]
    pub eager: bool,
    #[serde(default)]
    pub lazy_mount: bool,
}

impl<'de> Deserialize<'de> for ScreenPifsCapabilities {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ScreenPifsCapabilities;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object with optional boolean eager/lazy_mount fields")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut eager: Option<bool> = None;
                let mut lazy_mount: Option<bool> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "eager" => {
                            if eager.is_some() {
                                return Err(serde::de::Error::duplicate_field("eager"));
                            }
                            eager = Some(map.next_value()?);
                        }
                        "lazy_mount" => {
                            if lazy_mount.is_some() {
                                return Err(serde::de::Error::duplicate_field("lazy_mount"));
                            }
                            lazy_mount = Some(map.next_value()?);
                        }
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(ScreenPifsCapabilities {
                    eager: eager.unwrap_or(false),
                    lazy_mount: lazy_mount.unwrap_or(false),
                })
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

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
    /// Optional receiver display frame-rate ceiling (`1..=240`, e.g. `120` for ProMotion/high-Hz).
    pub max_fps: Option<u32>,
    /// Optional PIFS virtual filesystem capability flags for the viewer session.
    pub pifs_capabilities: Option<ScreenPifsCapabilities>,
    /// Populated exclusively by transport from `Caller::remote_client().device_id`;
    /// `None` for the local socket owner. Never parsed from client JSON.
    pub owner_client_device_id: Option<String>,
    /// The seat asked for: `host` (the default) or `machine:<provider>/<name>`.
    pub seat: Option<String>,
    /// The controller's signed request; required of an enrolled remote client device.
    pub seat_request: Option<SeatSessionRequestWire>,
    /// The viewer's `iroh` media endpoints for an off-LAN, off-tailnet session.
    pub viewer_iroh: Option<IrohMediaEndpointsWire>,
    /// Populated exclusively by transport from `Caller::remote_client().device_key`.
    pub controller_key_id: Option<String>,
}

/// Composition-root hook backing `/v1/devices/*`.
pub trait DeviceSeats: Send + Sync + std::fmt::Debug {
    /// Lists local and federated seats; `remote_client` is true when called by an enrolled
    /// remote client device so host-local secrets (e.g. `socket_path`) can be omitted.
    fn seats(&self, remote_client: bool) -> EffectFuture<'_, Result<Value, EffectError>>;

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
        caller_client_device_id: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    /// Replaces the transport pair of the screen session the local viewer views (D-022).
    fn screen_replace(
        &self,
        params: crate::ScreenReplaceParams,
    ) -> EffectFuture<'_, Result<Value, EffectError>> {
        drop(params);
        Box::pin(async { Err(crate::devices_seat::unsupported()) })
    }

    /// Immediately tears down any active screen session owned by a revoked client device.
    fn revoke_client_device(
        &self,
        _device_id: String,
    ) -> EffectFuture<'_, Result<(), EffectError>> {
        Box::pin(async { Ok(()) })
    }

    /// The read-only diagnostic projection; `delegated` is true for a run's read.
    fn status(&self, delegated: bool) -> EffectFuture<'_, Result<Value, EffectError>>;

    /// A best-effort pre-sleep goodbye (`action == "sleep"`) or wake notice (`"wake"`).
    fn presleep(
        &self,
        action: String,
        reason: Option<String>,
    ) -> EffectFuture<'_, Result<Value, EffectError>>;

    /// Whether a run under a grant with `ceiling` may read the diagnostic projection.
    fn allows_delegated_diagnostics(&self, ceiling: &str) -> bool {
        is_diagnostic_delegation_ceiling(ceiling)
    }

    /// Seat access administration, pairing and lockdown (`/v1/devices/seat/*`).
    fn seat_admin(&self, op: SeatAdminOp) -> EffectFuture<'_, Result<Value, EffectError>> {
        drop(op);
        Box::pin(async { Err(crate::devices_seat::unsupported()) })
    }

    /// The enrolled SubjectPublicKeyInfo (Base64) of the controller `key_id`, if any.
    fn controller_spki(&self, key_id: &str) -> Option<String> {
        let _ = key_id;
        None
    }

    /// Hands the coordinator what the composition root wires after it: the client devices a
    /// redemption enrols into, and the carriers' identities a pairing URI names.
    fn attach(&self, attachment: SeatAttachment) {
        drop(attachment);
    }
}

/// What [`DeviceSeats::attach`] hands the coordinator.
#[derive(Clone)]
pub enum SeatAttachment {
    /// The client device store a redemption enrols into, and the person it enrols for.
    ClientDevices(Arc<dyn crate::ClientDevices>, sw_kernel::Principal),
    /// This daemon's `iroh` endpoint ID, once the sovereign carrier binds.
    IrohEndpoint(String),
}

impl std::fmt::Debug for SeatAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClientDevices(_, p) => write!(f, "ClientDevices({p})"),
            Self::IrohEndpoint(id) => write!(f, "IrohEndpoint({id})"),
        }
    }
}

impl Transport {
    /// Attaches the non-journaled Plugged-In device seat coordinator for `/v1/devices/*`.
    #[must_use]
    pub fn with_device_seats(mut self, device_seats: Arc<dyn DeviceSeats>) -> Self {
        self.device_seats = Some(device_seats);
        self
    }

    /// The Plugged-In device seat coordinator, when the composition attached one.
    #[must_use]
    pub fn device_seats(&self) -> Option<Arc<dyn DeviceSeats>> {
        self.device_seats.clone()
    }
}

#[derive(Debug)]
struct Routes {
    daemon: Daemon,
    device_seats: Option<Arc<dyn DeviceSeats>>,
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
    #[serde(default)]
    source_mode: Option<String>,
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
    #[serde(default)]
    seat: Option<String>,
    #[serde(default)]
    seat_request: Option<SeatSessionRequestWire>,
    #[serde(default)]
    viewer_iroh: Option<IrohMediaEndpointsWire>,
    #[serde(default)]
    max_fps: Option<u32>,
    #[serde(default)]
    pifs_capabilities: Option<ScreenPifsCapabilities>,
}

impl From<ScreenStartRequest> for ScreenStartParams {
    fn from(req: ScreenStartRequest) -> Self {
        Self {
            peer: req.peer,
            source_mode: req.source_mode.unwrap_or_else(default_display_source),
            allow_input: req.allow_input,
            viewer_node_id: req.viewer_node_id,
            viewer_media_node_id: req.viewer_media_node_id,
            pin_scheme: req.pin_scheme,
            direction: req.direction,
            permissions: req.permissions,
            control_candidates: req.control_candidates,
            media_candidates: req.media_candidates,
            max_fps: req.max_fps,
            pifs_capabilities: req.pifs_capabilities,
            owner_client_device_id: None,
            seat: req.seat,
            seat_request: req.seat_request,
            viewer_iroh: req.viewer_iroh,
            controller_key_id: None,
        }
    }
}

fn default_display_source() -> String {
    "display".to_owned()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresleepRequest {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

/// `sleep` (the default) or `wake`, trimmed and ASCII case-insensitive.
fn normalize_presleep_action(raw: Option<&str>) -> Option<&'static str> {
    match raw.map(str::trim) {
        None => Some("sleep"),
        Some(a) if a.eq_ignore_ascii_case("sleep") => Some("sleep"),
        Some(a) if a.eq_ignore_ascii_case("wake") => Some("wake"),
        Some(_) => None,
    }
}

pub(crate) fn refusal_response(daemon: &Daemon, error: EffectError) -> Response {
    let hint = daemon.hints().get(error.reason.as_str()).map(str::to_owned);
    let refusal = Refusal::new(error.code, error.reason, error.message);
    let refusal = match hint {
        Some(hint) => refusal.with_hint(hint),
        None => refusal,
    };
    errors::raw(errors::status_of(&refusal), &refusal)
}

pub(crate) fn bad_request(msg: impl Into<String>) -> Response {
    let refusal = Refusal::new(Code::Failed, Reason::new("SW_INTENT_ARGUMENTS"), msg.into());
    errors::raw(StatusCode::BAD_REQUEST, &refusal)
}

pub(crate) fn ok_json(mut val: Value) -> Response {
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

async fn get_seats(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    match device_seats.seats(caller.is_remote_client()).await {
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
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    let req: ShareRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device share request: {e}")),
    };
    match device_seats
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
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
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
    match device_seats.stop(req.peer, req.session_id).await {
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
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    let req: FocusRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device focus request: {e}")),
    };
    match device_seats.focus(req.remote).await {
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
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    let req: PermissionRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad_request(format!("invalid device permission request: {e}")),
    };
    match device_seats.permission(req.kind).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_screen_start(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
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
    // A remote client that names no source mode gets `auto`: the host picks display or virtual.
    let omitted_source = req.source_mode.is_none();
    let mut params = ScreenStartParams::from(req);
    if omitted_source && caller.is_remote_client() {
        "auto".clone_into(&mut params.source_mode);
    }
    let seats = routes.device_seats.clone();
    let enrolled = move |key: &str| {
        seats
            .as_ref()
            .is_some_and(|s| s.controller_spki(key).is_some())
    };
    if let Some(resp) = validate_remote_screen_start(&caller, &params, &enrolled) {
        return resp;
    }
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    params.owner_client_device_id = caller.remote_client().map(|rc| rc.device_id.clone());
    // The controller key the target verifies: the device's own, or the enrolled P-256 key a
    // legacy-keyed device presented a request from.
    params.controller_key_id = caller.remote_client().and_then(|rc| {
        let claimed = params
            .seat_request
            .as_ref()
            .and_then(|r| r.claimed_key_id());
        claimed.or_else(|| Some(rc.device_key.clone()))
    });
    match device_seats.screen_start(params).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

async fn post_screen_stop(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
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
    if let Some(resp) = validate_remote_screen_stop(&caller, req.session_id.as_deref()) {
        return resp;
    }
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    let owner_id = caller.remote_client().map(|rc| rc.device_id.clone());
    match device_seats
        .screen_stop(req.peer, req.session_id, owner_id)
        .await
    {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

/// `GET /v1/devices/status`: the read-only diagnostic projection. A direct local caller or
/// enrolled remote client reads it as itself; a local delegated run must name
/// `Sw-Device-Scope: diagnostics:read`, present a grant that holds for the caller, and hold a
/// diagnostics ceiling. Remote clients carrying `Sw-Delegation` are refused outright with `403`.
async fn get_status(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
) -> Response {
    let Some(raw) = headers.get(crate::mcp::HEADER_DELEGATION) else {
        let Some(device_seats) = &routes.device_seats else {
            return not_configured();
        };
        return match device_seats.status(false).await {
            Ok(val) => ok_json(val),
            Err(err) => refusal_response(&routes.daemon, err),
        };
    };
    if caller.is_remote_client() {
        return delegation_forbidden(
            "delegated agent runs cannot read device status through a remote client device",
            "Omit Sw-Delegation for an enrolled client device read, or read locally under a device-diagnostics grant.",
        );
    }
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    let Some(granted_by) = raw.to_str().ok().map(str::trim).filter(|s| !s.is_empty()) else {
        return delegation_forbidden(
            "the Sw-Delegation header is empty or not valid UTF-8",
            "Name the grant's Decision (dec_…) in Sw-Delegation, or omit the header for a direct local read.",
        );
    };
    if !names_diagnostics_scope(&headers) {
        return delegation_forbidden(
            "a delegated run may read device status only under the read-only diagnostics scope",
            "Send Sw-Device-Scope: diagnostics:read with the delegated request.",
        );
    }
    let reader = match views::reader(&routes.daemon, &caller, Some(granted_by)).await {
        Ok(reader) => reader,
        Err(refusal) => return errors::raw(StatusCode::FORBIDDEN, &refusal),
    };
    let Some(delegation) = reader.delegation.as_ref() else {
        return delegation_forbidden(
            "the delegation header named no grant",
            "Name the grant's Decision (dec_…) in Sw-Delegation.",
        );
    };
    if !device_seats.allows_delegated_diagnostics(&delegation.ceiling) {
        return delegation_forbidden(
            format!(
                "the grant's ceiling {:?} does not permit read-only device diagnostics",
                delegation.ceiling
            ),
            "The person grants a run the device-diagnostics ceiling with sw agent grant.",
        );
    }
    let val = match device_seats.status(true).await {
        Ok(val) => val,
        Err(err) => return refusal_response(&routes.daemon, err),
    };
    let bytes = val.to_string().len();
    if let Err(error) = record_status_read(&routes.daemon, &reader, delegation, bytes).await {
        tracing::warn!(%error, "devices.status: could not record the delegated read on its grant");
    }
    ok_json(val)
}

/// Records a run's diagnostics read on its grant. The caller treats it as best-effort.
async fn record_status_read(
    daemon: &Daemon,
    reader: &views::Reader,
    delegation: &sw_kernel::Delegation,
    bytes: usize,
) -> Result<(), String> {
    let read = sw_kernel::delegation::Read {
        run: reader.principal.clone(),
        delegation: delegation.clone(),
        acting: sw_kernel::delegation::Acting::Reading,
        view: DEVICES_STATUS_VIEW.to_owned(),
        arguments_digest: sw_digest::digest::<sw_digest::Payload>("{}")
            .map_err(|e| e.to_string())?,
        bytes: bytes as u64,
        cursor: crate::stream::now(daemon).await,
    };
    daemon.record_read(read).await.map_err(|e| e.to_string())
}

async fn post_presleep(
    State(routes): State<Arc<Routes>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(resp) = refuse_if_delegated(&headers) {
        return resp;
    }
    let Some(device_seats) = &routes.device_seats else {
        return not_configured();
    };
    let req: PresleepRequest = if body.iter().all(u8::is_ascii_whitespace) {
        PresleepRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => return bad_request(format!("invalid device presleep request: {e}")),
        }
    };
    let Some(action) = normalize_presleep_action(req.action.as_deref()) else {
        return bad_request(format!(
            "invalid presleep action {:?} (expected sleep|wake)",
            req.action.unwrap_or_default()
        ));
    };
    match device_seats.presleep(action.to_owned(), req.reason).await {
        Ok(val) => ok_json(val),
        Err(err) => refusal_response(&routes.daemon, err),
    }
}

pub(crate) fn not_configured() -> Response {
    let refusal = Refusal::new(
        Code::Failed,
        Reason::new("SW_DEVICE_SEAT_UNSUPPORTED"),
        "this daemon has no Plugged-In device seat coordinator attached",
    );
    errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal)
}

/// Device routes: host-local KVM mutation and admin endpoints stay strictly local-socket-only,
/// while screen-viewer and roster endpoints enforce fail-closed authorization for both local
/// callers and enrolled remote client devices.
pub(crate) fn router(daemon: Daemon, device_seats: Option<Arc<dyn DeviceSeats>>) -> Router {
    let routes = Arc::new(Routes {
        daemon,
        device_seats,
    });
    let local_only = Router::new()
        .route("/v1/devices/share", post(post_share))
        .route("/v1/devices/stop", post(post_stop))
        .route("/v1/devices/focus", post(post_focus))
        .route("/v1/devices/permission", post(post_permission))
        .route("/v1/devices/presleep", post(post_presleep))
        .with_state(routes.clone())
        .route_layer(axum::middleware::from_fn(
            crate::client_devices::refuse_remote_clients,
        ));
    let screen_and_roster = Router::new()
        .route("/v1/devices/seats", get(get_seats))
        .route("/v1/devices/status", get(get_status))
        .route("/v1/devices/screen/start", post(post_screen_start))
        .route("/v1/devices/screen/stop", post(post_screen_stop))
        .with_state(routes.clone());
    let seat = crate::devices_seat::router(routes.daemon.clone(), routes.device_seats.clone());
    let replace = crate::devices_replace::router(&routes.daemon, &routes.device_seats);
    local_only
        .merge(screen_and_roster)
        .merge(seat.merge(replace))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devices_auth::DELEGATION_FORBIDDEN;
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
        assert!(req.source_mode.is_none());
        assert!(!req.allow_input);
        assert!(req.viewer_node_id.is_none());
        assert!(req.max_fps.is_none());

        let full: ScreenStartRequest = serde_json::from_str(
            r#"{"peer":"dmn_peer1","source_mode":"virtual","allow_input":true,"viewer_node_id":"abcd","max_fps":120}"#,
        )
        .expect("full");
        assert_eq!(full.source_mode.as_deref(), Some("virtual"));
        assert!(full.allow_input);
        assert_eq!(full.viewer_node_id.as_deref(), Some("abcd"));
        assert_eq!(full.max_fps, Some(120));
        assert_eq!(ScreenStartParams::from(full).max_fps, Some(120));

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
        assert_eq!(params.pifs_capabilities, None);
    }

    #[test]
    fn screen_start_request_pifs_capabilities_wire_contract() {
        let omitted: ScreenStartRequest = serde_json::from_str(r#"{"peer":"dmn_peer1"}"#).unwrap();
        assert_eq!(ScreenStartParams::from(omitted).pifs_capabilities, None);

        let null_val: ScreenStartRequest =
            serde_json::from_str(r#"{"peer":"dmn_peer1","pifs_capabilities":null}"#).unwrap();
        assert_eq!(ScreenStartParams::from(null_val).pifs_capabilities, None);

        for (raw, expected) in [
            (
                json!({ "eager": true, "lazy_mount": true }),
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: true,
                },
            ),
            (
                json!({ "eager": true }),
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: false,
                },
            ),
            (
                json!({}),
                ScreenPifsCapabilities {
                    eager: false,
                    lazy_mount: false,
                },
            ),
            (
                json!({ "eager": true, "bidirectional": true }),
                ScreenPifsCapabilities {
                    eager: true,
                    lazy_mount: false,
                },
            ),
        ] {
            let req: ScreenStartRequest = serde_json::from_value(json!({
                "peer": "dmn_peer1",
                "pifs_capabilities": raw,
            }))
            .expect("valid pifs_capabilities");
            assert_eq!(
                ScreenStartParams::from(req).pifs_capabilities,
                Some(expected)
            );
        }

        for invalid in [
            json!("yes"),
            json!(123),
            json!(true),
            json!([]),
            json!({ "eager": 123 }),
            json!({ "lazy_mount": "yes" }),
            json!({ "eager": null }),
        ] {
            assert!(
                serde_json::from_value::<ScreenStartRequest>(json!({
                    "peer": "dmn_peer1",
                    "pifs_capabilities": invalid,
                }))
                .is_err(),
                "invalid pifs_capabilities must fail closed: {invalid}"
            );
        }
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
        fn seats(&self, remote_client: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move {
                Ok(json!({ "local": { "remote_client": remote_client }, "peers": [] }))
            })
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
                    "viewer_media_node_id": params.viewer_media_node_id,
                    "direction": params.direction,
                    "media_candidates": params.media_candidates,
                    "owner_client_device_id": params.owner_client_device_id,
                }))
            })
        }
        fn screen_stop(
            &self,
            peer: Option<String>,
            session_id: Option<String>,
            caller_client_device_id: Option<String>,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move {
                Ok(json!({
                    "peer": peer,
                    "session_id": session_id,
                    "caller_client_device_id": caller_client_device_id,
                }))
            })
        }
        fn status(&self, delegated: bool) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move {
                Ok(json!({ "scope": SCOPE_DIAGNOSTICS_READ, "delegated": delegated, "peers": [] }))
            })
        }
        fn presleep(
            &self,
            action: String,
            reason: Option<String>,
        ) -> EffectFuture<'_, Result<Value, EffectError>> {
            Box::pin(async move { Ok(json!({ "action": action, "reason": reason })) })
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
            device_seats: Some(Arc::new(StubDeviceSeats)),
        });

        let mut delegated = HeaderMap::new();
        let _ = delegated.insert(
            crate::mcp::HEADER_DELEGATION,
            axum::http::HeaderValue::from_static("grant-1"),
        );

        // Delegated request to /v1/devices/screen/start must be refused with 403.
        let resp = post_screen_start(
            State(routes.clone()),
            Extension(caller()),
            delegated.clone(),
            Bytes::from_static(br#"{"peer":"dmn_peer"}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Delegated request to /v1/devices/screen/stop must be refused with 403.
        let resp = post_screen_stop(
            State(routes.clone()),
            Extension(caller()),
            delegated,
            Bytes::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Non-delegated /v1/devices/screen/start succeeds with defaults applied.
        let resp = post_screen_start(
            State(routes.clone()),
            Extension(caller()),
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
            Extension(caller()),
            HeaderMap::new(),
            Bytes::from_static(br#"{"peer":123}"#),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Non-delegated /v1/devices/screen/stop accepts an empty body.
        let resp = post_screen_stop(
            State(routes),
            Extension(caller()),
            HeaderMap::new(),
            Bytes::new(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Unconfigured handler returns 501.
        let _unconfigured = router(started.daemon, None);
        assert_eq!(not_configured().status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[test]
    fn diagnostic_ceilings_and_presleep_actions_normalize() {
        assert!(is_diagnostic_delegation_ceiling("device-diagnostics"));
        assert!(is_diagnostic_delegation_ceiling("  Devices.Status.Read "));
        assert!(is_diagnostic_delegation_ceiling("DEVICES:STATUS:READ"));
        assert!(StubDeviceSeats.allows_delegated_diagnostics("devices-diagnostics"));
        for no in ["default", "offload", "", "device-diagnostics-extra", "urls"] {
            assert!(!is_diagnostic_delegation_ceiling(no), "{no}");
        }
        assert_eq!(normalize_presleep_action(None), Some("sleep"));
        assert_eq!(normalize_presleep_action(Some(" SLEEP ")), Some("sleep"));
        assert_eq!(normalize_presleep_action(Some("Wake")), Some("wake"));
        assert_eq!(normalize_presleep_action(Some("hibernate")), None);
        assert_eq!(normalize_presleep_action(Some("")), None);
    }

    const PERSON: &str = "example@mac";

    struct Rig {
        _dir: tempfile::TempDir,
        daemon: Daemon,
        clock: Arc<sw_compute::ManualClock>,
        routes: Arc<Routes>,
    }

    fn diagnostics_policy() -> sw_kernel::policy::Policy {
        use sw_kernel::policy::{Layer, Policy, Saved};
        let user = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
        let ceiling = |name: &str| {
            let yaml = format!(
                "layer: ceiling\nversion: 1\nstatements:\n  - {{id: {name}, when: {{action: ['machine.url.v1']}}, effect: allow}}\n"
            );
            (name.to_owned(), Layer::parse(name, &yaml).expect("ceiling"))
        };
        Policy {
            layers: vec![Layer::parse("test", user).expect("policy")],
            ceilings: std::collections::BTreeMap::from([
                ceiling("device-diagnostics"),
                ceiling("offload"),
            ]),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"devices"}"#).expect("digest"),
        }
    }

    async fn rig() -> Rig {
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(sw_compute::ManualClock::new(
            "2026-11-20T12:00:00Z".parse().expect("ts"),
        ));
        let composition = sw_core::Composer::new().compose(1).expect("compose");
        let started = sw_core::driver::open(
            &composition,
            sw_core::driver::Open {
                path: &dir.path().join("swd.db"),
                policy: diagnostics_policy(),
                kernel: sw_kernel::KernelConfig::default(),
                ids: Box::new(sw_kernel::RngIds::seeded(17)),
                clock: clock.clone(),
                runtime: tokio::runtime::Handle::current(),
                driver: sw_core::DriverConfig::default(),
            },
        )
        .expect("open daemon");
        let routes = Arc::new(Routes {
            daemon: started.daemon.clone(),
            device_seats: Some(Arc::new(StubDeviceSeats)),
        });
        Rig {
            _dir: dir,
            daemon: started.daemon,
            clock,
            routes,
        }
    }

    fn caller() -> Caller {
        Caller {
            principal: sw_kernel::Principal::Person(PERSON.into()),
            peer: crate::guard::Peer {
                uid: 501,
                gid: 20,
                pid: None,
            },
            context: sw_kernel::ContextId::default(),
            all_contexts: false,
            socket: None,
            remote_client: None,
        }
    }

    /// Waits until `holds(grant)` for the grant `decision` names, or panics.
    async fn settle(
        daemon: &Daemon,
        decision: sw_kernel::DecisionId,
        holds: impl Fn(&sw_kernel::delegation::Grant) -> bool,
    ) -> sw_kernel::delegation::Grant {
        let mut changes = daemon.feed().changes();
        for _ in 0..400 {
            if let Ok(grant) = daemon.grant(decision).await
                && holds(&grant)
            {
                return grant;
            }
            // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): the driver's next commit
            tokio::time::timeout(std::time::Duration::from_secs(5), changes.changed())
                .await
                .expect("the grant settles")
                .expect("the feed");
        }
        panic!("the grant never settled");
    }

    /// Grants `run` the `ceiling` until `expires` through `kernel.delegation.grant.v1` and
    /// returns the granting Decision once the grant holds.
    async fn grant(daemon: &Daemon, run: &str, ceiling: &str, expires: &str) -> String {
        let intent = sw_kernel::Intent {
            principal: sw_kernel::Principal::Person(PERSON.into()),
            delegation: None,
            parent: None,
            key: sw_kernel::IntentKey::new(format!("grant-{ceiling}-{}", run.len()))
                .expect("a key"),
            capability: sw_kernel::CapabilityName::new(sw_kernel::delegation::GRANT)
                .expect("a name"),
            arguments: json!({ "run": run, "ceiling": ceiling, "expires": expires }),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        };
        let operation = match daemon.submit(intent).await.expect("submitted") {
            sw_kernel::Submitted::Accepted { operation, .. } => operation,
            other => panic!("the grant was not accepted: {other:?}"),
        };
        let mut changes = daemon.feed().changes();
        for _ in 0..400 {
            let read = daemon
                .operation(operation)
                .await
                .expect("a read")
                .expect("recorded");
            if let Some(decision) = read.record.decisions.first()
                && daemon.grant(*decision).await.is_ok_and(|g| g.at.holds())
            {
                return decision.to_string();
            }
            // ast-grep-ignore: no-real-timeout-in-tests -- bound(timeout): the driver's next commit
            tokio::time::timeout(std::time::Duration::from_secs(5), changes.changed())
                .await
                .expect("the grant settles")
                .expect("the feed");
        }
        panic!("the grant never settled");
    }

    fn headers(delegation: Option<&str>, scope: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(d) = delegation {
            let _ = h.insert(
                crate::mcp::HEADER_DELEGATION,
                axum::http::HeaderValue::from_str(d).expect("header"),
            );
        }
        if let Some(s) = scope {
            let _ = h.insert(
                HEADER_DEVICE_SCOPE,
                axum::http::HeaderValue::from_str(s).expect("header"),
            );
        }
        h
    }

    async fn body(resp: Response) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn status(rig: &Rig, h: HeaderMap) -> (StatusCode, Value) {
        body(get_status(State(rig.routes.clone()), Extension(caller()), h).await).await
    }

    fn contract_version(v: &Value) -> Option<u64> {
        v.get("contract_version").and_then(Value::as_u64)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn status_is_scoped_read_only_and_every_other_route_refuses_delegation() {
        let rig = rig().await;
        let want = Some(u64::from(sw_contract::CONTRACT_VERSION));
        let scope = Some(SCOPE_DIAGNOSTICS_READ);

        // A direct local caller reads as itself.
        let (code, val) = status(&rig, HeaderMap::new()).await;
        assert_eq!(code, StatusCode::OK, "{val}");
        assert_eq!(contract_version(&val), want);
        assert_eq!(val["delegated"], json!(false));

        let diag = grant(
            &rig.daemon,
            "agent:claude/diag",
            "device-diagnostics",
            "2026-11-20T14:00:00Z",
        )
        .await;
        let offload = grant(
            &rig.daemon,
            "agent:claude/offload-run",
            "offload",
            "2026-11-20T14:00:00Z",
        )
        .await;

        // A blank or non-UTF-8 delegation header never falls back to the direct read.
        for blank in ["", "   "] {
            let (code, val) = status(&rig, headers(Some(blank), scope)).await;
            assert_eq!(code, StatusCode::FORBIDDEN, "{blank:?}: {val}");
            assert_eq!(val["error"]["reason"], json!(DELEGATION_FORBIDDEN), "{val}");
        }
        let mut opaque = headers(None, scope);
        let _ = opaque.insert(
            crate::mcp::HEADER_DELEGATION,
            axum::http::HeaderValue::from_bytes(b"dec_\xff").expect("opaque"),
        );
        assert_eq!(status(&rig, opaque).await.0, StatusCode::FORBIDDEN);

        // A diagnostics grant without the read-only scope, or with another scope.
        for bad_scope in [None, Some("diagnostics:write"), Some("")] {
            let (code, val) = status(&rig, headers(Some(&diag), bad_scope)).await;
            assert_eq!(code, StatusCode::FORBIDDEN, "{bad_scope:?}: {val}");
            assert_eq!(val["error"]["reason"], json!(DELEGATION_FORBIDDEN));
        }

        // A grant whose ceiling is not a diagnostics ceiling.
        let (code, val) = status(&rig, headers(Some(&offload), scope)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{val}");
        assert_eq!(val["error"]["reason"], json!(DELEGATION_FORBIDDEN));
        assert!(
            val["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("offload"),
            "{val}"
        );

        // An unknown grant, and a header that names no Decision at all.
        let unknown = "dec_01JZ0000000000000000000000";
        let (code, val) = status(&rig, headers(Some(unknown), scope)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{val}");
        assert_eq!(
            val["error"]["reason"],
            json!("SW_DELEGATION_UNKNOWN"),
            "{val}"
        );
        let (code, _) = status(&rig, headers(Some("not-a-decision"), scope)).await;
        assert_eq!(code, StatusCode::FORBIDDEN);

        // The valid scope and grant read the projection as the run; the case of either is free.
        let (code, val) = status(&rig, headers(Some(&diag), Some(" Diagnostics:READ "))).await;
        assert_eq!(code, StatusCode::OK, "{val}");
        assert_eq!(contract_version(&val), want);
        assert_eq!(val["delegated"], json!(true));
        let reader = views::reader(&rig.daemon, &caller(), Some(&diag))
            .await
            .expect("the reader");
        let delegation = reader.delegation.as_ref().expect("delegated");
        record_status_read(&rig.daemon, &reader, delegation, 42)
            .await
            .expect("the read is recorded on the grant");

        // Every other route refuses a delegated run, whatever grant and scope it presents.
        let full = || headers(Some(&diag), scope);
        let r = || State(rig.routes.clone());
        let share = Bytes::from_static(br#"{"peer":"dmn_peer","edge":"left"}"#);
        let refused = [
            ("seats", get_seats(r(), Extension(caller()), full()).await),
            ("share", post_share(r(), full(), share).await),
            ("stop", post_stop(r(), full(), Bytes::new()).await),
            (
                "focus",
                post_focus(r(), full(), Bytes::from_static(br#"{"remote":true}"#)).await,
            ),
            (
                "permission",
                post_permission(r(), full(), Bytes::from_static(br#"{"kind":"screen"}"#)).await,
            ),
            (
                "screen/start",
                post_screen_start(
                    r(),
                    Extension(caller()),
                    full(),
                    Bytes::from_static(br#"{"peer":"dmn_peer"}"#),
                )
                .await,
            ),
            (
                "screen/stop",
                post_screen_stop(r(), Extension(caller()), full(), Bytes::new()).await,
            ),
            ("presleep", post_presleep(r(), full(), Bytes::new()).await),
        ];
        for (route, resp) in refused {
            let (code, val) = body(resp).await;
            assert_eq!(code, StatusCode::FORBIDDEN, "{route}: {val}");
            assert_eq!(
                val["error"]["reason"],
                json!(DELEGATION_FORBIDDEN),
                "{route}"
            );
        }

        // A revoked grant fails closed.
        let revoked = grant(
            &rig.daemon,
            "agent:claude/diag-revoked",
            "device-diagnostics",
            "2026-11-20T14:00:00Z",
        )
        .await;
        let decision: sw_kernel::DecisionId = revoked.parse().expect("decision");
        let held = rig.daemon.grant(decision).await.expect("the grant");
        let _ = rig
            .daemon
            .deliver(
                held.operation,
                sw_kernel::OperationIntent::Cancel {
                    key: sw_kernel::IntentKey::new("revoke-diag").expect("key"),
                },
                sw_kernel::Principal::Person(PERSON.into()),
            )
            .await
            .expect("the cancel");
        let _ = settle(&rig.daemon, decision, |g| !g.at.holds()).await;
        let (code, val) = status(&rig, headers(Some(&revoked), scope)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{val}");
        assert_eq!(
            val["error"]["reason"],
            json!("SW_DELEGATION_REVOKED"),
            "{val}"
        );

        // An expired grant fails closed.
        let short = grant(
            &rig.daemon,
            "agent:claude/diag-short",
            "device-diagnostics",
            "2026-11-20T12:30:00Z",
        )
        .await;
        let _ = rig.clock.advance(jiff::SignedDuration::from_mins(45));
        rig.daemon.tick();
        let (code, val) = status(&rig, headers(Some(&short), scope)).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{val}");
        assert_eq!(
            val["error"]["reason"],
            json!("SW_DELEGATION_EXPIRED"),
            "{val}"
        );
        // The long-lived diagnostics grant still reads.
        assert_eq!(
            status(&rig, headers(Some(&diag), scope)).await.0,
            StatusCode::OK
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn presleep_accepts_local_sleep_and_wake_and_rejects_bad_bodies() {
        let rig = rig().await;
        let want = Some(u64::from(sw_contract::CONTRACT_VERSION));
        let post = |b: &'static [u8]| {
            post_presleep(
                State(rig.routes.clone()),
                HeaderMap::new(),
                Bytes::from_static(b),
            )
        };

        let (code, val) = body(post(b"").await).await;
        assert_eq!(code, StatusCode::OK, "{val}");
        assert_eq!(val["action"], json!("sleep"));
        assert_eq!(val["reason"], Value::Null);
        assert_eq!(contract_version(&val), want);

        let (code, val) = body(post(br#"{"action":"wake","reason":"powered_on"}"#).await).await;
        assert_eq!(code, StatusCode::OK, "{val}");
        assert_eq!(val["action"], json!("wake"));
        assert_eq!(val["reason"], json!("powered_on"));
        assert_eq!(contract_version(&val), want);

        let (code, val) = body(post(br#"{"action":" SLEEP ","reason":"lid"}"#).await).await;
        assert_eq!(
            (code, val["action"].clone()),
            (StatusCode::OK, json!("sleep"))
        );

        for bad in [
            &br#"{"action":"hibernate"}"#[..],
            br#"{"action":"sleep","extra":1}"#,
            br#"{"action":7}"#,
            b"not json",
        ] {
            let (code, val) = body(post(bad).await).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{val}");
            assert_eq!(val["error"]["reason"], json!("SW_INTENT_ARGUMENTS"));
        }
        // The unconfigured router still answers 501 for both new routes' handler.
        let _unconfigured = router(rig.daemon.clone(), None);
        assert_eq!(not_configured().status(), StatusCode::NOT_IMPLEMENTED);
    }
}
