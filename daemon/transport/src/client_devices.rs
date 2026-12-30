//! Enrolled client devices (`/v1/client-devices/*` and the `client_devices` View).
//!
//! A client device is a person's phone, tablet or remote laptop that reaches this daemon's
//! contract routes over a carrier other than the local socket (rust-r2.md, "forge-transport";
//! the transport modernisation plan, E.2). It is never a daemon peer: it holds no
//! `Standing::Enrolled` row in the `peers` View, it is never greeted or scored for placement,
//! and it never reaches `/v1/peers/*`. Its record maps the key its carrier proves
//! (`tailscale:<node>` or an `iroh` endpoint ID) to the person it acts for, the login or
//! owner grant that binds it, the Contexts it may use, its label, and when it was enrolled
//! and revoked.
//!
//! The administrative routes and the View are served only on the local socket, to the
//! socket's owner: a delegated run and a remote client are refused with `403`, so neither can
//! enrol a device, revoke one, or list the others.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_core::Daemon;
use sw_kernel::{
    Budget, Code, ContextId, Continuation, Coverage, CoverageStatus, EffectError, EffectFuture,
    Freshness, Omissions, Principal, Reason, Refusal, ViewPage,
};

use crate::errors;
use crate::guard::Caller;
use crate::server::Transport;

/// The View listing the enrolled client devices, served beside the kernel's.
pub const VIEW: &str = "client_devices";

/// A device key no enrolled client device holds.
pub const SW_CLIENT_DEVICE_UNKNOWN: Reason = Reason::new("SW_CLIENT_DEVICE_UNKNOWN");
/// A device whose enrolment was revoked.
pub const SW_CLIENT_DEVICE_REVOKED: Reason = Reason::new("SW_CLIENT_DEVICE_REVOKED");
/// A Context, or every Context, the device was not enrolled for.
pub const SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN: Reason =
    Reason::new("SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN");
/// Prefix of `login_or_owner_grant` for devices enrolled through seat pairing or seat grants.
pub const SEAT_OWNER_GRANT_PREFIX: &str = "owner_grant:seat-";

/// A route a client device, or a delegated run, may not reach.
pub const SW_CLIENT_DEVICE_FORBIDDEN: Reason = Reason::new("SW_CLIENT_DEVICE_FORBIDDEN");
/// An enrolment or revocation request that is malformed or conflicts with a record.
pub const SW_CLIENT_DEVICE_INVALID: Reason = Reason::new("SW_CLIENT_DEVICE_INVALID");

/// One enrolled client device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrolledClientDevice {
    pub device_id: String,
    /// What the carrier proves: `tailscale:<node>` or an `iroh` endpoint ID.
    pub device_key: String,
    /// The person the device acts for.
    pub principal: Principal,
    /// The carrier login the device must present, or `owner_grant:<…>` for a carrier that
    /// proves only key possession.
    pub login_or_owner_grant: String,
    pub allowed_contexts: BTreeSet<ContextId>,
    pub device_label: String,
    pub enrolled_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
}

impl EnrolledClientDevice {
    /// Whether the enrolment holds: it was never revoked.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// Whether the device may act in `ctx`.
    #[must_use]
    pub fn allows_context(&self, ctx: &ContextId) -> bool {
        self.allowed_contexts.contains(ctx)
    }
}

/// `POST /v1/client-devices/enroll`'s body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollClientDeviceRequest {
    /// The ID to record; the store names one when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub device_key: String,
    /// The person the device acts for; the local caller when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    pub login_or_owner_grant: String,
    pub allowed_contexts: BTreeSet<ContextId>,
    pub device_label: String,
}

impl EnrollClientDeviceRequest {
    /// Refuses an empty key, login or owner grant, label or Context set.
    pub fn validate(&self) -> Result<(), EffectError> {
        let blank = |s: &str| s.trim().is_empty();
        let missing = if blank(&self.device_key) {
            Some("device_key")
        } else if blank(&self.login_or_owner_grant) {
            Some("login_or_owner_grant")
        } else if blank(&self.device_label) {
            Some("device_label")
        } else if self.allowed_contexts.is_empty() {
            Some("allowed_contexts")
        } else if self.device_id.as_deref().is_some_and(blank) {
            Some("device_id")
        } else {
            None
        };
        match missing {
            Some(field) => Err(invalid(format!("a client device enrolment needs {field}"))),
            None => Ok(()),
        }
    }
}

/// A refusal of a malformed or conflicting enrolment.
#[must_use]
pub fn invalid(message: impl Into<String>) -> EffectError {
    EffectError::new(Code::Failed, SW_CLIENT_DEVICE_INVALID, message)
}

/// A refusal naming a device no record holds.
#[must_use]
pub fn unknown(message: impl Into<String>) -> EffectError {
    EffectError::new(Code::Failed, SW_CLIENT_DEVICE_UNKNOWN, message)
}

/// The composition root's store of enrolled client devices. Every lookup reads the store as
/// it is now, so a revocation refuses the device's very next request.
pub trait ClientDevices: Send + Sync + std::fmt::Debug {
    fn list(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>>;
    fn lookup_by_key(
        &self,
        device_key: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>>;
    fn lookup_by_id(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>>;
    fn enroll(
        &self,
        request: EnrollClientDeviceRequest,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>>;
    fn revoke(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>>;
}

impl Transport {
    /// Attaches the enrolled client devices behind `/v1/client-devices/*` and the
    /// `client_devices` View.
    #[must_use]
    pub fn with_client_devices(mut self, client_devices: Arc<dyn ClientDevices>) -> Self {
        self.client_devices = Some(client_devices);
        self
    }

    /// The enrolled client devices, when the composition attached them.
    #[must_use]
    pub fn client_devices(&self) -> Option<Arc<dyn ClientDevices>> {
        self.client_devices.clone()
    }
}

/// A `403` refusal with `reason`.
pub(crate) fn forbidden(reason: Reason, message: impl Into<String>) -> Response {
    errors::raw(
        StatusCode::FORBIDDEN,
        &Refusal::new(Code::DecisionDenied, reason, message),
    )
}

/// Why a remote client may not act in `resolved` (or across every Context): `None` for a
/// local caller, whose Contexts are unchanged.
pub(crate) fn context_refusal(
    caller: &Caller,
    resolved: &ContextId,
    all_contexts: bool,
) -> Option<Refusal> {
    let rc = caller.remote_client()?;
    let message = if all_contexts {
        format!(
            "client device {} may not read across every Context",
            rc.device_id
        )
    } else if !rc.allowed_contexts.contains(resolved) {
        format!(
            "client device {} is not enrolled for context {:?}",
            rc.device_id,
            resolved.as_str()
        )
    } else {
        return None;
    };
    Some(Refusal::new(
        Code::DecisionDenied,
        SW_CLIENT_DEVICE_CONTEXT_FORBIDDEN,
        message,
    ))
}

/// Middleware refusing a remote client on a local-only route with `403`.
pub(crate) async fn refuse_remote_clients(request: Request, next: Next) -> Response {
    if request
        .extensions()
        .get::<Caller>()
        .is_some_and(Caller::is_remote_client)
    {
        return forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            format!(
                "{} is served only on the local socket, never to a client device",
                request.uri().path()
            ),
        );
    }
    next.run(request).await
}

/// A remote client's or a delegated run's request is refused; the socket's owner passes.
fn refuse_unless_owner(caller: &Caller, headers: &HeaderMap) -> Option<Response> {
    if caller.is_remote_client() {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "client devices are listed and managed only by the socket's owner",
        ));
    }
    if headers.contains_key(crate::mcp::HEADER_DELEGATION) {
        return Some(forbidden(
            SW_CLIENT_DEVICE_FORBIDDEN,
            "delegated agent runs cannot list, enrol or revoke client devices",
        ));
    }
    None
}

fn effect_refused(error: EffectError) -> Response {
    let refusal = Refusal::new(error.code, error.reason, error.message);
    let status = if refusal.reason == SW_CLIENT_DEVICE_INVALID {
        StatusCode::BAD_REQUEST
    } else {
        errors::status_of(&refusal)
    };
    errors::raw(status, &refusal)
}

fn answer(mut body: Value) -> Response {
    if let Some(obj) = body.as_object_mut() {
        obj.insert(
            "contract_version".into(),
            json!(sw_contract::CONTRACT_VERSION),
        );
    }
    (StatusCode::OK, axum::Json(body)).into_response()
}

#[derive(Debug, Clone)]
struct Routes {
    daemon: Daemon,
    devices: Option<Arc<dyn ClientDevices>>,
    device_seats: Option<Arc<dyn crate::devices::DeviceSeats>>,
}

fn not_configured() -> Response {
    errors::raw(
        StatusCode::NOT_IMPLEMENTED,
        &Refusal::new(
            Code::Failed,
            Reason::new("SW_CLIENT_DEVICE_UNSUPPORTED"),
            "this daemon has no enrolled client device store attached",
        ),
    )
}

async fn list(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
) -> Response {
    if let Some(refused) = refuse_unless_owner(&caller, &headers) {
        return refused;
    }
    let Some(devices) = &routes.devices else {
        return not_configured();
    };
    match devices.list().await {
        Ok(list) => answer(json!({ "devices": list })),
        Err(error) => effect_refused(error),
    }
}

async fn enroll(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refused) = refuse_unless_owner(&caller, &headers) {
        return refused;
    }
    let Some(devices) = &routes.devices else {
        return not_configured();
    };
    let mut request: EnrollClientDeviceRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return effect_refused(invalid(format!("invalid enrolment: {e}"))),
    };
    if let Err(error) = request.validate() {
        return effect_refused(error);
    }
    request.principal.get_or_insert(caller.principal);
    match devices.enroll(request).await {
        Ok(device) => answer(json!({ "device": device })),
        Err(error) => effect_refused(error),
    }
}

/// `POST /v1/client-devices/revoke`'s body: the device's ID or its key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    device_key: Option<String>,
}

async fn revoke(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(refused) = refuse_unless_owner(&caller, &headers) {
        return refused;
    }
    let Some(devices) = &routes.devices else {
        return not_configured();
    };
    let request: RevokeRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(e) => return effect_refused(invalid(format!("invalid revocation: {e}"))),
    };
    let device_id = match (request.device_id, request.device_key) {
        (Some(id), None) if !id.trim().is_empty() => id,
        (None, Some(key)) if !key.trim().is_empty() => match devices.lookup_by_key(&key).await {
            Ok(Some(device)) => device.device_id,
            Ok(None) => return effect_refused(unknown(format!("no client device holds {key}"))),
            Err(error) => return effect_refused(error),
        },
        _ => return effect_refused(invalid("name exactly one of device_id or device_key")),
    };
    match devices.revoke(&device_id).await {
        Ok(device) => {
            if let Some(device_seats) = &routes.device_seats
                && let Err(err) = device_seats
                    .revoke_client_device(device.device_id.clone())
                    .await
            {
                tracing::warn!(
                    device_id = %device.device_id,
                    reason = %err.reason,
                    error = %err.message,
                    "client_devices.revoke: active screen session teardown failed"
                );
            }
            answer(json!({ "device": device }))
        }
        Err(error) => effect_refused(error),
    }
}

/// `GET /v1/views/client_devices`: the enrolled devices as a contract View page.
async fn view(
    State(routes): State<Arc<Routes>>,
    Extension(caller): Extension<Caller>,
    headers: HeaderMap,
    Query(query): Query<crate::routes::GetViewQuery>,
) -> Response {
    if let Some(refused) = refuse_unless_owner(&caller, &headers) {
        return refused;
    }
    match page(&routes, &query).await {
        Ok(view) => (StatusCode::OK, axum::Json(view)).into_response(),
        Err(refusal) => errors::raw(errors::status_of(&refusal), &refusal),
    }
}

fn daemon_error(e: impl std::fmt::Display) -> Refusal {
    Refusal::new(Code::Failed, Reason::new("SW_DAEMON_ERROR"), e.to_string())
}

async fn page(routes: &Routes, query: &crate::routes::GetViewQuery) -> Result<Value, Refusal> {
    let daemon = &routes.daemon;
    let arguments: BTreeMap<String, String> = crate::views::query_arguments(query);
    crate::views::validate_query_arguments(daemon, VIEW, &arguments).await?;
    let active_only = query.active_only.unwrap_or(false);
    let offset = crate::views_args::parse_cursor_offset(query.cursor.as_ref())?;
    let mut devices = match &routes.devices {
        Some(store) => store
            .list()
            .await
            .map_err(|e| Refusal::new(e.code, e.reason, e.message))?,
        None => Vec::new(),
    };
    if active_only {
        devices.retain(EnrolledClientDevice::is_active);
    }
    let total = devices.len();
    let max_rows = query
        .rows
        .and_then(|r| usize::try_from(r).ok())
        .unwrap_or(usize::MAX);
    let mut rows = Vec::new();
    for device in devices.into_iter().skip(offset).take(max_rows) {
        let mut row = serde_json::to_value(&device).map_err(daemon_error)?;
        row["active"] = json!(device.is_active());
        rows.push(row);
    }
    let cursor = crate::stream::now(daemon).await;
    let next = offset.min(total) + rows.len();
    let fold = sw_digest::digest(
        &json!({"view": VIEW, "fold": "sw-transport.client_devices.v1"}).to_string(),
    )
    .map_err(daemon_error)?;
    let page = ViewPage {
        view: VIEW.into(),
        fold,
        cursor,
        budget: Budget {
            rows: Some(rows.len()),
            bytes: None,
        },
        rows,
        coverage: vec![Coverage {
            source: daemon.info().id.to_string(),
            status: CoverageStatus::Checked,
            freshness: Freshness::Current,
            complete: true,
            observed_at: None,
            received_at: None,
            detail: None,
        }],
        omissions: Omissions {
            rows: total.saturating_sub(next),
            bytes: 0,
            continuation: (next < total).then_some(Continuation {
                at: cursor,
                offset: next,
            }),
            detail: None,
        },
        skipped: Vec::new(),
        scope: None,
        current: None,
        contradictions: Vec::new(),
        evidence: Vec::new(),
        arguments: active_only.then(|| json!({"active_only": true})),
    };
    let wire = crate::mapping::view(&page).map_err(daemon_error)?;
    serde_json::to_value(wire).map_err(daemon_error)
}

/// The local socket's client device routes: the administrative routes and the View. Every
/// route also refuses a remote client, in case a composition mounts it elsewhere.
pub(crate) fn router(
    daemon: Daemon,
    devices: Option<Arc<dyn ClientDevices>>,
    device_seats: Option<Arc<dyn crate::devices::DeviceSeats>>,
) -> Router {
    Router::new()
        .route("/v1/client-devices", get(list))
        .route("/v1/client-devices/enroll", post(enroll))
        .route("/v1/client-devices/revoke", post(revoke))
        .route(&format!("/v1/views/{VIEW}"), get(view))
        .with_state(Arc::new(Routes {
            daemon,
            devices,
            device_seats,
        }))
        .route_layer(axum::middleware::from_fn(refuse_remote_clients))
}
