//! Local Unix-socket HTTP routes for managing daemon-owned mobile sessions.
//!
//! Merged strictly into `swd`'s local Unix-socket `axum::Router` behind `sw_transport::guard::guard`
//! (never on the Tailnet peer listener).

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::json;
use sw_bundle::network_role::GuestRunner;
use sw_compute::ProcessRunner;

use super::backend::{GuestMobileBackend, MobileToolBackend};
use super::local_backend::{
    LocalAdbBackend, canonical_local_device_id, check_local_isolation, validate_local_serial,
};
use super::manager_api::{SessionRevokeOutcome, SessionsSnapshot, outcome_from_summary};
use super::{MobileSessionGrant, MobileSessionManager, MobileTargetKind};

const DEFAULT_TTL_SECONDS: i64 = 300;
const MAX_TTL_SECONDS: i64 = 86_400;
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct OpenSessionBody {
    #[serde(default)]
    device_id: String,
    serial: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    boot_id: String,
    #[serde(default)]
    guest: String,
    #[serde(default)]
    target_kind: MobileTargetKind,
    #[serde(default)]
    allow_physical: bool,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    allowed_packages: Vec<String>,
    #[serde(default)]
    allowed_open_prefixes: Vec<String>,
    #[serde(default)]
    ttl_seconds: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RevokeBody {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BootChangeBody {
    new_boot_id: String,
}

#[derive(Clone)]
struct HttpState {
    manager: Arc<MobileSessionManager>,
    guest_runner: Option<Arc<dyn GuestRunner>>,
    process_runner: Option<Arc<dyn ProcessRunner>>,
    socket_dir: PathBuf,
}

/// Builds the `/v1/mobile/*` router without transport auth middleware.
///
/// Composition roots wrap this with `sw_transport::guard::guard` before exposing it on a local
/// Unix socket.
pub fn router_unprotected(
    manager: Arc<MobileSessionManager>,
    guest_runner: Option<Arc<dyn GuestRunner>>,
    process_runner: Option<Arc<dyn ProcessRunner>>,
    socket_dir: PathBuf,
) -> Router {
    let state = HttpState {
        manager,
        guest_runner,
        process_runner,
        socket_dir,
    };
    Router::new()
        .route(
            "/v1/mobile/sessions",
            post(open_session_handler).get(list_sessions_handler),
        )
        .route(
            "/v1/mobile/sessions/{id}/revoke",
            post(revoke_session_handler),
        )
        .route(
            "/v1/mobile/devices/{device_id}/boot-change",
            post(boot_change_handler),
        )
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
}

fn error_code_for_status(status: StatusCode) -> &'static str {
    match status {
        StatusCode::FORBIDDEN => "decision-denied",
        StatusCode::CONFLICT => "lease-held",
        StatusCode::SERVICE_UNAVAILABLE => "authority-unavailable",
        _ => "failed",
    }
}

#[cfg(test)]
pub(super) const MOBILE_HTTP_ERROR_REASONS: &[&str] = &[
    "SW_MOBILE_LEASE_BUSY",
    "SW_MOBILE_ISOLATION_DENIED",
    "SW_MOBILE_NO_RUNNER",
    "SW_MOBILE_SESSION_NOT_FOUND",
    "SW_MOBILE_SESSION_INVALID",
    "SW_MOBILE_REVOKE_FAILED",
];

pub(super) fn mobile_error_hint(reason: &str) -> &'static str {
    match reason {
        "SW_MOBILE_LEASE_BUSY" => {
            "Inspect active leases with 'sw mobile session list' or release the holder with 'sw mobile session revoke <session-id>'."
        }
        "SW_MOBILE_ISOLATION_DENIED" => {
            "Keep observe-only (--caps observe) on personal phones, or pass --allow-physical for a dedicated managed test handset."
        }
        "SW_MOBILE_NO_RUNNER" => {
            "Configure a guest runner for Boat/VM sandboxes, or pass --local <serial> for a host-local Android emulator."
        }
        "SW_MOBILE_SESSION_NOT_FOUND" => {
            "Run 'sw mobile session list' to inspect active session IDs."
        }
        "SW_MOBILE_SESSION_INVALID" => {
            "Run 'sw mobile session open --help' for valid --local, --target, --caps, and --ttl options."
        }
        "SW_MOBILE_REVOKE_FAILED" => {
            "Inspect pending cleanups with 'sw mobile session list' before retrying revoke."
        }
        _ => "Run 'sw mobile session list' to inspect current session state.",
    }
}

pub(super) fn mobile_http_error(
    status: StatusCode,
    reason: &str,
    err: impl Into<String>,
) -> Response {
    let message = err.into();
    let code = error_code_for_status(status);
    let hint = mobile_error_hint(reason);
    (
        status,
        Json(json!({
            "ok": false,
            "reason": reason,
            "message": message,
            "error": {
                "code": code,
                "reason": reason,
                "message": message,
                "hint": hint,
            },
        })),
    )
        .into_response()
}

async fn open_session_handler(
    State(state): State<HttpState>,
    Json(body): Json<OpenSessionBody>,
) -> Response {
    let ttl_seconds = body.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if ttl_seconds <= 0 || ttl_seconds > MAX_TTL_SECONDS {
        return mobile_http_error(
            StatusCode::BAD_REQUEST,
            "SW_MOBILE_SESSION_INVALID",
            "ttl_seconds must be in 1..=86400",
        );
    }
    let (device_id, guest, backend): (String, String, Arc<dyn MobileToolBackend>) = match body
        .target_kind
    {
        MobileTargetKind::Guest => {
            let Some(runner) = state.guest_runner else {
                return mobile_http_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "SW_MOBILE_NO_RUNNER",
                    "no guest runner configured",
                );
            };
            if body.device_id.is_empty() {
                return mobile_http_error(
                    StatusCode::BAD_REQUEST,
                    "SW_MOBILE_SESSION_INVALID",
                    "device_id must be non-empty",
                );
            }
            if body.guest.is_empty() {
                return mobile_http_error(
                    StatusCode::BAD_REQUEST,
                    "SW_MOBILE_SESSION_INVALID",
                    "guest must be non-empty for guest mobile sessions",
                );
            }
            (
                body.device_id,
                body.guest,
                Arc::new(GuestMobileBackend::new(runner)),
            )
        }
        MobileTargetKind::Local => {
            if let Err(err) = validate_local_serial(&body.serial) {
                return mobile_http_error(
                    StatusCode::BAD_REQUEST,
                    "SW_MOBILE_SESSION_INVALID",
                    err,
                );
            }
            let canonical = canonical_local_device_id(&body.serial);
            if !body.device_id.is_empty() && body.device_id != canonical {
                return mobile_http_error(
                    StatusCode::BAD_REQUEST,
                    "SW_MOBILE_SESSION_INVALID",
                    format!("local session device_id must equal '{canonical}'"),
                );
            }
            if !body.guest.is_empty() && body.guest != "local" {
                return mobile_http_error(
                    StatusCode::BAD_REQUEST,
                    "SW_MOBILE_SESSION_INVALID",
                    "local session guest must be omitted or 'local'",
                );
            }
            if let Err(err) =
                check_local_isolation(&body.serial, &body.capabilities, body.allow_physical)
            {
                return mobile_http_error(StatusCode::FORBIDDEN, "SW_MOBILE_ISOLATION_DENIED", err);
            }
            let Some(process_runner) = state.process_runner.as_ref() else {
                return mobile_http_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "SW_MOBILE_NO_RUNNER",
                    "local mobile sessions are unavailable: no process runner configured",
                );
            };
            (
                canonical,
                "local".to_owned(),
                Arc::new(LocalAdbBackend::new(Arc::clone(process_runner))),
            )
        }
    };
    let grant = MobileSessionGrant {
        name: body.name.unwrap_or_else(|| device_id.clone()),
        platform: body.platform.unwrap_or_else(|| "android".into()),
        device_id,
        serial: body.serial,
        boot_id: body.boot_id,
        guest,
        target_kind: body.target_kind,
        capabilities: body.capabilities,
        allowed_packages: body.allowed_packages,
        allowed_open_prefixes: body.allowed_open_prefixes,
        ttl: SignedDuration::from_secs(ttl_seconds),
    };
    match state
        .manager
        .open_managed_session(&state.socket_dir, grant, backend)
    {
        Ok(info) => (StatusCode::OK, Json(info)).into_response(),
        Err(err) if err.contains("already holds") || err.contains("pending cleanup") => {
            mobile_http_error(StatusCode::CONFLICT, "SW_MOBILE_LEASE_BUSY", err)
        }
        Err(err) => mobile_http_error(StatusCode::BAD_REQUEST, "SW_MOBILE_SESSION_INVALID", err),
    }
}

async fn list_sessions_handler(State(state): State<HttpState>) -> Json<SessionsSnapshot> {
    Json(state.manager.list_sessions())
}

async fn revoke_session_handler(
    State(state): State<HttpState>,
    AxumPath(id): AxumPath<String>,
    raw_body: Bytes,
) -> Response {
    let reason = if raw_body.is_empty() {
        "api revoke".to_owned()
    } else {
        match serde_json::from_slice::<RevokeBody>(&raw_body) {
            Ok(body) => body.reason.unwrap_or_else(|| "api revoke".into()),
            Err(err) => {
                return mobile_http_error(
                    StatusCode::BAD_REQUEST,
                    "SW_MOBILE_SESSION_INVALID",
                    format!("invalid JSON body: {err}"),
                );
            }
        }
    };
    match state.manager.shutdown_session(&id, &reason).await {
        Ok(outcome) => (StatusCode::OK, Json(outcome)).into_response(),
        Err(err) if err.starts_with("unknown mobile session ") => {
            mobile_http_error(StatusCode::NOT_FOUND, "SW_MOBILE_SESSION_NOT_FOUND", err)
        }
        Err(err) => mobile_http_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SW_MOBILE_REVOKE_FAILED",
            err,
        ),
    }
}

async fn boot_change_handler(
    State(state): State<HttpState>,
    AxumPath(device_id): AxumPath<String>,
    Json(body): Json<BootChangeBody>,
) -> Response {
    if body.new_boot_id.is_empty() {
        return mobile_http_error(
            StatusCode::BAD_REQUEST,
            "SW_MOBILE_SESSION_INVALID",
            "new_boot_id must be non-empty",
        );
    }
    let summaries = state
        .manager
        .notify_boot_change(&device_id, &body.new_boot_id)
        .await;
    let revoked: Vec<SessionRevokeOutcome> =
        summaries.into_iter().map(outcome_from_summary).collect();
    (
        StatusCode::OK,
        Json(json!({
            "device_id": device_id,
            "new_boot_id": body.new_boot_id,
            "revoked": revoked,
        })),
    )
        .into_response()
}
