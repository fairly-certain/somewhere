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

use super::backend::{GuestMobileBackend, MobileToolBackend};
use super::manager_api::{SessionRevokeOutcome, SessionsSnapshot, outcome_from_summary};
use super::{MobileSessionGrant, MobileSessionManager};

const DEFAULT_TTL_SECONDS: i64 = 300;
const MAX_TTL_SECONDS: i64 = 86_400;
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct OpenSessionBody {
    device_id: String,
    serial: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    boot_id: String,
    guest: String,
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
    socket_dir: PathBuf,
}

/// Builds the local Unix-socket HTTP router for `/v1/mobile/*`, protected by `sw_transport::guard`.
pub fn router(
    manager: Arc<MobileSessionManager>,
    guest_runner: Option<Arc<dyn GuestRunner>>,
    socket_dir: PathBuf,
    owner: sw_transport::Owner,
) -> Router {
    let state = HttpState {
        manager,
        guest_runner,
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
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(owner),
            sw_transport::guard::guard,
        ))
}

fn mobile_http_error(status: StatusCode, reason: &str, err: impl Into<String>) -> Response {
    let message = err.into();
    (
        status,
        Json(json!({
            "ok": false,
            "reason": reason,
            "message": message,
            "error": message,
        })),
    )
        .into_response()
}

async fn open_session_handler(
    State(state): State<HttpState>,
    Json(body): Json<OpenSessionBody>,
) -> Response {
    let Some(runner) = state.guest_runner else {
        return mobile_http_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "SW_MOBILE_NO_RUNNER",
            "no guest runner configured",
        );
    };
    let ttl_seconds = body.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if ttl_seconds <= 0 || ttl_seconds > MAX_TTL_SECONDS {
        return mobile_http_error(
            StatusCode::BAD_REQUEST,
            "SW_MOBILE_SESSION_INVALID",
            "ttl_seconds must be in 1..=86400",
        );
    }
    let grant = MobileSessionGrant {
        name: body.name.unwrap_or_else(|| body.device_id.clone()),
        platform: body.platform.unwrap_or_else(|| "android".into()),
        device_id: body.device_id,
        serial: body.serial,
        boot_id: body.boot_id,
        guest: body.guest,
        capabilities: body.capabilities,
        allowed_packages: body.allowed_packages,
        allowed_open_prefixes: body.allowed_open_prefixes,
        ttl: SignedDuration::from_secs(ttl_seconds),
    };
    let backend: Arc<dyn MobileToolBackend> = Arc::new(GuestMobileBackend::new(runner));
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
