//! Structured HTTP error responses matching `sw-machined`'s JSON `ApiError` envelope.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sw_machined_core::error::{ApiError, CoreError};
use sw_machined_core::protocol::{PROTOCOL_HEADER, PROTOCOL_VERSION};
use sw_machined_guest::GuestError;
use sw_machined_store::StoreError;

/// Convenience result alias for HTTP route handlers and daemon services.
pub type ServerResult<T> = Result<T, ServerError>;

/// HTTP error carrying a status code and `ApiError` payload.
#[derive(Debug, Clone)]
pub struct ServerError {
    pub status: StatusCode,
    pub body: ApiError,
}

impl ServerError {
    /// Builds a structured error response without step/detail metadata.
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            body: ApiError::new(code, message),
        }
    }

    /// Attaches `step` and optional `detail` fields to the error envelope.
    pub fn with_step(mut self, step: impl Into<String>, detail: impl Into<String>) -> Self {
        self.body = self.body.with_step(step, detail);
        self
    }

    /// Attaches a `detail` string without changing `step`.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        let d = detail.into();
        self.body.detail = (!d.is_empty()).then_some(d);
        self
    }

    pub fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn forbidden(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    pub fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn too_many_requests(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, code, message)
    }

    pub fn upgrade_required(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UPGRADE_REQUIRED, code, message)
    }

    pub fn service_unavailable(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }

    pub fn internal(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, code, message)
    }
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HTTP {} {}: {}",
            self.status.as_u16(),
            self.body.code,
            self.body.message
        )
    }
}

impl std::error::Error for ServerError {}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let payload = serde_json::to_vec(&self.body).unwrap_or_else(|_| {
            br#"{"code":"internal-error","message":"failed to encode error response"}"#.to_vec()
        });
        let mut response = (self.status, payload).into_response();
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
}

/// Static string value for `X-Sw-Runtime-Protocol`.
pub const fn protocol_version_str() -> &'static str {
    let _ = PROTOCOL_VERSION;
    "1"
}

impl From<StoreError> for ServerError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound { entity, id } => Self::not_found(
                format!("{entity}-not-found"),
                format!("{entity} not found: {id}"),
            ),
            StoreError::Conflict { code, message } => Self::conflict(code, message),
            StoreError::Invalid { code, message } => Self::bad_request(code, message),
            StoreError::GenerationRetained(id) => Self::conflict(
                "generation-retained",
                format!("disk generation is still referenced: {id}"),
            ),
            StoreError::Locked(path) => Self::conflict("registry-locked", path),
            StoreError::Schema(msg) => Self::internal("registry-schema-mismatch", msg),
            StoreError::Core(core) => Self::from(core),
            StoreError::Sqlite(sql) => Self::conflict("registry-sqlite-error", sql.to_string()),
            StoreError::Json(j) => Self::internal("registry-json-error", j.to_string()),
        }
    }
}

impl From<CoreError> for ServerError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Runtime(r) => {
                let status = StatusCode::from_u16(r.status).unwrap_or(StatusCode::CONFLICT);
                Self::new(status, r.code, r.message).with_step(r.step, r.detail)
            }
            CoreError::Invalid { code, message } => Self::bad_request(code, message),
            CoreError::MessageLimit(msg) => {
                Self::new(StatusCode::PAYLOAD_TOO_LARGE, "message-limit", msg)
            }
            CoreError::Security(msg) => Self::forbidden("security-error", msg),
            CoreError::Unsupported(msg) => {
                Self::new(StatusCode::NOT_IMPLEMENTED, "unsupported-platform", msg)
            }
            CoreError::Fs { code, message } => Self::conflict(code, message),
            CoreError::Process { code, message } => Self::conflict(code, message),
            CoreError::Protocol(msg) => Self::bad_request("protocol-error", msg),
            CoreError::Cancelled(msg) => Self::conflict("cancelled", msg),
            CoreError::Json(j) => Self::bad_request("invalid-json", j.to_string()),
            CoreError::Io { context, source } => {
                Self::internal("io-error", format!("{context}: {source}"))
            }
        }
    }
}

impl From<GuestError> for ServerError {
    fn from(err: GuestError) -> Self {
        match err {
            GuestError::Timeout => Self::new(
                StatusCode::GATEWAY_TIMEOUT,
                "guest-timeout",
                "guest operation timed out",
            ),
            GuestError::Invalid { code, message } => Self::bad_request(code, message),
            GuestError::Core(c) => Self::from(c),
            GuestError::Unsupported(msg) => {
                Self::new(StatusCode::NOT_IMPLEMENTED, "unsupported-platform", msg)
            }
            other => Self::conflict(other.code().to_owned(), other.to_string()),
        }
    }
}

impl From<serde_json::Error> for ServerError {
    fn from(err: serde_json::Error) -> Self {
        Self::bad_request("invalid-json", err.to_string())
    }
}
