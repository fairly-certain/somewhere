//! Daemon-mediated cross-host and cloud file copy route (`POST /v1/transfers/copy`).
//!
//! Lets `sw machine cp <src>:<path> <dst>:<path>` delegate route selection and execution to `swd`
//! so production transfers use authenticated `/v1/peers/transfers/*` streams, local `FileTransfer`
//! streaming, or brokered R2/S3/GCS object rendezvous when above the crossover threshold, and
//! accurately report the route actually executed.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use sw_kernel::{Code, EffectError, EffectFuture, Reason, Refusal};

use crate::errors;
use crate::server::Transport;

/// Request body for `POST /v1/transfers/copy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferCopyRequest {
    pub src_machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_host: Option<String>,
    pub src_path: String,
    pub dst_machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_host: Option<String>,
    pub dst_path: String,
    /// Optional explicit permission bits (`0o000..=0o777`). When omitted, preserves source mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Network scope policy (`"local_only"`, `"existing_control_only"`, or `"approved_network"`).
    #[serde(default = "default_network_scope")]
    pub network_scope: String,
    /// Optional rendezvous crossover override in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crossover_bytes: Option<u64>,
    /// Optional chunk size ceiling in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_bytes: Option<u64>,
}

fn default_network_scope() -> String {
    "approved_network".to_owned()
}

/// Verified copy receipt returned by `POST /v1/transfers/copy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferCopyResponse {
    pub route: String,
    pub bytes: u64,
    pub chunks: u32,
    pub sha256: String,
    pub mode: u32,
    #[serde(default)]
    pub resumed_bytes: u64,
}

/// Composition-root hook backing `POST /v1/transfers/copy`.
pub trait TransferCopy: Send + Sync + std::fmt::Debug {
    fn copy_file<'a>(
        &'a self,
        req: TransferCopyRequest,
    ) -> EffectFuture<'a, Result<TransferCopyResponse, EffectError>>;
}

impl Transport {
    /// Serves `POST /v1/transfers/copy` through `handler`.
    #[must_use]
    pub fn with_transfer_copy(mut self, handler: Arc<dyn TransferCopy>) -> Self {
        self.transfer_copy = Some(handler);
        self
    }
}

pub(crate) fn router(handler: Option<Arc<dyn TransferCopy>>) -> Router {
    Router::new()
        .route("/v1/transfers/copy", post(post_transfer_copy))
        .with_state(handler)
}

async fn post_transfer_copy(
    State(handler): State<Option<Arc<dyn TransferCopy>>>,
    axum::Json(req): axum::Json<TransferCopyRequest>,
) -> Response {
    let Some(handler) = handler else {
        let refusal = Refusal::new(
            Code::Failed,
            Reason::new("SW_TRANSFER_UNSUPPORTED"),
            "cross-machine transfer copy coordinator is not attached on this daemon",
        );
        return errors::raw(StatusCode::NOT_IMPLEMENTED, &refusal);
    };
    match handler.copy_file(req).await {
        Ok(receipt) => (StatusCode::OK, axum::Json(receipt)).into_response(),
        Err(err) => {
            let refusal = Refusal::new(err.code, err.reason, err.message);
            let status = if refusal.reason.as_str() == "SW_TRANSFER_NETWORK_FORBIDDEN"
                || refusal.reason.as_str() == "SW_TRANSFER_REVOKED"
            {
                StatusCode::FORBIDDEN
            } else if refusal.reason.as_str() == "SW_TRANSFER_UNSUPPORTED" {
                StatusCode::NOT_IMPLEMENTED
            } else {
                errors::status_of(&refusal)
            };
            errors::raw(status, &refusal)
        }
    }
}
