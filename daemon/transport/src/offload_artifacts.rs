//! Streaming HTTP retrieval for durable verified offload artefacts:
//! `GET /v1/offload/artifacts/{id}`.
//!
//! Enforces peer authentication (`guard`), Context isolation (`caller.context`), and bounded
//! streaming reads from disk so large offload artefacts materialise on the CLI without ever
//! buffering the entire payload in RAM.

use std::io::Read as _;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::stream;
use sw_compute::{OffloadArtifactStore, validate_offload_artifact_id};
use sw_kernel::{Code, Reason, Refusal};

use crate::errors;
use crate::guard::Caller;
use crate::server::Transport;

/// Streaming read buffer size per HTTP body chunk (64 KiB).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct ArtifactState {
    store: Option<Arc<dyn OffloadArtifactStore>>,
}

impl Transport {
    /// Serves `/v1/offload/artifacts/{id}` from `store` (private daemon-owned disk storage).
    #[must_use]
    pub fn with_offload_artifacts(mut self, store: Arc<dyn OffloadArtifactStore>) -> Self {
        self.offload_artifacts = Some(store);
        self
    }
}

pub(crate) fn router(store: Option<Arc<dyn OffloadArtifactStore>>) -> Router {
    Router::new()
        .route("/v1/offload/artifacts/{id}", get(get_offload_artifact))
        .with_state(ArtifactState { store })
}

fn artifact_not_found(message: impl Into<String>) -> Response {
    let refusal = Refusal::new(
        Code::Failed,
        Reason::new("SW_ARTIFACT_UNKNOWN"),
        message.into(),
    );
    match errors::error_response(&refusal, serde_json::Map::new()) {
        Ok(body) => (StatusCode::NOT_FOUND, axum::Json(body)).into_response(),
        Err(err) => errors::unmapped(err),
    }
}

fn artifact_unavailable(message: impl Into<String>) -> Response {
    let refusal = Refusal::new(Code::Failed, Reason::new("SW_DAEMON_ERROR"), message.into());
    match errors::error_response(&refusal, serde_json::Map::new()) {
        Ok(body) => (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(body)).into_response(),
        Err(err) => errors::unmapped(err),
    }
}

async fn get_offload_artifact(
    State(state): State<ArtifactState>,
    Extension(caller): Extension<Caller>,
    Path(id): Path<String>,
) -> Response {
    if !validate_offload_artifact_id(&id) {
        return artifact_not_found("invalid offload artifact identifier");
    }
    let Some(store) = state.store.clone() else {
        return artifact_not_found("durable offload artifact store is not configured");
    };
    let context_id = caller.context.as_str().to_owned();
    let mut open_tasks = tokio::task::JoinSet::new();
    open_tasks.spawn_blocking(move || store.open_for_context(&id, &context_id));
    let opened = match open_tasks.join_next().await {
        Some(Ok(Ok(Some(opened)))) => opened,
        Some(Ok(Ok(None))) => return artifact_not_found("offload artifact not found"),
        Some(Ok(Err(detail))) => return artifact_unavailable(detail),
        Some(Err(err)) => return artifact_unavailable(format!("artifact read task failed: {err}")),
        None => return artifact_unavailable("artifact open task did not complete"),
    };

    let size_bytes = opened.size_bytes;
    let sha256_header = format!("sha256:{}", opened.sha256);
    let body_stream = stream::unfold(Some((opened.file, size_bytes)), |state| async move {
        let (mut file, remaining) = state?;
        if remaining == 0 {
            return None;
        }
        let want =
            usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64)).unwrap_or(STREAM_CHUNK_BYTES);
        let mut read_tasks = tokio::task::JoinSet::new();
        read_tasks.spawn_blocking(move || {
            let mut buf = vec![0u8; want];
            match file.read(&mut buf) {
                Ok(0) => Ok((file, Vec::new())),
                Ok(n) => {
                    buf.truncate(n);
                    Ok((file, buf))
                }
                Err(err) => Err(err),
            }
        });
        match read_tasks.join_next().await {
            Some(Ok(Ok((_, chunk)))) if chunk.is_empty() => Some((
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "offload artifact ended before declared length",
                )),
                None,
            )),
            Some(Ok(Ok((file, chunk)))) => {
                let next_rem = remaining.saturating_sub(chunk.len() as u64);
                let next_state = (next_rem > 0).then_some((file, next_rem));
                Some((Ok(axum::body::Bytes::from(chunk)), next_state))
            }
            Some(Ok(Err(err))) => Some((Err(err), None)),
            Some(Err(err)) => Some((Err(std::io::Error::other(err.to_string())), None)),
            None => Some((
                Err(std::io::Error::other("artifact read task did not complete")),
                None,
            )),
        }
    });

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(len) = HeaderValue::from_str(&size_bytes.to_string()) {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    if let Ok(digest) = HeaderValue::from_str(&sha256_header) {
        headers.insert("x-sw-artifact-sha256", digest);
    }
    (StatusCode::OK, headers, Body::from_stream(body_stream)).into_response()
}
