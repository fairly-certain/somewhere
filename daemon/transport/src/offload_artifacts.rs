//! Streaming HTTP retrieval for durable verified offload artefacts:
//! `GET /v1/offload/artifacts/{id}`.
//!
//! Enforces peer authentication (`guard`), Context isolation (`caller.context`), live Context
//! and client-device revocation checks on every streamed chunk, and bounded streaming reads
//! from disk so large offload artefacts materialise without buffering whole payloads in RAM.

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
use sw_kernel::{Code, ContextId, Reason, Refusal};

use crate::client_devices::ClientDevices;
use crate::context::{AllowedContexts, check_allowed_context};
use crate::errors;
use crate::guard::Caller;
use crate::server::Transport;

/// Streaming read buffer size per HTTP body chunk (64 KiB).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
struct ArtifactState {
    store: Option<Arc<dyn OffloadArtifactStore>>,
    allowed_contexts: AllowedContexts,
    client_devices: Option<Arc<dyn ClientDevices>>,
}

impl Transport {
    /// Serves `/v1/offload/artifacts/{id}` from `store` (private daemon-owned disk storage).
    #[must_use]
    pub fn with_offload_artifacts(mut self, store: Arc<dyn OffloadArtifactStore>) -> Self {
        self.offload_artifacts = Some(store);
        self
    }
}

pub(crate) fn from_transport(transport: &Transport) -> Router {
    Router::new()
        .route("/v1/offload/artifacts/{id}", get(get_offload_artifact))
        .with_state(ArtifactState {
            store: transport.offload_artifacts.clone(),
            allowed_contexts: transport.allowed_contexts.clone(),
            client_devices: transport.client_devices(),
        })
}

pub(crate) fn aux_routers(transport: &Transport) -> Router {
    crate::fast::router(transport.daemon.clone(), transport.fast.clone())
        .merge(crate::preview::router(
            transport.daemon.clone(),
            transport.preview_urls.clone(),
            transport.context_view_policy.clone(),
        ))
        .merge(crate::devices::router(
            transport.daemon.clone(),
            transport.device_seats.clone(),
        ))
        .merge(crate::host_tailscale::router(
            transport.daemon.clone(),
            transport.host_tailscale.clone(),
        ))
        .merge(crate::client_devices::router(
            transport.daemon.clone(),
            transport.client_devices(),
            transport.device_seats.clone(),
        ))
        .merge(from_transport(transport))
        .merge(crate::transfer_copy::router(
            transport.transfer_copy.clone(),
        ))
        .merge(crate::ui::socket_router(transport.daemon.clone()))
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

async fn check_live_authority(
    allowed_contexts: &AllowedContexts,
    client_devices: Option<&Arc<dyn ClientDevices>>,
    context: &ContextId,
    remote_device_id: Option<&str>,
) -> Result<(), std::io::Error> {
    if check_allowed_context(context, allowed_contexts.snapshot().as_deref()).is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "context access revoked during artifact stream",
        ));
    }
    if let (Some(device_id), Some(devices)) = (remote_device_id, client_devices) {
        let active = devices
            .lookup_by_id(device_id)
            .await
            .ok()
            .flatten()
            .is_some_and(|d| d.is_active() && d.allows_context(context));
        if !active {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "client device authorization revoked during artifact stream",
            ));
        }
    }
    Ok(())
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
    let remote_device_id = caller.remote_client().map(|rc| rc.device_id.clone());
    if check_live_authority(
        &state.allowed_contexts,
        state.client_devices.as_ref(),
        &caller.context,
        remote_device_id.as_deref(),
    )
    .await
    .is_err()
    {
        return artifact_not_found("offload artifact access revoked");
    }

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
    let allowed = state.allowed_contexts.clone();
    let devices = state.client_devices.clone();
    let stream_ctx = caller.context.clone();
    let body_stream = stream::unfold(
        Some((
            opened.file,
            size_bytes,
            allowed,
            devices,
            stream_ctx,
            remote_device_id,
        )),
        |state| async move {
            let (mut file, remaining, allowed, devices, stream_ctx, remote_device_id) = state?;
            if remaining == 0 {
                return None;
            }
            if let Err(err) = check_live_authority(
                &allowed,
                devices.as_ref(),
                &stream_ctx,
                remote_device_id.as_deref(),
            )
            .await
            {
                return Some((Err(err), None));
            }
            let want = usize::try_from(remaining.min(STREAM_CHUNK_BYTES as u64))
                .unwrap_or(STREAM_CHUNK_BYTES);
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
                    let next_state = (next_rem > 0).then_some((
                        file,
                        next_rem,
                        allowed,
                        devices,
                        stream_ctx,
                        remote_device_id,
                    ));
                    Some((Ok(axum::body::Bytes::from(chunk)), next_state))
                }
                Some(Ok(Err(err))) => Some((Err(err), None)),
                Some(Err(err)) => Some((Err(std::io::Error::other(err.to_string())), None)),
                None => Some((
                    Err(std::io::Error::other("artifact read task did not complete")),
                    None,
                )),
            }
        },
    );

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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Write as _;

    use futures_util::StreamExt as _;
    use sw_compute::{OffloadArtifactWriter, OpenedOffloadArtifact};
    use sw_kernel::Principal;

    use super::*;
    use crate::guard::Peer;

    #[derive(Debug)]
    struct StaticStore {
        file_path: std::path::PathBuf,
        size: u64,
    }

    impl OffloadArtifactStore for StaticStore {
        fn begin_write(
            &self,
            _context_id: &str,
            _declared_path: &str,
        ) -> Result<Box<dyn OffloadArtifactWriter>, String> {
            Err("unused".into())
        }

        fn open_for_context(
            &self,
            artifact_id: &str,
            context_id: &str,
        ) -> Result<Option<OpenedOffloadArtifact>, String> {
            if context_id != "work" {
                return Ok(None);
            }
            let file = std::fs::File::open(&self.file_path).map_err(|e| e.to_string())?;
            Ok(Some(OpenedOffloadArtifact {
                artifact_id: artifact_id.to_owned(),
                path: "dist/big.bin".into(),
                sha256: "a".repeat(64),
                size_bytes: self.size,
                file,
            }))
        }
    }

    #[tokio::test]
    async fn mid_stream_context_revocation_aborts_active_artifact_download() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("payload.bin");
        let payload = vec![0x5Au8; STREAM_CHUNK_BYTES * 3];
        {
            let mut f = std::fs::File::create(&path).expect("create");
            f.write_all(&payload).expect("write");
        }
        let work = ContextId::new("work").expect("ctx");
        let allowed = AllowedContexts::new(Some(BTreeSet::from([work.clone()])));
        let store: Arc<dyn OffloadArtifactStore> = Arc::new(StaticStore {
            file_path: path,
            size: payload.len() as u64,
        });
        let state = ArtifactState {
            store: Some(store),
            allowed_contexts: allowed.clone(),
            client_devices: None,
        };
        let caller = Caller {
            principal: "alice@local".parse::<Principal>().expect("principal"),
            peer: Peer {
                uid: 1000,
                gid: 1000,
                pid: Some(1),
            },
            context: work,
            all_contexts: false,
            socket: None,
            remote_client: None,
        };

        let resp = get_offload_artifact(
            State(state),
            Extension(caller),
            Path(format!("art_{}", "a".repeat(32))),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut data_stream = resp.into_body().into_data_stream();

        // First 64 KiB chunk succeeds while Context is allowed.
        let first = data_stream
            .next()
            .await
            .expect("first frame")
            .expect("first ok");
        assert_eq!(first.len(), STREAM_CHUNK_BYTES);

        // Revoke "work" Context mid-stream -> next frame MUST fail instead of completing.
        allowed.replace(Some(BTreeSet::new()));
        let second = data_stream.next().await.expect("second frame");
        assert!(second.is_err(), "revoked context must abort active stream");
    }
}
