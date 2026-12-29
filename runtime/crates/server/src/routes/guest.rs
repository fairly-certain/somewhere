//! Full-duplex guest-control streaming, credential-control, and live guest-agent upgrade routes.

use std::collections::BTreeMap;
use std::path::Path as StdPath;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_util::StreamExt as _;
use serde::Deserialize;
use sw_machined_core::fs::read_regular_bounded;
use sw_machined_core::protocol::PROTOCOL_HEADER;
use sw_machined_core::security::require_protected;
use sw_machined_guest::{
    CONTROL_PORT, CREDENTIAL_PORT, GUEST_STREAM_CONTENT_TYPE, GuestUpgradeConfig,
    MAX_GUEST_AGENT_BINARY_BYTES, dial_firecracker_vsock, upgrade_guest_agent,
    verify_guest_agent_binary,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::error::{ServerError, ServerResult, protocol_version_str};
use crate::routes::{SMALL_JSON_LIMIT, json_ok, require_id_or_404, run_blocking, strict_json};
use crate::state::AppState;

const VSOCK_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const VSOCK_BANNER_MAX_BYTES: usize = 128;
const GUEST_UPGRADE_TIMEOUT: Duration = Duration::from_secs(60);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/machines/{id}/guest-control", post(guest_control))
        .route(
            "/v1/machines/{id}/credential-control",
            post(credential_control),
        )
        .route("/v1/machines/{id}/guest-upgrade", post(guest_upgrade))
}

#[derive(Debug, Deserialize)]
struct GuestUpgradeReq {
    #[serde(default)]
    binary_path: String,
    #[serde(default)]
    expected_sha256: String,
    #[serde(default)]
    expected_attempt_id: Option<String>,
    #[serde(default)]
    version: String,
}

async fn guest_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<Response> {
    handle_stream(state, id, query, headers, body, false).await
}

async fn credential_control(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    headers: HeaderMap,
    body: Body,
) -> ServerResult<Response> {
    require_protected()
        .map_err(|err| ServerError::forbidden("credentials-forbidden", err.to_string()))?;
    handle_stream(state, id, query, headers, body, true).await
}

async fn handle_stream(
    state: AppState,
    id: String,
    query: BTreeMap<String, String>,
    headers: HeaderMap,
    body: Body,
    credentials: bool,
) -> ServerResult<Response> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct != GUEST_STREAM_CONTENT_TYPE {
        return Err(ServerError::bad_request(
            "invalid-guest-stream",
            "expected the supported binary guest stream",
        ));
    }

    let permit = state.guest_slots.clone().try_acquire_owned().map_err(|_| {
        ServerError::too_many_requests(
            "guest-capacity",
            "runtime guest connection capacity is full",
        )
    })?;

    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let machine = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;

    if credentials && machine.spec.purpose == "reusable-builder" {
        return Err(ServerError::forbidden(
            "credentials-forbidden",
            "reusable builders do not accept credential delivery",
        ));
    }
    if machine.spec.purpose == "reusable-builder" {
        return Err(ServerError::forbidden(
            "reusable-builder-protected",
            "reusable builders require fixed public build work; unrestricted guest commands are excluded",
        ));
    }

    let attempt = state.store.latest_launch_for_machine(&id)?.ok_or_else(|| {
        ServerError::conflict(
            "guest-unavailable",
            "guest execution requires a verified running machine; no machine was started",
        )
    })?;
    if let Some(expected) = query.get("expected_attempt_id").filter(|s| !s.is_empty())
        && attempt.id != *expected
    {
        return Err(ServerError::conflict(
            "launch_changed",
            "guest machine launch attempt changed; re-read machine state before retrying",
        ));
    }
    if !matches!(attempt.stage.as_str(), "running" | "starting") {
        return Err(ServerError::conflict(
            "guest-unavailable",
            "guest execution requires a verified running machine; no machine was started",
        ));
    }

    let vsock_base = attempt
        .plan
        .as_ref()
        .and_then(|p| p.vsock_socket.as_deref())
        .ok_or_else(|| {
            ServerError::conflict("guest-unavailable", "running launch has no vsock socket")
        })?;
    let port = if credentials {
        CREDENTIAL_PORT
    } else {
        CONTROL_PORT
    };
    let mut vsock = UnixStream::connect(vsock_base).await.map_err(|err| {
        ServerError::conflict(
            "guest-unavailable",
            "guest execution requires a verified running machine; no machine was started",
        )
        .with_detail(err.to_string())
    })?;
    vsock_connect_handshake(&mut vsock, port).await?;

    let (mut vsock_read, mut vsock_write) = vsock.into_split();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let mut pump = JoinSet::new();

    // Inbound request body -> vsock socket (zeroized buffer for credentials).
    pump.spawn(async move {
        let mut stream = body.into_data_stream();
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(data) => {
                    let buf = Zeroizing::new(data.to_vec());
                    if vsock_write.write_all(&buf).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = vsock_write.shutdown().await;
    });

    // Vsock socket -> HTTP response stream.
    pump.spawn(async move {
        let _permit = permit;
        let mut buf = Zeroizing::new(vec![0u8; 32 << 10]);
        loop {
            match vsock_read.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });

    // Attach pump lifetime to the response stream drop.
    let out_stream = futures_util::stream::unfold((rx, pump), |(mut rx, mut pump)| async move {
        match rx.recv().await {
            Some(item) => Some((item, (rx, pump))),
            None => {
                pump.abort_all();
                while pump.join_next().await.is_some() {}
                None
            }
        }
    });

    let mut response = (StatusCode::OK, Body::from_stream(out_stream)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(GUEST_STREAM_CONTENT_TYPE),
    );
    response.headers_mut().insert(
        PROTOCOL_HEADER,
        HeaderValue::from_static(protocol_version_str()),
    );
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(response)
}

async fn vsock_connect_handshake(stream: &mut UnixStream, port: u32) -> ServerResult<()> {
    let connect_cmd = format!("CONNECT {port}\n");
    tokio::time::timeout(VSOCK_HANDSHAKE_TIMEOUT, async {
        stream.write_all(connect_cmd.as_bytes()).await?;
        stream.flush().await?;
        let mut banner = Vec::with_capacity(VSOCK_BANNER_MAX_BYTES);
        let mut got_newline = false;
        while banner.len() < VSOCK_BANNER_MAX_BYTES {
            let mut byte = [0u8; 1];
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vsock handshake closed before OK banner",
                ));
            }
            banner.push(byte[0]);
            if byte[0] == b'\n' {
                got_newline = true;
                break;
            }
        }
        if !got_newline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vsock handshake banner exceeded 128 bytes",
            ));
        }
        let text = std::str::from_utf8(&banner).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "vsock banner not UTF-8")
        })?;
        if !text.starts_with("OK ") || !text.ends_with('\n') {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected vsock handshake response: {}", text.trim()),
            ));
        }
        let host_port: u32 = text["OK ".len()..].trim().parse().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid host port in vsock OK banner",
            )
        })?;
        if host_port == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "vsock host port must be non-zero",
            ));
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| {
        ServerError::new(
            StatusCode::GATEWAY_TIMEOUT,
            "guest-unavailable",
            "Firecracker vsock CONNECT handshake timed out",
        )
    })?
    .map_err(|err| {
        ServerError::conflict(
            "guest-unavailable",
            "Firecracker vsock CONNECT handshake failed",
        )
        .with_detail(err.to_string())
    })
}

async fn guest_upgrade(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> ServerResult<Response> {
    require_id_or_404(&id, "machine-not-found", "no such machine")?;
    let req: GuestUpgradeReq = strict_json(
        &body,
        SMALL_JSON_LIMIT,
        "invalid-guest-upgrade",
        "expected a valid guest upgrade request within the message limit",
    )?;
    let _ = state
        .store
        .get_machine(&id)?
        .ok_or_else(|| ServerError::not_found("machine-not-found", "no such machine"))?;
    let attempt = state.store.latest_launch_for_machine(&id)?.ok_or_else(|| {
        ServerError::conflict(
            "guest-unavailable",
            "guest upgrade requires a verified running machine",
        )
    })?;
    if let Some(expected) = req.expected_attempt_id.as_deref().filter(|s| !s.is_empty())
        && attempt.id != expected
    {
        return Err(ServerError::conflict(
            "launch_changed",
            "guest machine launch attempt changed; re-read machine state before retrying",
        ));
    }
    if req.binary_path.is_empty() {
        return Err(ServerError::bad_request(
            "SW_GUEST_UPGRADE_INVALID",
            "guest upgrade requires binary_path",
        ));
    }
    let vsock_base = attempt
        .plan
        .as_ref()
        .and_then(|p| p.vsock_socket.as_deref())
        .ok_or_else(|| {
            ServerError::conflict("guest-unavailable", "running launch has no vsock socket")
        })?
        .to_owned();
    let expected_boot_id = attempt.process.guest_boot_id.clone().unwrap_or_default();
    let version = req.version.clone();
    let ack = run_blocking(move || -> ServerResult<_> {
        let bytes =
            read_regular_bounded(StdPath::new(&req.binary_path), MAX_GUEST_AGENT_BINARY_BYTES)?;
        let verified = verify_guest_agent_binary(&bytes, &req.expected_sha256, None, None)?;
        let stream = dial_firecracker_vsock(
            StdPath::new(&vsock_base),
            CONTROL_PORT,
            VSOCK_HANDSHAKE_TIMEOUT,
        )?;
        let config = GuestUpgradeConfig {
            expected_boot_id,
            ..GuestUpgradeConfig::default()
        };
        Ok(upgrade_guest_agent(
            stream,
            &verified,
            &config,
            GUEST_UPGRADE_TIMEOUT,
        )?)
    })
    .await?;
    json_ok(&serde_json::json!({
        "machine_id": id,
        "upgraded": true,
        "sha256": ack.binary_sha256,
        "to_version": version,
        "exit_code": ack.exit_code,
    }))
}
