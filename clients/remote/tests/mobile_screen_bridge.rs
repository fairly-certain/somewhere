//! End-to-end mobile control-plane bridge integration tests (`sw-client-core` +
//! `sw-client-remote`):
//! - `IrohClientBridge::open_core` / `Core::with_connector(..., bridge.foreign_connector())`,
//! - `IrohClientBridge::bind_unix_bridge_blocking` (`0600` app-sandbox socket + `Core::new`),
//! - `DirectTcpConnector` (`open_core` and `Core::with_connector`),
//! - `DirectHttpsConnector` fail-closed trust root / cert-pin validation.
//!
//! Exercises `devices_seats_json()`, `devices_screen_start_v2("local", ...)`, and
//! `devices_screen_stop(Some("local"), Some(sid))` with `X-Sw-Context` propagation.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: integration tests run real iroh/TCP loops on the real Tokio clock"
)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use iroh::RelayMode;
use iroh::endpoint::{Builder, Endpoint, PortmapperConfig};
use serde_json::{Value, json};
use sw_client_core::{Core, CoreConfig, ForeignStreamConnector};
use sw_client_remote::{
    ALPN_SW_CLIENT_V1, DirectHttpsConfig, DirectHttpsConnector, DirectTcpConnector,
    IrohClientBridge, RemoteClientConfig, pq_crypto_provider,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

fn core_config(socket_path: &Path, store_path: &Path) -> CoreConfig {
    CoreConfig {
        socket_path: socket_path.display().to_string(),
        store_path: store_path.display().to_string(),
        client: "somewhere-ipad".into(),
        principal: None,
        request_timeout_ms: 5_000,
        liveness_ms: 10_000,
        receipt_ttl_ms: 60_000,
        retry: sw_client_core::RetryPolicy::default(),
        seed: Some(42),
    }
}

/// Minimal stateful HTTP/1.1 mock responder for `/v1/devices/{seats,screen/start,screen/stop}`.
async fn handle_http_stream<R, W>(
    mut reader: R,
    mut writer: W,
    seen_contexts: Arc<Mutex<Vec<Option<String>>>>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match reader.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.lines();
        let req_line = lines.next().unwrap_or_default();
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let target = parts.next().unwrap_or_default().to_owned();

        let mut content_length = 0usize;
        let mut close_conn = false;
        let mut ctx_hdr = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("Content-Length") {
                    content_length = v.trim().parse().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("Connection")
                    && v.trim().eq_ignore_ascii_case("close")
                {
                    close_conn = true;
                } else if k.eq_ignore_ascii_case("X-Sw-Context") {
                    ctx_hdr = Some(v.trim().to_owned());
                }
            }
        }
        while buf.len() < head_end + content_length {
            match reader.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let body = buf[head_end..head_end + content_length].to_vec();
        buf.drain(..head_end + content_length);
        seen_contexts.lock().unwrap().push(ctx_hdr);

        let ver = sw_client_core::session::CONTRACT_VERSION;
        let resp_val = match (method.as_str(), target.as_str()) {
            ("GET", "/v1/devices/seats") => json!({
                "contract_version": ver,
                "local": {
                    "daemon": "dmn_local",
                    "display_name": "Mac",
                    "peer": "local",
                    "is_self": true,
                    "agent_running": true,
                    "readiness": "ready",
                },
                "peers": [{ "daemon": "dmn_maybe", "display_name": "maybe", "reachable": true }],
            }),
            ("POST", "/v1/devices/screen/start") => {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                json!({
                    "contract_version": ver,
                    "session_id": "screen-local-01",
                    "peer": req["peer"],
                    "self_target": req["peer"] == "local",
                    "viewer_grant": {
                        "session_id": "screen-local-01",
                        "host_label": "Mac",
                        "host_node_id": "1".repeat(64),
                        "host_media_node_id": "2".repeat(64),
                        "pin_scheme": req["pin_scheme"],
                        "direction": req["direction"],
                        "permissions": req["permissions"],
                        "control_candidates": [{ "addr": "192.168.1.42:51000", "kind": "direct_lan" }],
                        "media_candidates": [{ "addr": "192.168.1.42:51001", "kind": "direct_lan" }],
                        "session_binding_token": "a".repeat(32),
                        "expires_at_unix_s": 1_800_000_000,
                    },
                    "message": "Screen sharing ready with Mac",
                })
            }
            ("POST", "/v1/devices/screen/stop") => {
                let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                json!({
                    "contract_version": ver,
                    "stopped_session_id": req["session_id"],
                    "message": "Screen sharing stopped cleanly",
                })
            }
            _ => json!({ "contract_version": ver, "ok": true }),
        };

        let resp_bytes = serde_json::to_vec(&resp_val).unwrap();
        let conn_hdr = if close_conn { "close" } else { "keep-alive" };
        let resp_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            resp_bytes.len()
        );
        if writer.write_all(resp_head.as_bytes()).await.is_err()
            || writer.write_all(&resp_bytes).await.is_err()
            || writer.flush().await.is_err()
        {
            return;
        }
        if close_conn {
            return;
        }
    }
}

fn exercise_mobile_screen_flow(core: &Core) {
    core.set_context(Some("work".into())).expect("set context");

    let seats_raw = core.devices_seats_json().expect("devices_seats_json");
    let seats: Value = serde_json::from_str(&seats_raw).expect("valid seats json");
    assert_eq!(seats["local"]["peer"], json!("local"));
    assert_eq!(seats["local"]["is_self"], json!(true));
    assert_eq!(seats["peers"][0]["display_name"], json!("maybe"));

    let started_raw = core
        .devices_screen_start_v2(
            "local".into(),
            "display".into(),
            true,
            Some("a".repeat(64)),
            Some("b".repeat(64)),
            Some("spki_der_sha256_v2".into()),
            Some("viewer_dials_host".into()),
        )
        .expect("devices_screen_start_v2");
    let started: Value = serde_json::from_str(&started_raw).expect("valid start json");
    assert_eq!(started["self_target"], json!(true));
    assert_eq!(
        started["viewer_grant"]["pin_scheme"],
        json!("spki_der_sha256_v2")
    );
    assert_eq!(
        started["viewer_grant"]["direction"],
        json!("viewer_dials_host")
    );
    let sid = started["session_id"].as_str().expect("sid").to_owned();

    let stopped_raw = core
        .devices_screen_stop(Some("local".into()), Some(sid.clone()))
        .expect("devices_screen_stop");
    let stopped: Value = serde_json::from_str(&stopped_raw).expect("valid stop json");
    assert_eq!(stopped["stopped_session_id"], json!(sid));
}

#[test]
fn direct_https_connector_fails_closed_without_roots_or_pin() {
    let err = DirectHttpsConnector::new(DirectHttpsConfig {
        addr: "100.64.1.10:7443".into(),
        server_name: "mac.tailnet.ts.net".into(),
        root_certs_der: Vec::new(),
        pinned_cert_der_sha256: None,
        require_pq_only: false,
    })
    .expect_err("must refuse direct HTTPS without roots or pin");
    assert!(err.to_string().contains("root_certs_der"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_drives_screen_custody_over_iroh_unix_bridge_and_direct_tcp_connectors() {
    let seen_contexts = Arc::new(Mutex::new(Vec::<Option<String>>::new()));

    // 1. Start mock iroh sw-client/1 server.
    let endpoint: Endpoint = Builder::empty()
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .max_tls_tickets(0)
        .crypto_provider(pq_crypto_provider(false))
        .relay_mode(RelayMode::Disabled)
        .alpns(vec![ALPN_SW_CLIENT_V1.to_vec()])
        .clear_ip_transports()
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("loopback bind")
        .bind()
        .await
        .expect("bind iroh server");
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    {
        let ep = endpoint.clone();
        let ctxs = Arc::clone(&seen_contexts);
        tasks.spawn(async move {
            loop {
                let incoming = tokio::select! {
                    _ = stop_rx.wait_for(|s| *s) => break,
                    inc = ep.accept() => match inc {
                        Some(inc) => inc,
                        None => break,
                    }
                };
                let Ok(conn) = incoming.await else { continue };
                let ctxs = Arc::clone(&ctxs);
                tokio::spawn(async move {
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        let ctxs = Arc::clone(&ctxs);
                        tokio::spawn(async move {
                            handle_http_stream(recv, send, ctxs).await;
                        });
                    }
                });
            }
        });
    }

    // 2. Start mock direct TCP listener (representing Tailscale/LAN direct route).
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let tcp_addr = tcp_listener.local_addr().expect("tcp addr");
    {
        let mut tcp_stop = stop_tx.subscribe();
        let ctxs = Arc::clone(&seen_contexts);
        tasks.spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = tcp_stop.wait_for(|s| *s) => break,
                    res = tcp_listener.accept() => match res {
                        Ok((stream, _)) => stream,
                        Err(_) => break,
                    }
                };
                let ctxs = Arc::clone(&ctxs);
                tokio::spawn(async move {
                    let (r, w) = accepted.into_split();
                    handle_http_stream(r, w, ctxs).await;
                });
            }
        });
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let bridge = IrohClientBridge::start_on_current(RemoteClientConfig::loopback(endpoint.addr()))
        .await
        .expect("start bridge");

    // Path A: IrohClientBridge::open_core (direct Rust StreamConnector).
    let core_iroh = bridge
        .open_core(core_config(
            &dir.path().join("iroh.sock"),
            &dir.path().join("core-iroh.db"),
        ))
        .expect("open_core");
    exercise_mobile_screen_flow(&core_iroh);
    drop(core_iroh);

    // Path B: Core::with_connector(..., bridge.foreign_connector()) (UniFFI Swift/Kotlin seam).
    let core_foreign = Core::with_connector(
        core_config(
            &dir.path().join("foreign.sock"),
            &dir.path().join("core-foreign.db"),
        ),
        bridge.foreign_connector(),
    )
    .expect("Core::with_connector(iroh)");
    exercise_mobile_screen_flow(&core_foreign);
    drop(core_foreign);

    // Path C: Synchronous bind_unix_bridge_blocking (`0600` app-sandbox socket + unmodified Core::new).
    let unix_sock = dir.path().join("sandbox").join("sw-remote.sock");
    let unix_bridge = bridge
        .bind_unix_bridge_blocking(&unix_sock)
        .expect("bind_unix_bridge_blocking");
    let core_unix = Core::new(core_config(&unix_sock, &dir.path().join("core-unix.db")))
        .expect("Core::new(unix_bridge)");
    exercise_mobile_screen_flow(&core_unix);
    drop(core_unix);
    unix_bridge.shutdown().await;

    // Path D: DirectTcpConnector via UniFFI ForeignStreamConnector seam (`Core::with_connector`).
    let direct_tcp: Arc<dyn ForeignStreamConnector> =
        Arc::new(DirectTcpConnector::new(tcp_addr.to_string()));
    let core_tcp = Core::with_connector(
        core_config(
            &dir.path().join("tcp.sock"),
            &dir.path().join("core-tcp.db"),
        ),
        direct_tcp,
    )
    .expect("Core::with_connector(direct_tcp)");
    exercise_mobile_screen_flow(&core_tcp);
    drop(core_tcp);

    // Verify every single devices request propagated `X-Sw-Context: work`.
    let ctxs = seen_contexts.lock().unwrap().clone();
    assert_eq!(ctxs.len(), 12, "4 paths * 3 calls = 12 requests: {ctxs:?}");
    assert!(
        ctxs.iter().all(|c| c.as_deref() == Some("work")),
        "every /v1/devices/* call must propagate X-Sw-Context: work: {ctxs:?}"
    );

    bridge.shutdown().await;
    let _ = stop_tx.send(true);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    endpoint.close().await;
}
