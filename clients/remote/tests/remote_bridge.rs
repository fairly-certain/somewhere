//! Integration tests for `sw-client-remote` (`W4-04`, Track F):
//! - real `X25519MLKEM768` PQ KEX handshake verification (`noq_proto::crypto::rustls::HandshakeData`),
//! - public n0 relay URL rejection (`*.relay.iroh.network`, `*.iroh.network`, `*.iroh.link`, `*.n0.computer`),
//! - `IrohStreamConnector` keep-alive, uncertain-outcome distinction, and `Interrupter` cancellation,
//! - `0600` `UnixSocketRemoteBridge` (in `0700` dir) parity with direct `IrohStreamConnector`,
//! - simulated Wi-Fi -> Cellular (`NWPathMonitor`) and Android (`ConnectivityManager`) `on_network_change` recovery,
//! - `APP_ERR_REVOKED` permanent revocation latching without automatic redial.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "tests: integration tests run on the real Tokio clock and fail fast on setup errors"
)]

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use iroh::endpoint::{Builder, Connection, Endpoint, PortmapperConfig, VarInt};
use iroh::{RelayMode, RelayUrl};
use noq_proto::crypto::rustls::HandshakeData;
use sw_client_core::http::{self, HttpError};
use sw_client_core::transport::{ClientStream as _, StreamConnector as _, UnixStreamConnector};
use sw_client_remote::{
    ALPN_SW_CLIENT_V1, APP_ERR_REVOKED, IrohClientBridge, MobileNetworkEvent, RemoteClientConfig,
    RemoteError, RemoteRelayPolicy, pq_crypto_provider,
};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;

/// Minimal in-process `iroh` `sw-client/1` HTTP/1.1 responder (no daemon crate dependency).
struct MockSwClientServer {
    endpoint: Endpoint,
    accepted_conns: Arc<AtomicUsize>,
    accepted_streams: Arc<AtomicUsize>,
    active_conns: Arc<Mutex<Vec<Connection>>>,
    reject_with_revoked: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl MockSwClientServer {
    async fn start() -> Self {
        let endpoint = Builder::empty()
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
            .expect("bind mock server endpoint");

        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let accepted_streams = Arc::new(AtomicUsize::new(0));
        let active_conns = Arc::new(Mutex::new(Vec::new()));
        let reject_with_revoked = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let ep = endpoint.clone();
        let conns_counter = Arc::clone(&accepted_conns);
        let streams_counter = Arc::clone(&accepted_streams);
        let active = Arc::clone(&active_conns);
        let revoked_flag = Arc::clone(&reject_with_revoked);

        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut conn_tasks = JoinSet::new();
            loop {
                let incoming = tokio::select! {
                    _ = stop_rx.wait_for(|s| *s) => break,
                    incoming = ep.accept() => match incoming {
                        Some(inc) => inc,
                        None => break,
                    },
                };
                let Ok(conn) = incoming.await else { continue };
                conns_counter.fetch_add(1, Ordering::SeqCst);
                if revoked_flag.load(Ordering::SeqCst) {
                    conn.close(APP_ERR_REVOKED, b"client device revoked: mock");
                    continue;
                }
                active.lock().await.push(conn.clone());
                let streams = Arc::clone(&streams_counter);
                conn_tasks.spawn(async move {
                    serve_connection(conn, streams).await;
                });
            }
            conn_tasks.abort_all();
            while conn_tasks.join_next().await.is_some() {}
        });

        Self {
            endpoint,
            accepted_conns,
            accepted_streams,
            active_conns,
            reject_with_revoked,
            stop_tx,
            tasks,
        }
    }

    fn addr(&self) -> iroh::EndpointAddr {
        self.endpoint.addr()
    }

    async fn revoke_all(&self) {
        self.reject_with_revoked.store(true, Ordering::SeqCst);
        let conns: Vec<Connection> = self.active_conns.lock().await.drain(..).collect();
        for conn in conns {
            conn.close(APP_ERR_REVOKED, b"client device revoked: mock");
        }
    }

    async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        self.endpoint.close().await;
    }
}

async fn serve_connection(conn: Connection, streams: Arc<AtomicUsize>) {
    let mut tasks = JoinSet::new();
    while let Ok((send, recv)) = conn.accept_bi().await {
        streams.fetch_add(1, Ordering::SeqCst);
        tasks.spawn(async move {
            serve_http_bi_stream(send, recv).await;
        });
    }
    tasks.abort_all();
}

/// Minimal keep-alive HTTP/1.1 handler supporting:
/// - `GET /v1/ping` -> 200 JSON (`{"ok":true}`)
/// - `POST /v1/echo` -> 200 JSON echoing body
/// - `POST /v1/drop` -> reads full request then resets QUIC stream without sending any response
/// - `GET /v1/hang` -> reads request and holds stream open until cancelled/closed
async fn serve_http_bi_stream(
    mut send: iroh::endpoint::SendStream,
    mut recv: iroh::endpoint::RecvStream,
) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match recv.read(&mut tmp).await {
                Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(None) | Err(_) => return,
            }
        };

        let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head_str.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let target = parts.next().unwrap_or_default().to_owned();

        let mut content_length = 0usize;
        let mut close_conn = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("Content-Length") {
                    content_length = v.trim().parse().unwrap_or(0);
                } else if k.eq_ignore_ascii_case("Connection")
                    && v.trim().eq_ignore_ascii_case("close")
                {
                    close_conn = true;
                }
            }
        }

        while buf.len() < head_end + content_length {
            match recv.read(&mut tmp).await {
                Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(None) | Err(_) => return,
            }
        }

        let body = buf[head_end..head_end + content_length].to_vec();
        buf.drain(..head_end + content_length);

        if method == "POST" && target == "/v1/drop" {
            // Simulate post-submission network/stream loss after request was received.
            let _ = send.reset(VarInt::from_u32(99));
            let _ = recv.stop(VarInt::from_u32(99));
            return;
        }

        if method == "GET" && target == "/v1/hang" {
            // Hold open until peer cancels/closes stream.
            let _ = recv.read(&mut tmp).await;
            return;
        }

        let resp_body = if method == "POST" && target == "/v1/echo" {
            body
        } else {
            format!(r#"{{"method":"{method}","target":"{target}","ok":true}}"#).into_bytes()
        };

        let conn_hdr = if close_conn { "close" } else { "keep-alive" };
        let resp_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            resp_body.len()
        );
        if send.write_all(resp_head.as_bytes()).await.is_err()
            || send.write_all(&resp_body).await.is_err()
        {
            return;
        }
        if close_conn {
            let _ = send.finish();
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn negotiates_x25519mlkem768_pq_kex_and_disables_0rtt() {
    let server = MockSwClientServer::start().await;
    let bridge = IrohClientBridge::start_on_current(RemoteClientConfig::loopback(server.addr()))
        .await
        .expect("start mobile bridge");

    assert_eq!(
        bridge.endpoint().addr().relay_urls().count(),
        0,
        "RemoteRelayPolicy::Disabled must configure zero relay URLs"
    );

    let conn = bridge
        .connection(Duration::from_secs(5))
        .await
        .expect("connect sw-client/1");

    let hs_any = conn
        .handshake_data()
        .expect("completed handshake must expose handshake_data");
    let hs = hs_any
        .downcast_ref::<HandshakeData>()
        .expect("rustls HandshakeData");
    assert_eq!(
        hs.negotiated_key_exchange_group,
        Some(rustls::NamedGroup::X25519MLKEM768),
        "mobile bridge must negotiate hybrid PQ X25519MLKEM768"
    );
    assert_eq!(hs.protocol.as_deref(), Some(ALPN_SW_CLIENT_V1));

    // Verify 0-RTT is disabled (`max_tls_tickets(0)`): a second connect_with_opts must not
    // enter 0-RTT.
    let connecting = bridge
        .endpoint()
        .connect_with_opts(server.addr(), ALPN_SW_CLIENT_V1, Default::default())
        .await
        .expect("connect_with_opts");
    let Err(connecting) = connecting.into_0rtt() else {
        panic!("mobile bridge with max_tls_tickets(0) must never enter 0-RTT");
    };
    let second = connecting.await.expect("1-RTT handshake succeeds");
    second.close(0u32.into(), b"done");

    bridge.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_public_n0_relay_urls_including_n0_computer() {
    let server = MockSwClientServer::start().await;
    for public_url in [
        "https://use1-1.relay.iroh.network",
        "https://euw1-1.relay.iroh.network/",
        "https://relay.iroh.network",
        "https://dns.iroh.link",
        "https://relay.n0.computer",
        "https://n0.computer",
    ] {
        let relay: RelayUrl = public_url.parse().expect("valid url");
        let mut cfg = RemoteClientConfig::loopback(server.addr());
        cfg.relay_policy = RemoteRelayPolicy::Custom(vec![relay]);
        let err = IrohClientBridge::start_on_current(cfg)
            .await
            .expect_err("must reject public n0 relay URL");
        assert!(
            matches!(err, RemoteError::PublicN0RelayForbidden { .. }),
            "expected PublicN0RelayForbidden for {public_url}, got {err:?}"
        );
    }
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_connector_and_0600_unix_bridge_parity_keepalive_and_uncertain_outcome() {
    let server = MockSwClientServer::start().await;
    let bridge = IrohClientBridge::start_on_current(RemoteClientConfig::loopback(server.addr()))
        .await
        .expect("start mobile bridge");
    let connector = bridge.connector();

    // 1. Direct IrohStreamConnector requests reuse a single QUIC connection.
    let r1 = http::request_via(
        connector.as_ref(),
        "GET",
        "/v1/ping",
        None,
        &[],
        Duration::from_secs(5),
    )
    .expect("first direct GET");
    assert_eq!(r1.status, 200);
    assert_eq!(
        String::from_utf8_lossy(&r1.body),
        r#"{"method":"GET","target":"/v1/ping","ok":true}"#
    );

    let r2 = http::request_via(
        connector.as_ref(),
        "POST",
        "/v1/echo",
        Some(br#"{"hello":"mobile"}"#),
        &[],
        Duration::from_secs(5),
    )
    .expect("direct POST echo");
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body, br#"{"hello":"mobile"}"#);
    assert_eq!(
        server.accepted_conns.load(Ordering::SeqCst),
        1,
        "multiple bi-streams must reuse the cached sw-client/1 QUIC connection"
    );
    assert!(
        server.accepted_streams.load(Ordering::SeqCst) >= 2,
        "each direct request must open a QUIC bi-stream on the cached connection"
    );

    // 2. HTTP/1.1 keep-alive reuse on a single IrohClientStream (`flush` does NOT half-close).
    let mut ka_stream = connector
        .connect_stream(Duration::from_secs(5))
        .expect("connect keep-alive stream");
    ka_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let req_bytes =
        b"GET /v1/ping HTTP/1.1\r\nHost: forged\r\nX-Sw-API: 1\r\nConnection: keep-alive\r\n\r\n";
    for _ in 0..2 {
        ka_stream
            .write_all(req_bytes)
            .expect("write keep-alive GET");
        ka_stream.flush().expect("flush keep-alive GET");
        let mut resp = [0u8; 512];
        let n = ka_stream.read(&mut resp).expect("read keep-alive response");
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "unexpected response: {text}"
        );
        assert!(
            sw_client_core::transport::ClientStream::idle_alive(&mut ka_stream),
            "keep-alive stream must remain idle_alive after flush and response"
        );
    }
    drop(ka_stream);

    // 3. Uncertain-outcome fidelity: post-submission response drop surfaces HttpError::Lost!
    let dropped = http::request_via(
        connector.as_ref(),
        "POST",
        "/v1/drop",
        Some(br#"{"key":"intent-1"}"#),
        &[],
        Duration::from_secs(5),
    )
    .expect_err("post-submission drop must fail");
    assert!(
        matches!(dropped, HttpError::Lost(ref e) if matches!(
            e.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
        )),
        "post-submission response drop must surface HttpError::Lost, got {dropped:?}"
    );

    // 4. Interrupter immediately unblocks a blocked read on an open stream.
    let mut hang_stream = connector
        .connect(Duration::from_secs(5))
        .expect("connect hang stream");
    let interrupter = hang_stream.interrupter().expect("interrupter");
    hang_stream
        .write_all(
            b"GET /v1/hang HTTP/1.1\r\nHost: forged\r\nX-Sw-API: 1\r\nConnection: close\r\n\r\n",
        )
        .expect("write hang GET");
    hang_stream.flush().expect("flush hang GET");
    let reader_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        hang_stream.read(&mut buf)
    });
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): lets OS reader thread enter blocking Read::read before interrupting
    tokio::time::sleep(Duration::from_millis(30)).await;
    interrupter.interrupt();
    let read_res = reader_thread.join().expect("reader thread joined");
    assert!(
        matches!(read_res, Err(ref e) if e.kind() == io::ErrorKind::ConnectionAborted),
        "interrupted stream must abort blocked read promptly, got {read_res:?}"
    );

    // 5. 0600 UnixSocketRemoteBridge (inside 0700 directory) parity with IrohStreamConnector.
    let dir = tempfile::tempdir().expect("tempdir");
    let sandbox_dir = dir.path().join("app-sandbox");
    let sock_path = sandbox_dir.join("sw-remote.sock");
    let unix_bridge = bridge
        .bind_unix_bridge(&sock_path)
        .await
        .expect("bind 0600 unix bridge");

    let dir_mode = std::fs::metadata(&sandbox_dir)
        .expect("sandbox dir meta")
        .permissions()
        .mode()
        & 0o777;
    let sock_mode = std::fs::metadata(&sock_path)
        .expect("socket meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "app-sandbox dir must be 0700");
    assert_eq!(sock_mode, 0o600, "Unix bridge socket must be 0600");

    let unix_connector = UnixStreamConnector::new(&sock_path);
    let unix_r1 = http::request_via(
        &unix_connector,
        "GET",
        "/v1/ping",
        None,
        &[],
        Duration::from_secs(5),
    )
    .expect("GET via 0600 Unix bridge");
    assert_eq!(unix_r1.status, r1.status);
    assert_eq!(unix_r1.body, r1.body);

    let unix_r2 = http::request_via(
        &unix_connector,
        "POST",
        "/v1/echo",
        Some(br#"{"hello":"mobile"}"#),
        &[],
        Duration::from_secs(5),
    )
    .expect("POST via 0600 Unix bridge");
    assert_eq!(unix_r2.status, r2.status);
    assert_eq!(unix_r2.body, r2.body);

    unix_bridge.shutdown().await;
    assert!(
        !sock_path.exists(),
        "Unix socket must be unlinked on shutdown"
    );

    bridge.shutdown().await;
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pre_request_connect_failure_surfaces_http_connect_error() {
    let server = MockSwClientServer::start().await;
    let dead_addr = server.addr();
    server.shutdown().await;

    let bridge = IrohClientBridge::start_on_current(RemoteClientConfig::loopback(dead_addr))
        .await
        .expect("start bridge against stopped server");
    let connector = bridge.connector();

    let err = http::request_via(
        connector.as_ref(),
        "POST",
        "/v1/intents",
        Some(br#"{"key":"never-sent"}"#),
        &[],
        Duration::from_millis(250),
    )
    .expect_err("stopped server must fail connect");
    assert!(
        matches!(err, HttpError::Connect(_)),
        "pre-request dial failure must surface HttpError::Connect (NotSubmitted), got {err:?}"
    );

    bridge.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wifi_to_cellular_and_android_network_change_recovery_and_revocation_latch() {
    let server = MockSwClientServer::start().await;
    let mut cfg = RemoteClientConfig::loopback(server.addr());
    cfg.network_change_debounce = Duration::from_millis(25);
    let bridge = IrohClientBridge::start_on_current(cfg)
        .await
        .expect("start mobile bridge");
    let connector = bridge.connector();
    let lifecycle = bridge.lifecycle_handle();

    // Establish initial connection over Wi-Fi.
    let conn1 = bridge
        .connection(Duration::from_secs(5))
        .await
        .expect("initial connect");
    let id1 = conn1.stable_id();
    let resp1 = http::request_via(
        connector.as_ref(),
        "GET",
        "/v1/ping",
        None,
        &[],
        Duration::from_secs(5),
    )
    .expect("initial GET");
    assert_eq!(resp1.status, 200);

    // Simulate iOS NWPathMonitor Wi-Fi -> Unsatisfied -> Cellular handoff burst.
    bridge.on_network_change(MobileNetworkEvent::SatisfiedWifi);
    lifecycle.wait_applied(1).await;

    bridge.on_network_change(MobileNetworkEvent::Unsatisfied);
    bridge.on_network_change(MobileNetworkEvent::SatisfiedCellular);
    lifecycle.wait_applied(2).await;

    let resp2 = http::request_via(
        connector.as_ref(),
        "GET",
        "/v1/ping",
        None,
        &[],
        Duration::from_secs(5),
    )
    .expect("GET after Wi-Fi -> Cellular switch must recover cleanly");
    assert_eq!(resp2.status, 200);
    let conn2 = bridge
        .connection(Duration::from_secs(5))
        .await
        .expect("reconnected conn");
    assert_ne!(
        conn2.stable_id(),
        id1,
        "Wi-Fi -> Cellular switch must establish a fresh rebound QUIC connection"
    );

    // Simulate Android ConnectivityManager.NetworkCallback onLost -> onAvailable -> onCapabilitiesChanged.
    bridge.on_network_change(MobileNetworkEvent::AndroidOnLost);
    lifecycle.wait_applied(3).await;
    bridge.on_network_change(MobileNetworkEvent::AndroidOnAvailable);
    bridge.on_network_change(MobileNetworkEvent::AndroidOnCapabilitiesChanged);
    lifecycle.wait_applied(4).await;

    let resp3 = http::request_via(
        connector.as_ref(),
        "GET",
        "/v1/ping",
        None,
        &[],
        Duration::from_secs(5),
    )
    .expect("GET after Android network callback recovery must succeed");
    assert_eq!(resp3.status, 200);

    // Revocation on server (APP_ERR_REVOKED) must permanently latch revocation without redialing!
    let live_conn = bridge
        .connection(Duration::from_secs(5))
        .await
        .expect("live connection before revoke");
    let accepts_before_revoke = server.accepted_conns.load(Ordering::SeqCst);
    server.revoke_all().await;
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): QUIC APPLICATION_CLOSE frame arrives within 200 ms
    let close_reason = tokio::time::timeout(Duration::from_millis(200), live_conn.closed())
        .await
        .expect("revocation close frame must arrive promptly");
    assert!(
        matches!(
            close_reason,
            iroh::endpoint::ConnectionError::ApplicationClosed(ref app)
                if app.error_code == APP_ERR_REVOKED
        ),
        "expected ApplicationClosed(APP_ERR_REVOKED), got {close_reason:?}"
    );

    let err = bridge
        .connection(Duration::from_secs(5))
        .await
        .expect_err("revoked connection must not reuse or redial");
    assert!(
        matches!(err, RemoteError::Revoked(_)),
        "expected RemoteError::Revoked, got {err:?}"
    );
    assert!(
        bridge.is_revoked(),
        "bridge must latch revocation on APP_ERR_REVOKED"
    );

    let conn_err = match connector.connect(Duration::from_secs(2)) {
        Ok(_) => panic!("connector must refuse immediately after revocation"),
        Err(err) => err,
    };
    assert_eq!(conn_err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        server.accepted_conns.load(Ordering::SeqCst),
        accepts_before_revoke,
        "revoked bridge must NOT redial the daemon after latching APP_ERR_REVOKED"
    );

    bridge.shutdown().await;
    server.shutdown().await;
}
