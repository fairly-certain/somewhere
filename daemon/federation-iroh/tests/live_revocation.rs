#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{ConnectionError, EndpointHooks};
use sw_federation::peers::Role;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use sw_federation_iroh::{
    ALPN_SW_CLIENT_V1, ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1, APP_ERR_REVOKED, IrohPeerTransport,
    SovereignEndpointConfig, build_sovereign_endpoint, open_http_stream,
};
use sw_peer_transport::PeerTransport;

#[derive(Debug, Default)]
struct NoopHooks;
impl EndpointHooks for NoopHooks {}

#[tokio::test]
async fn revoking_peer_daemon_terminates_active_quic_tunnel_within_100ms_and_blocks_reconnect() {
    let (guest_addr, guest_task) = common::spawn_test_guest_server().await;
    let backend = Arc::new(common::LocalTcpPreviewBackend::single(8080, guest_addr));
    let server = common::TestDaemon::start(31, 128, Some(backend)).await;
    let server_addr = server.carrier().addr();

    let peer_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("peer endpoint");
    let peer_daemon_id = common::make_daemon_id(310);
    let peer = common::make_iroh_peer(
        &peer_daemon_id,
        peer_ep.id(),
        Some("alice@example.com"),
        &[],
        &[Role::Authority, Role::Catalogue],
    );
    server.record_peer("live-revoke", &peer).await;

    let conn = peer_ep
        .connect(server_addr.clone(), ALPN_SW_PEERS_V1)
        .await
        .expect("connect sw-peers/1");

    // Open an active bidirectional tunnel stream transferring bytes live via Upgrade: sw-tcp.
    let tx = IrohPeerTransport::new(conn.clone(), &peer_daemon_id);
    let mut tunnel = tx
        .open_raw(common::tunnel_upgrade_request(
            "dev-vm",
            8080,
            &peer_daemon_id,
            1,
        ))
        .await
        .expect("open live tunnel via Upgrade: sw-tcp");
    tunnel.write_all(b"ECHO\n").await.expect("start echo");
    tunnel
        .write_all(b"ping-before-revoke")
        .await
        .expect("write ping");
    let mut echo = [0u8; 18];
    tunnel.read_exact(&mut echo).await.expect("read echo");
    assert_eq!(&echo, b"ping-before-revoke");

    // Revoke the enrolled peer via real kernel.daemon.revoke.v1 while the tunnel is mid-flight!
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): asserts real QUIC revocation latency < 100 ms
    let started = Instant::now();
    server.revoke_peer(&peer_daemon_id).await;

    let close_reason = conn.closed().await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "peer revocation must terminate active QUIC connection within <100ms, took {elapsed:?}"
    );
    match close_reason {
        ConnectionError::ApplicationClosed(app) => {
            assert_eq!(app.error_code, APP_ERR_REVOKED);
        }
        other => panic!("expected ApplicationClosed(APP_ERR_REVOKED), got {other:?}"),
    }

    // Active tunnel stream must also immediately fail.
    let mut probe = [0u8; 8];
    assert!(
        tunnel.read(&mut probe).await.is_err() || tunnel.write_all(b"after").await.is_err(),
        "in-flight tunnel stream must terminate on revocation"
    );

    // Subsequent reconnect attempts on sw-peers/1 and sw-hello/1 must be rejected.
    common::assert_rejected(
        &peer_ep,
        server_addr.clone(),
        ALPN_SW_PEERS_V1,
        APP_ERR_REVOKED,
        "revoked peer reconnect on sw-peers/1",
    )
    .await;
    common::assert_rejected(
        &peer_ep,
        server_addr,
        ALPN_SW_HELLO_V1,
        APP_ERR_REVOKED,
        "revoked peer reconnect on sw-hello/1",
    )
    .await;

    peer_ep.close().await;
    server.shutdown().await;
    guest_task.abort();
}

#[tokio::test]
async fn revoking_client_device_terminates_active_sse_stream_within_100ms_and_blocks_reconnect() {
    let server = common::TestDaemon::start(32, 128, None).await;
    let server_addr = server.carrier().addr();

    let client_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("client endpoint");
    let device = server.enroll_client(client_ep.id(), &["work"]);

    let conn = client_ep
        .connect(server_addr.clone(), ALPN_SW_CLIENT_V1)
        .await
        .expect("connect sw-client/1");

    // Open an active long-lived SSE stream (/v1/events).
    let mut sse_stream = open_http_stream(
        &conn,
        common::http_get("/v1/events", &[("X-Sw-API", "1"), ("X-Sw-Context", "work")]),
    )
    .await
    .expect("open SSE /v1/events");
    assert_eq!(sse_stream.status().as_u16(), 200);

    // Revoke the client device while the SSE stream is actively open!
    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): asserts real QUIC revocation latency < 100 ms
    let started = Instant::now();
    let revoked = server
        .client_devices
        .revoke(&device.device_id)
        .expect("revoke client device");
    assert!(revoked.revoked_at.is_some());

    let close_reason = conn.closed().await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "client device revocation must terminate active QUIC connection within <100ms, took {elapsed:?}"
    );
    match close_reason {
        ConnectionError::ApplicationClosed(app) => {
            assert_eq!(app.error_code, APP_ERR_REVOKED);
        }
        other => panic!("expected ApplicationClosed(APP_ERR_REVOKED), got {other:?}"),
    }

    // Active SSE stream must end promptly with EOF or error once the connection closes.
    let next_frame = sse_stream.next_frame().await;
    assert!(
        next_frame.is_none() || matches!(next_frame, Some(Err(_))),
        "active SSE stream must terminate on revocation, got {next_frame:?}"
    );

    // Subsequent reconnect attempts on sw-client/1 must be rejected.
    common::assert_rejected(
        &client_ep,
        server_addr,
        ALPN_SW_CLIENT_V1,
        APP_ERR_REVOKED,
        "revoked client device reconnect on sw-client/1",
    )
    .await;

    client_ep.close().await;
    server.shutdown().await;
}
