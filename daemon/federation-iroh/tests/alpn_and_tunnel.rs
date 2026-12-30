#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, Method};
use bytes::Bytes;
use iroh::endpoint::EndpointHooks;
use sw_federation::peers::{Quarantine, Role};
use sw_federation::{PeerLifecycleStatus, TransportPeerClient};
use sw_peer_transport::{PeerRequest, PeerTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

use sw_federation_iroh::{
    ALPN_SW_CLIENT_V1, ALPN_SW_HELLO_V1, ALPN_SW_PEERS_V1, APP_ERR_REVOKED, APP_ERR_UNAUTHORIZED,
    IROH_CARRIER, IrohPeerTransport, SovereignEndpointConfig, build_sovereign_endpoint,
    iroh_node_id, open_http_stream, send_http_request,
};

#[derive(Debug, Default)]
struct NoopHooks;
impl EndpointHooks for NoopHooks {}

#[tokio::test]
async fn sw_hello_answers_unenrolled_refuses_non_hello_and_refuses_revoked() {
    let server = common::TestDaemon::start(21, 128, None).await;
    let server_addr = server.carrier().addr();

    let unenrolled =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("bind unenrolled client");

    // 1. Unenrolled node gets 200 OK on GET /v1/peers/hello.
    let conn = unenrolled
        .connect(server_addr.clone(), ALPN_SW_HELLO_V1)
        .await
        .expect("connect sw-hello/1");
    let resp = send_http_request(&conn, common::http_get("/v1/peers/hello", &[]))
        .await
        .expect("GET /v1/peers/hello");
    assert_eq!(resp.status().as_u16(), 200);
    let body = common::parse_json(&resp.into_body());
    assert_eq!(
        body.get("daemon").and_then(|v| v.as_str()),
        Some(server.daemon.info().id.to_string().as_str())
    );

    // 2. Non-hello paths on sw-hello/1 are strictly refused with 403.
    let forbidden = send_http_request(&conn, common::http_get("/v1/peers/replicate", &[]))
        .await
        .expect("GET /v1/peers/replicate on sw-hello/1");
    assert_eq!(forbidden.status().as_u16(), 403);
    conn.close(0u32.into(), b"done");

    // 3. Enroll then revoke the peer; sw-hello/1 must now refuse it.
    let peer_daemon_id = common::make_daemon_id(210);
    let peer = common::make_iroh_peer(
        &peer_daemon_id,
        unenrolled.id(),
        Some("alice@example.com"),
        &[],
        &[Role::Authority, Role::Catalogue],
    );
    server.record_peer("revoked-hello", &peer).await;
    server.revoke_peer(&peer_daemon_id).await;

    common::assert_rejected(
        &unenrolled,
        server_addr,
        ALPN_SW_HELLO_V1,
        APP_ERR_REVOKED,
        "Standing::Revoked peer on sw-hello/1",
    )
    .await;

    unenrolled.close().await;
    server.shutdown().await;
}

#[tokio::test]
async fn sw_peers_enforces_standing_quarantine_owner_grant_and_upgraded_http_tunnels() {
    let (guest_addr, guest_task) = common::spawn_test_guest_server().await;
    let backend = Arc::new(common::LocalTcpPreviewBackend::single(8080, guest_addr));
    // Configure quota = 28 so 24 concurrent streams succeed, then quota test checks exhaustion.
    let server = common::TestDaemon::start(22, 28, Some(backend)).await;
    let server_addr = server.carrier().addr();

    // 1. Unenrolled node is rejected on sw-peers/1.
    let stranger =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("stranger endpoint");
    common::assert_rejected(
        &stranger,
        server_addr.clone(),
        ALPN_SW_PEERS_V1,
        APP_ERR_UNAUTHORIZED,
        "unenrolled peer on sw-peers/1",
    )
    .await;
    assert_eq!(
        server
            .carrier()
            .registry()
            .active_for_endpoint(stranger.id()),
        0
    );
    stranger.close().await;

    // 2. Quarantined-only node is rejected on sw-peers/1.
    let quarantined_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("quarantined endpoint");
    let mut quarantined_row = common::make_iroh_peer(
        &common::make_daemon_id(221),
        quarantined_ep.id(),
        Some("evil@example.com"),
        &[],
        &[],
    );
    quarantined_row.quarantined = Some(Quarantine {
        claimed: quarantined_row.daemon.clone(),
        held_by: "tailscale:legit".into(),
        presented: iroh_node_id(quarantined_ep.id()),
        quarantined: true,
        since: common::base_ts(),
    });
    server.record_peer("quarantined", &quarantined_row).await;
    common::assert_rejected(
        &quarantined_ep,
        server_addr.clone(),
        ALPN_SW_PEERS_V1,
        APP_ERR_UNAUTHORIZED,
        "quarantined peer on sw-peers/1",
    )
    .await;
    assert_eq!(
        server
            .carrier()
            .registry()
            .active_for_endpoint(quarantined_ep.id()),
        0
    );
    quarantined_ep.close().await;

    // 3. Enrolled iroh peer with login = None and NO explicit owner_grant fails closed.
    let peer_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("enrolled peer endpoint");
    let peer_daemon_id = common::make_daemon_id(222);
    let peer_without_login = common::make_iroh_peer(
        &peer_daemon_id,
        peer_ep.id(),
        None,
        &[],
        &[Role::Authority, Role::Catalogue],
    );
    server.record_peer("no-login", &peer_without_login).await;
    common::assert_rejected(
        &peer_ep,
        server_addr.clone(),
        ALPN_SW_PEERS_V1,
        APP_ERR_UNAUTHORIZED,
        "iroh peer with login=None and no owner_grant",
    )
    .await;

    // 4. Bind explicit owner grant -> now sw-peers/1 succeeds!
    server
        .owner_grants
        .bind_endpoint(peer_ep.id(), "owner_grant:alice@example.com");
    let conn = peer_ep
        .connect(server_addr.clone(), ALPN_SW_PEERS_V1)
        .await
        .expect("enrolled peer with owner_grant connects on sw-peers/1");
    assert_eq!(
        server
            .carrier()
            .registry()
            .active_for_endpoint(peer_ep.id()),
        1
    );

    let tx = IrohPeerTransport::new(conn.clone(), &peer_daemon_id);
    assert_eq!(tx.carrier(), IROH_CARRIER);
    assert_eq!(
        tx.identity().node_id,
        iroh_node_id(server.carrier().endpoint_id())
    );

    // 5. HTTP/1.1 peer route over sw-peers/1 works with verified PeerEvidence.
    let hello = tx
        .exchange(PeerRequest {
            method: Method::GET,
            path_and_query: "/v1/peers/hello".into(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
        })
        .await
        .expect("peer hello on sw-peers/1");
    assert_eq!(hello.status.as_u16(), 200);

    // 6. Duplicate claim triggers 409 SW_IDENTITY_DUPLICATE.
    let other_daemon_id = common::make_daemon_id(223);
    let other_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("other peer");
    let other_peer = common::make_iroh_peer(
        &other_daemon_id,
        other_ep.id(),
        Some("bob@example.com"),
        &[],
        &[Role::Catalogue],
    );
    server.record_peer("other-holder", &other_peer).await;
    let dup = send_http_request(
        &conn,
        common::http_get("/v1/peers/hello", &[("Sw-Daemon", &other_daemon_id)]),
    )
    .await
    .expect("duplicate claim request");
    assert_eq!(dup.status().as_u16(), 409);
    other_ep.close().await;

    // 7. Enforce MAX_INGRESS_HOPS = 1 on HTTP-upgraded /v1/peers/tunnel streams.
    let hop_err = tx
        .open_raw(common::tunnel_upgrade_request(
            "dev-vm",
            8080,
            &peer_daemon_id,
            2,
        ))
        .await
        .expect_err("hop_count=2 must be refused");
    assert_eq!(hop_err.reason.as_str(), "SW_INGRESS_HOP_LIMIT");

    // 8. Multiplex 24 concurrent streams (22 asset streams + 2 full-duplex echo streams)
    //    over THIS SINGLE QUIC CONNECTION via HTTP/1.1 Upgrade: sw-tcp (0 extra handshakes!).
    let mut tasks = JoinSet::new();
    for i in 0..22usize {
        let tx = tx.clone();
        let claimed = peer_daemon_id.clone();
        let size = 4096 + (i * 512);
        tasks.spawn(async move {
            let mut stream = tx
                .open_raw(common::tunnel_upgrade_request("dev-vm", 8080, &claimed, 1))
                .await
                .expect("open asset tunnel via Upgrade: sw-tcp");
            stream
                .write_all(format!("ASSET {size}\n").as_bytes())
                .await
                .expect("write ASSET cmd");
            stream.shutdown().await.expect("half-close asset stream");
            let mut received = Vec::with_capacity(size);
            stream.read_to_end(&mut received).await.expect("read asset");
            assert_eq!(received.len(), size);
            for (idx, b) in received.iter().enumerate() {
                assert_eq!(*b, ((idx * 31 + 7) & 0xff) as u8);
            }
        });
    }
    for ws_idx in 0..2usize {
        let tx = tx.clone();
        let claimed = peer_daemon_id.clone();
        tasks.spawn(async move {
            let mut stream = tx
                .open_raw(common::tunnel_upgrade_request("dev-vm", 8080, &claimed, 1))
                .await
                .expect("open echo tunnel via Upgrade: sw-tcp");
            stream.write_all(b"ECHO\n").await.expect("write ECHO cmd");
            for round in 0..8usize {
                let frame = format!("ws-{ws_idx}-ping-{round:04}");
                stream
                    .write_all(frame.as_bytes())
                    .await
                    .expect("write echo frame");
                let mut reply = vec![0u8; frame.len()];
                stream
                    .read_exact(&mut reply)
                    .await
                    .expect("read echo reply");
                assert_eq!(reply, frame.as_bytes());
            }
            stream.shutdown().await.expect("half-close echo stream");
        });
    }
    while let Some(res) = tasks.join_next().await {
        res.expect("multiplexed tunnel task succeeded");
    }
    assert_eq!(
        server
            .carrier()
            .registry()
            .active_for_endpoint(peer_ep.id()),
        1,
        "all 24 streams must multiplex over exactly 1 QUIC connection"
    );

    conn.close(0u32.into(), b"done");
    peer_ep.close().await;
    server.shutdown().await;
    guest_task.abort();
}

#[tokio::test]
async fn sw_peers_enforces_per_peer_concurrent_stream_quota() {
    let (guest_addr, guest_task) = common::spawn_test_guest_server().await;
    let backend = Arc::new(common::LocalTcpPreviewBackend::single(8080, guest_addr));
    // Strict quota of 3 concurrent bi-streams per peer.
    let server = common::TestDaemon::start(23, 3, Some(backend)).await;
    let server_addr = server.carrier().addr();

    let peer_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("peer endpoint");
    let peer_daemon_id = common::make_daemon_id(230);
    let peer = common::make_iroh_peer(
        &peer_daemon_id,
        peer_ep.id(),
        None,
        &["owner_grant:alice@example.com"],
        &[Role::Authority, Role::Catalogue],
    );
    server.record_peer("quota-peer", &peer).await;

    let conn = peer_ep
        .connect(server_addr, ALPN_SW_PEERS_V1)
        .await
        .expect("connect sw-peers/1 via tag owner_grant");
    let tx = IrohPeerTransport::new(conn.clone(), &peer_daemon_id);

    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = tx
            .open_raw(common::tunnel_upgrade_request(
                "dev-vm",
                8080,
                &peer_daemon_id,
                1,
            ))
            .await
            .expect("within quota");
        s.write_all(b"ECHO\n").await.expect("start echo");
        held.push(s);
    }

    // 4th concurrent stream must be rejected with SW_TUNNEL_QUOTA_EXCEEDED (429).
    let err = tx
        .open_raw(common::tunnel_upgrade_request(
            "dev-vm",
            8080,
            &peer_daemon_id,
            1,
        ))
        .await
        .expect_err("exceeding quota must fail fast");
    assert_eq!(err.reason.as_str(), "SW_TUNNEL_QUOTA_EXCEEDED");
    assert!(err.retryable);

    for mut s in held {
        let _ = s.shutdown().await;
    }
    conn.close(0u32.into(), b"done");
    peer_ep.close().await;
    server.shutdown().await;
    guest_task.abort();
}

#[tokio::test]
async fn iroh_peer_transport_delivers_ordered_presleep_wake_and_replication_without_tailscale() {
    let sender = common::TestDaemon::start(25, 128, None).await;
    let receiver = common::TestDaemon::start(26, 128, None).await;
    let sender_daemon_id = sender.daemon.info().id.to_string();
    let receiver_daemon_id = receiver.daemon.info().id.to_string();

    // Neither daemon has a Tailscale Node attached.
    assert!(!sender.federation.has_transport_seam());
    assert!(!receiver.federation.has_transport_seam());

    // Enrol each daemon on the other using its sovereign iroh EndpointId.
    let sender_peer = common::make_iroh_peer(
        &sender_daemon_id,
        sender.carrier().endpoint_id(),
        Some("alice@example.com"),
        &[],
        &[Role::Authority, Role::Catalogue],
    );
    let receiver_peer = common::make_iroh_peer(
        &receiver_daemon_id,
        receiver.carrier().endpoint_id(),
        Some("alice@example.com"),
        &[],
        &[Role::Authority, Role::Catalogue],
    );
    receiver.record_peer("presleep-sender", &sender_peer).await;
    sender.record_peer("presleep-receiver", &receiver_peer).await;

    let conn = sender
        .carrier()
        .endpoint()
        .connect(receiver.carrier().addr(), ALPN_SW_PEERS_V1)
        .await
        .expect("connect sender daemon directly to receiver on sw-peers/1");
    let tx = Arc::new(
        IrohPeerTransport::new(conn.clone(), &sender_daemon_id)
            .with_peer_daemon_id(&receiver_daemon_id),
    );
    assert_eq!(tx.identity().scheme, IROH_CARRIER);
    assert_eq!(
        tx.identity().node_id,
        iroh_node_id(receiver.carrier().endpoint_id())
    );
    assert_eq!(tx.identity().daemon_id, receiver_daemon_id);

    // Register outbound PeerTransport on sender; identity check verifies iroh:<endpoint_id>.
    sender
        .federation
        .register_peer_transport(&receiver_daemon_id, Arc::clone(&tx) as Arc<dyn PeerTransport>);
    assert!(sender.federation.has_transport_seam());
    let resolved = sender
        .federation
        .resolve_peer_transport(&receiver_peer)
        .await
        .expect("resolve_peer_transport verifies iroh identity");
    assert_eq!(resolved.carrier(), IROH_CARRIER);

    // 1. Ordered pre-sleep goodbye (Draining) over POST /v1/peers/lifecycle via push_lifecycle.
    let sleep_report = sender
        .federation
        .broadcast_presleep_goodbye(Some("lid_closed"))
        .await;
    assert!(sleep_report.draining);
    assert_eq!(sleep_report.peers_notified, 1);
    assert_eq!(sleep_report.peers_failed, 0);
    assert!(
        receiver.federation.is_peer_draining(&sender_daemon_id),
        "receiver must mark sender draining after POST /v1/peers/lifecycle over iroh"
    );

    // 2. Ordered wake (Active) over POST /v1/peers/lifecycle via notify_wake (no crdt/sync).
    let wake_report = sender.federation.notify_wake().await;
    assert!(!wake_report.draining);
    assert_eq!(wake_report.peers_notified, 1);
    assert_eq!(wake_report.peers_failed, 0);
    assert!(
        !receiver.federation.is_peer_draining(&sender_daemon_id),
        "receiver must clear sender draining mark after ordered wake over POST /v1/peers/lifecycle"
    );

    // 3. Explicit broadcast_lifecycle_over confirms Draining -> Active transition ordering.
    let drain_over = sender
        .federation
        .broadcast_lifecycle_over(
            PeerLifecycleStatus::Draining,
            Some("maintenance"),
            vec![(*tx).clone()],
        )
        .await;
    assert_eq!(drain_over.peers_notified, 1);
    assert!(receiver.federation.is_peer_draining(&sender_daemon_id));

    let active_over = sender
        .federation
        .broadcast_lifecycle_over(PeerLifecycleStatus::Active, None, vec![(*tx).clone()])
        .await;
    assert_eq!(active_over.peers_notified, 1);
    assert!(!receiver.federation.is_peer_draining(&sender_daemon_id));

    // 4. Real daemon-to-daemon hello + snapshot + page replication over sw-peers/1.
    let client = TransportPeerClient::new(Arc::clone(&tx)).with_claim(&sender_daemon_id);
    let hello = client
        .hello(Duration::from_secs(5))
        .await
        .expect("TransportPeerClient::hello over iroh");
    assert_eq!(hello.claim.daemon.to_string(), receiver_daemon_id);
    assert!(!hello.draining);

    let snap = client
        .snapshot(
            None,
            0,
            sw_federation::sync::BYTES,
            Duration::from_secs(5),
        )
        .await
        .expect("TransportPeerClient::snapshot over iroh");
    assert_eq!(snap.origin.to_string(), receiver_daemon_id);
    assert!(sw_federation::wire::u64_of(snap.seq) >= 1);

    let page = client
        .page(0, sw_federation::sync::BYTES, Duration::from_secs(5))
        .await
        .expect("TransportPeerClient::page over iroh");
    assert_eq!(page.origin.to_string(), receiver_daemon_id);
    assert!(sw_federation::wire::u64_of(page.last) >= 1);

    sender
        .federation
        .unregister_peer_transport(&receiver_daemon_id);
    assert!(!sender.federation.has_transport_seam());

    conn.close(0u32.into(), b"done");
    sender.shutdown().await;
    receiver.shutdown().await;
}

#[tokio::test]
async fn sw_client_serves_enrolled_device_and_isolates_daemon_admin_routes() {
    let server = common::TestDaemon::start(24, 128, None).await;
    let server_addr = server.carrier().addr();

    // 1. Unenrolled client device is rejected in after_handshake.
    let client_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("client endpoint");
    common::assert_rejected(
        &client_ep,
        server_addr.clone(),
        ALPN_SW_CLIENT_V1,
        APP_ERR_UNAUTHORIZED,
        "unenrolled client device on sw-client/1",
    )
    .await;

    // 2. Enroll the client device scoped strictly to context "work".
    let _device = server.enroll_client(client_ep.id(), &["work"]);

    let conn = client_ep
        .connect(server_addr, ALPN_SW_CLIENT_V1)
        .await
        .expect("enrolled client connects on sw-client/1");

    let work_headers = [("X-Sw-API", "1"), ("X-Sw-Context", "work")];

    // 3. Permitted contract routes work (/v1/views/*, /v1/operations/{id}, /v1/events).
    let view_resp = send_http_request(&conn, common::http_get("/v1/views/daemon", &work_headers))
        .await
        .expect("GET /v1/views/daemon");
    assert_eq!(view_resp.status().as_u16(), 200);

    let ops_view = send_http_request(
        &conn,
        common::http_get("/v1/views/operations", &work_headers),
    )
    .await
    .expect("GET /v1/views/operations");
    assert_eq!(ops_view.status().as_u16(), 200);

    // Record a peer op in context "work" or look up an unknown operation id -> contract 404
    // (proving /v1/operations/{id} reached the contract handler rather than 403 guard).
    let op_path = format!(
        "/v1/operations/{}",
        sw_kernel::OperationId::from_parts(common::base_ts(), 999)
    );
    let op_resp = send_http_request(&conn, common::http_get(&op_path, &work_headers))
        .await
        .expect("GET /v1/operations/{id}");
    assert_eq!(op_resp.status().as_u16(), 404);
    let op_body = common::parse_json(&op_resp.into_body());
    assert_eq!(
        op_body.pointer("/error/reason").and_then(|v| v.as_str()),
        Some("SW_OPERATION_UNKNOWN")
    );

    let sse_resp = open_http_stream(&conn, common::http_get("/v1/events", &work_headers))
        .await
        .expect("GET /v1/events SSE");
    assert_eq!(sse_resp.status().as_u16(), 200);
    let ct = sse_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.contains("text/event-stream"),
        "expected SSE content-type, got {ct:?}"
    );
    drop(sse_resp);

    // 4. Local-only / daemon / admin / host-KVM routes are strictly isolated (403).
    for forbidden_path in [
        "/v1/peers/hello",
        "/v1/peers/replicate",
        "/v1/devices/share",
        "/v1/devices/stop",
        "/v1/devices/focus",
        "/v1/devices/permission",
        "/v1/devices/presleep",
        "/v1/host/tailscale/status",
        "/v1/client-devices",
        "/v1/views/client_devices",
    ] {
        let resp = send_http_request(&conn, common::http_get(forbidden_path, &work_headers))
            .await
            .expect("request forbidden path");
        assert!(
            matches!(resp.status().as_u16(), 403 | 404),
            "expected 403/404 on {forbidden_path}, got {}",
            resp.status()
        );
        assert_eq!(
            resp.status().as_u16(),
            403,
            "remote_client_app must explicitly refuse {forbidden_path} with 403"
        );
    }

    // 5. Forbidden Context is rejected with 403.
    let bad_ctx = send_http_request(
        &conn,
        common::http_get(
            "/v1/views/daemon",
            &[("X-Sw-API", "1"), ("X-Sw-Context", "personal")],
        ),
    )
    .await
    .expect("request forbidden context");
    assert_eq!(bad_ctx.status().as_u16(), 403);

    conn.close(0u32.into(), b"done");
    client_ep.close().await;
    server.shutdown().await;
}
