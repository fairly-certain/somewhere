#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use iroh::endpoint::{Builder, EndpointHooks, PortmapperConfig, ZeroRttStatus};
use iroh::{RelayMode, RelayUrl};
use noq_proto::crypto::rustls::HandshakeData;
use tokio::net::{TcpListener, UdpSocket};

use sw_federation_iroh::{
    ALPN_SW_HELLO_V1, APP_ERR_ZERO_RTT_REJECTED, EndpointConfigError, IrohRelayPolicy,
    SovereignEndpointConfig, build_sovereign_endpoint, pq_crypto_provider, send_http_request,
};

#[derive(Debug, Default)]
struct NoopHooks;
impl EndpointHooks for NoopHooks {}

#[tokio::test]
async fn negotiates_x25519mlkem768_pq_kex_on_real_two_daemon_iroh_connection() {
    let server = common::TestDaemon::start(11, 128, None).await;
    let client_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("bind sovereign client endpoint");

    let conn = client_ep
        .connect(server.carrier().addr(), ALPN_SW_HELLO_V1)
        .await
        .expect("connect sw-hello/1");

    let hs_any = conn
        .handshake_data()
        .expect("completed handshake must expose handshake_data");
    let hs = hs_any
        .downcast_ref::<HandshakeData>()
        .expect("rustls HandshakeData");
    assert_eq!(
        hs.negotiated_key_exchange_group,
        Some(rustls::NamedGroup::X25519MLKEM768),
        "must negotiate hybrid PQ X25519MLKEM768 on real iroh connection"
    );
    assert_eq!(hs.protocol.as_deref(), Some(ALPN_SW_HELLO_V1));

    let resp = send_http_request(&conn, common::http_get("/v1/peers/hello", &[]))
        .await
        .expect("GET /v1/peers/hello");
    assert_eq!(resp.status().as_u16(), 200);

    conn.close(0u32.into(), b"done");
    client_ep.close().await;
    server.shutdown().await;
}

#[tokio::test]
async fn rejects_raw_tls12_packets_and_tls12_handshake_attempts() {
    let server = common::TestDaemon::start(12, 128, None).await;

    // 1. Send a raw TLS 1.2 ClientHello record over UDP directly to the bound iroh socket;
    //    verify no connection is accepted.
    let server_udp_addr = server
        .carrier()
        .addr()
        .ip_addrs()
        .next()
        .copied()
        .expect("server loopback UDP address");
    let raw_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    // Raw TLS 1.2 record header (0x16 = Handshake, 0x03 0x03 = TLS 1.2, ClientHello body).
    let tls12_record: [u8; 43] = [
        0x16, 0x03, 0x03, 0x00, 0x26, 0x01, 0x00, 0x00, 0x22, 0x03, 0x03, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00,
    ];
    raw_udp
        .send_to(&tls12_record, server_udp_addr)
        .await
        .expect("send raw tls1.2 packet");
    tokio::task::yield_now().await;
    assert_eq!(
        server.carrier().registry().active_count(),
        0,
        "raw TLS 1.2 packet must never establish a session"
    );

    // 2. Verify TLS 1.2-only ClientHello is rejected at the rustls layer using our PQ provider.
    let provider = pq_crypto_provider(false);
    let mut tls12_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("tls12 client config")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls12_client_cfg.enable_sni = false;
    let mut client_conn = rustls::ClientConnection::new(
        Arc::new(tls12_client_cfg),
        rustls::pki_types::ServerName::try_from("localhost").expect("server name"),
    )
    .expect("client connection");

    // Extract the TLS 1.2 ClientHello bytes and feed them into a TLS 1.3-only server config.
    let mut client_hello = Vec::new();
    client_conn
        .write_tls(&mut client_hello)
        .expect("write tls12 client hello");
    assert!(
        !client_hello.is_empty(),
        "must produce non-empty TLS 1.2 ClientHello"
    );

    // Server configured strictly for TLS 1.3 with our PQ provider must reject TLS 1.2.
    let mut acceptor = rustls::server::Acceptor::default();
    let mut slice: &[u8] = &client_hello;
    acceptor.read_tls(&mut slice).expect("read tls record");
    let accepted = acceptor
        .accept()
        .expect("parse client hello")
        .expect("accepted client hello");
    // Using a TLS 1.3-only ServerConfig via empty resolver still fails protocol version negotiation first.
    #[derive(Debug)]
    struct EmptyCertResolver;
    impl rustls::server::ResolvesServerCert for EmptyCertResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }
    let tls13_only_server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13 only server")
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(EmptyCertResolver));
    let (err, _alert) = accepted
        .into_connection(Arc::new(tls13_only_server))
        .expect_err("TLS 1.3-only server must reject TLS 1.2 ClientHello");
    let msg = err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("tls") || msg.contains("version") || msg.contains("incompatible"),
        "expected TLS version refusal, got: {err}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn disables_and_rejects_0rtt_early_data_from_both_sovereign_and_foreign_clients() {
    let server = common::TestDaemon::start(13, 128, None).await;
    let server_addr = server.carrier().addr();

    // Part A: Sovereign client (`max_tls_tickets(0)`) never caches 0-RTT tickets.
    let sovereign_client =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("sovereign client");
    let first = sovereign_client
        .connect(server_addr.clone(), ALPN_SW_HELLO_V1)
        .await
        .expect("first 1-RTT connect");
    let resp = send_http_request(&first, common::http_get("/v1/peers/hello", &[]))
        .await
        .expect("first hello");
    assert_eq!(resp.status().as_u16(), 200);
    first.close(0u32.into(), b"close-1");

    let connecting = sovereign_client
        .connect_with_opts(server_addr.clone(), ALPN_SW_HELLO_V1, Default::default())
        .await
        .expect("second connect_with_opts");
    let Err(connecting) = connecting.into_0rtt() else {
        panic!("sovereign client with max_tls_tickets(0) must never enter 0-RTT");
    };
    let second = connecting.await.expect("1-RTT fallback succeeds");
    second.close(0u32.into(), b"close-2");
    sovereign_client.close().await;

    // Part B: Foreign/adversarial client that caches TLS tickets and attempts a 0-RTT bi-stream.
    // Our server's `if recv.is_0rtt()` guard must reject the 0-RTT early-data stream!
    let foreign_client = Builder::empty()
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .max_tls_tickets(16)
        .crypto_provider(pq_crypto_provider(false))
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("loopback bind")
        .bind()
        .await
        .expect("foreign client bind");

    // Warm ticket cache on first connection.
    let warm = foreign_client
        .connect(server_addr.clone(), ALPN_SW_HELLO_V1)
        .await
        .expect("warm connect");
    let warm_resp = send_http_request(&warm, common::http_get("/v1/peers/hello", &[]))
        .await
        .expect("warm hello");
    assert_eq!(warm_resp.status().as_u16(), 200);
    warm.close(0u32.into(), b"warm-done");

    // Attempt 0-RTT on second connection.
    let connecting = foreign_client
        .connect_with_opts(server_addr, ALPN_SW_HELLO_V1, Default::default())
        .await
        .expect("foreign connect_with_opts");
    match connecting.into_0rtt() {
        Ok(zrtt_conn) => {
            // Send an early-data HTTP request before the 1-RTT handshake completes.
            let (mut early_send, mut early_recv) = zrtt_conn.open_bi().await.expect("open 0rtt bi");
            early_send
                .write_all(b"GET /v1/peers/hello HTTP/1.1\r\nHost: iroh.localhost\r\n\r\n")
                .await
                .expect("write early data");
            let _ = early_send.finish();

            let status = zrtt_conn
                .handshake_completed()
                .await
                .expect("handshake completes");
            match status {
                ZeroRttStatus::Rejected(conn) => {
                    // Server rejected 0-RTT at the QUIC layer; 1-RTT stream still works.
                    let resp = send_http_request(&conn, common::http_get("/v1/peers/hello", &[]))
                        .await
                        .expect("1-RTT request after 0-RTT rejection");
                    assert_eq!(resp.status().as_u16(), 200);
                    conn.close(0u32.into(), b"done");
                }
                ZeroRttStatus::Accepted(conn) => {
                    // Server MUST have reset/stopped the 0-RTT stream with APP_ERR_ZERO_RTT_REJECTED!
                    let early_read = early_recv.read_to_end(4096).await;
                    let err = early_read.expect_err("0-RTT early-data stream must be rejected");
                    let err_text = err.to_string();
                    assert!(
                        err_text.contains(&APP_ERR_ZERO_RTT_REJECTED.into_inner().to_string())
                            || err_text.to_ascii_lowercase().contains("reset")
                            || err_text.to_ascii_lowercase().contains("stopped"),
                        "expected 0-RTT stream reset/rejection, got: {err_text}"
                    );
                    // Subsequent 1-RTT stream on the completed connection succeeds.
                    let resp = send_http_request(&conn, common::http_get("/v1/peers/hello", &[]))
                        .await
                        .expect("1-RTT request succeeds");
                    assert_eq!(resp.status().as_u16(), 200);
                    conn.close(0u32.into(), b"done");
                }
            }
        }
        Err(connecting) => {
            // No 0-RTT attempted at all — strictly safe; verify 1-RTT succeeds.
            let conn = connecting.await.expect("1-RTT connect");
            let resp = send_http_request(&conn, common::http_get("/v1/peers/hello", &[]))
                .await
                .expect("1-RTT hello");
            assert_eq!(resp.status().as_u16(), 200);
            conn.close(0u32.into(), b"done");
        }
    }

    foreign_client.close().await;
    server.shutdown().await;
}

#[tokio::test]
async fn zero_external_egress_disabled_and_custom_canary_relay() {
    // 1. Public n0 domains are strictly refused by IrohRelayPolicy.
    for public_url in [
        "https://use1-1.relay.iroh.network",
        "https://euw1-1.relay.iroh.network",
        "https://dns.iroh.link",
    ] {
        let relay: RelayUrl = public_url.parse().expect("valid url");
        let err = build_sovereign_endpoint::<NoopHooks>(
            SovereignEndpointConfig {
                relay_policy: IrohRelayPolicy::Custom(vec![relay]),
                ..SovereignEndpointConfig::loopback_client()
            },
            None,
        )
        .await
        .expect_err("must reject public n0 relay URL");
        assert!(matches!(
            err,
            EndpointConfigError::PublicN0RelayForbidden { .. }
        ));
    }

    // 2. Local TCP canary listener proves RelayMode::Disabled emits 0 connections to any relay
    //    and RelayMode::Custom(canary) contacts ONLY the local operator canary URL.
    let canary_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind canary listener");
    let canary_addr = canary_listener.local_addr().expect("canary addr");
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel::<()>();
    let canary_task = {
        let hits = Arc::clone(&canary_hits);
        tokio::spawn(async move {
            let mut hit_tx = Some(hit_tx);
            loop {
                let Ok((_stream, _)) = canary_listener.accept().await else {
                    break;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = hit_tx.take() {
                    let _ = tx.send(());
                }
            }
        })
    };

    // RelayMode::Disabled endpoint must report zero relay URLs and zero canary hits.
    let disabled_ep =
        build_sovereign_endpoint::<NoopHooks>(SovereignEndpointConfig::loopback_client(), None)
            .await
            .expect("bind disabled endpoint");
    assert_eq!(
        disabled_ep.addr().relay_urls().count(),
        0,
        "RelayMode::Disabled must configure zero relay URLs"
    );
    assert_eq!(canary_hits.load(Ordering::SeqCst), 0);
    disabled_ep.close().await;

    // RelayMode::Custom pointing at local canary must configure ONLY the local canary URL
    // and never any *.relay.iroh.network or dns.iroh.link host.
    let canary_url: RelayUrl = format!("https://127.0.0.1:{}/", canary_addr.port())
        .parse()
        .expect("valid canary relay url");
    let custom_ep = build_sovereign_endpoint::<NoopHooks>(
        SovereignEndpointConfig {
            relay_policy: IrohRelayPolicy::Custom(vec![canary_url.clone()]),
            ..SovereignEndpointConfig::loopback_client()
        },
        None,
    )
    .await
    .expect("bind custom relay endpoint");

    // Wait for the endpoint's relay dial to hit our local in-process TCP canary listener.
    hit_rx.await.expect("custom relay must dial local canary");
    assert!(canary_hits.load(Ordering::SeqCst) >= 1);
    for url in custom_ep.addr().relay_urls() {
        assert_eq!(
            url.host_str(),
            Some("127.0.0.1"),
            "endpoint must only advertise operator canary relay, got {url}"
        );
    }

    custom_ep.close().await;
    canary_task.abort();
}
