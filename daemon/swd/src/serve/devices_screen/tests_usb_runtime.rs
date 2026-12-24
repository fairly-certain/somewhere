use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use sw_federation::PeerSeatAnswer;
use sw_kernel::Principal;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use super::super::super::devices_agent::{ViewedScreenLink, locked};
use super::super::super::devices_screen::tests::{test_coordinator, test_peer};
use super::super::usb_forwarder_leg::{BridgeMetrics, LegIo, LegParams, SharedDeadline, run_leg};
use super::super::usb_forwarder_net::VerifiedClientNet;
use super::super::usb_forwarder_sys::BridgeBufferStats;
use super::tests_fakes::FakeClientDevices;
use super::*;

type DownRx = tokio::sync::Mutex<mpsc::Receiver<io::Result<(Vec<u8>, SocketAddr)>>>;

struct MockLegIo {
    down_rx: DownRx,
    up_rx: tokio::sync::Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    up_tx: mpsc::UnboundedSender<Vec<u8>>,
    down_tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    fail_up_send: AtomicBool,
}

impl LegIo for MockLegIo {
    async fn recv_downstream<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self.down_rx.lock().await.recv().await {
            Some(Ok((data, src))) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
            Some(Err(err)) => Err(err),
            None => std::future::pending().await,
        }
    }

    async fn send_upstream<'a>(&'a self, data: &'a [u8]) -> io::Result<usize> {
        if self.fail_up_send.load(Ordering::Acquire) {
            return Err(io::Error::other("injected send failure"));
        }
        let _ = self.up_tx.send(data.to_vec());
        Ok(data.len())
    }

    async fn recv_upstream<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<usize> {
        match self.up_rx.lock().await.recv().await {
            Some(Ok(data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            Some(Err(err)) => Err(err),
            None => std::future::pending().await,
        }
    }

    async fn send_downstream<'a>(
        &'a self,
        data: &'a [u8],
        target: SocketAddr,
    ) -> io::Result<usize> {
        let _ = self.down_tx.send((data.to_vec(), target));
        Ok(data.len())
    }
}

struct ArcMock(Arc<MockLegIo>);

impl LegIo for ArcMock {
    async fn recv_downstream<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_downstream(buf).await
    }
    async fn send_upstream<'a>(&'a self, data: &'a [u8]) -> io::Result<usize> {
        self.0.send_upstream(data).await
    }
    async fn recv_upstream<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<usize> {
        self.0.recv_upstream(buf).await
    }
    async fn send_downstream<'a>(
        &'a self,
        data: &'a [u8],
        target: SocketAddr,
    ) -> io::Result<usize> {
        self.0.send_downstream(data, target).await
    }
}

pub(super) fn spawn_test_bridge(
    local_ip: Ipv4Addr,
    expected_client_ip: Ipv4Addr,
    remote_ctrl: SocketAddr,
    remote_media: SocketAddr,
) -> impl Future<Output = io::Result<UsbScreenBridge>> {
    UsbScreenBridge::spawn_inner(
        local_ip,
        expected_client_ip,
        remote_ctrl,
        remote_media,
        DEFAULT_IDLE_TIMEOUT,
        0,
        None,
        true,
    )
}

#[tokio::test]
async fn bidirectional_forwarding_buffer_tuning_and_payload_fidelity() {
    let up_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bridge = spawn_test_bridge(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::LOCALHOST,
        up_ctrl.local_addr().unwrap(),
        up_media.local_addr().unwrap(),
    )
    .await
    .unwrap();
    assert_ne!(bridge.local_ctrl_addr(), bridge.local_media_addr());

    let stats = bridge.buffer_stats();
    #[cfg(unix)]
    {
        assert!(stats.down_ctrl.rcvbuf_actual > 0 && stats.down_ctrl.sndbuf_actual > 0);
        assert!(stats.up_ctrl.rcvbuf_actual > 0 && stats.up_ctrl.sndbuf_actual > 0);
        assert!(stats.down_media.rcvbuf_actual > 0 && stats.down_media.sndbuf_actual > 0);
        assert!(stats.up_media.rcvbuf_actual > 0 && stats.up_media.sndbuf_actual > 0);
        assert!(stats.down_media.rcvbuf_requested >= 512 * 1024);
        assert!(stats.down_media.sndbuf_requested >= 512 * 1024);
        assert!(stats.down_ctrl.rcvbuf_requested >= 256 * 1024);
        assert!(stats.down_ctrl.sndbuf_requested >= 128 * 1024);
    }

    let client_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 2048];

    let (vo_up, vo_down) = (b"\x40\x01QUIC_VO_REQ\xff", b"\x42\x03QUIC_VO_ACK\xfe");
    client_ctrl
        .send_to(vo_up, bridge.local_ctrl_addr())
        .await
        .unwrap();
    let (n, peer) = up_ctrl.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], vo_up);
    up_ctrl.send_to(vo_down, peer).await.unwrap();
    let (n, src) = client_ctrl.recv_from(&mut buf).await.unwrap();
    assert_eq!((src, &buf[..n]), (bridge.local_ctrl_addr(), &vo_down[..]));

    let (vi_up, vi_down) = (vec![0xab; 1200], vec![0xcd; 1400]);
    client_media
        .send_to(&vi_up, bridge.local_media_addr())
        .await
        .unwrap();
    let (n, peer) = up_media.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], vi_up.as_slice());
    up_media.send_to(&vi_down, peer).await.unwrap();
    let (n, src) = client_media.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        (src, &buf[..n]),
        (bridge.local_media_addr(), vi_down.as_slice())
    );

    bridge.stop().await;
    assert!(!bridge.is_active());
}

#[tokio::test]
async fn unauthorised_ip_is_dropped_portably_and_same_ip_rebind_works() {
    let up_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let strict_bridge = spawn_test_bridge(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(169, 254, 121, 132),
        up_ctrl.local_addr().unwrap(),
        up_media.local_addr().unwrap(),
    )
    .await
    .unwrap();
    let wrong_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    wrong_client
        .send_to(b"unauth", strict_bridge.local_ctrl_addr())
        .await
        .unwrap();
    let mut buf = [0u8; 256];
    for _ in 0..10_000 {
        if strict_bridge.metrics().dropped_unauthorised >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(strict_bridge.metrics().dropped_unauthorised >= 1);
    assert!(
        up_ctrl.try_recv_from(&mut buf).is_err(),
        "unauthorised IP must never reach upstream"
    );
    strict_bridge.stop().await;

    let bridge = spawn_test_bridge(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::LOCALHOST,
        up_ctrl.local_addr().unwrap(),
        up_media.local_addr().unwrap(),
    )
    .await
    .unwrap();
    let legit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let legit_rebound = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    legit
        .send_to(b"legit-1", bridge.local_ctrl_addr())
        .await
        .unwrap();
    let (n, up_peer) = up_ctrl.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"legit-1");

    // Conditional secondary-loopback integration check (Linux runs; Darwin skips cleanly).
    if let Ok(spoof) = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).await {
        spoof
            .send_to(b"spoof", bridge.local_ctrl_addr())
            .await
            .unwrap();
        for _ in 0..10_000 {
            if bridge.metrics().dropped_unauthorised >= 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(bridge.metrics().dropped_unauthorised >= 1);
        assert!(
            up_ctrl.try_recv_from(&mut buf).is_err(),
            "127.0.0.2 must never reach upstream"
        );
    }

    legit_rebound
        .send_to(b"legit-rebind", bridge.local_ctrl_addr())
        .await
        .unwrap();
    let (n, _) = up_ctrl.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"legit-rebind");
    up_ctrl.send_to(b"reply-2", up_peer).await.unwrap();
    let (n, _) = legit_rebound.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"reply-2");
    bridge.stop().await;
}

#[tokio::test(start_paused = true)]
async fn shared_deadline_ignores_unauth_and_send_errors_and_evicts_only_matching_generation() {
    let expected: IpAddr = "169.254.121.132".parse().unwrap();
    let bad_src: SocketAddr = "169.254.192.125:50000".parse().unwrap();
    let good_src: SocketAddr = "169.254.121.132:50000".parse().unwrap();

    let registry = UsbBridgeRegistry::new();
    let gen1 = registry.allocate_generation();
    let hook1 = registry.expiry_hook("sess-expire", gen1);

    let (vo_down_tx, vo_down_rx) = mpsc::channel(8);
    let (_vo_up_in_tx, vo_up_in_rx) = mpsc::channel(8);
    let (vo_up_out_tx, mut vo_up_out_rx) = mpsc::unbounded_channel();
    let (vo_down_out_tx, _vo_down_out_rx) = mpsc::unbounded_channel();
    let vo_io = Arc::new(MockLegIo {
        down_rx: tokio::sync::Mutex::new(vo_down_rx),
        up_rx: tokio::sync::Mutex::new(vo_up_in_rx),
        up_tx: vo_up_out_tx,
        down_tx: vo_down_out_tx,
        fail_up_send: AtomicBool::new(false),
    });

    let (_vi_down_tx, vi_down_rx) = mpsc::channel(8);
    let (_vi_up_in_tx, vi_up_in_rx) = mpsc::channel(8);
    let (vi_up_out_tx, _vi_up_out_rx) = mpsc::unbounded_channel();
    let (vi_down_out_tx, _vi_down_out_rx) = mpsc::unbounded_channel();
    let vi_io = MockLegIo {
        down_rx: tokio::sync::Mutex::new(vi_down_rx),
        up_rx: tokio::sync::Mutex::new(vi_up_in_rx),
        up_tx: vi_up_out_tx,
        down_tx: vi_down_out_tx,
        fail_up_send: AtomicBool::new(false),
    };

    let deadline = Arc::new(SharedDeadline::new(Duration::from_secs(90)));
    let metrics = Arc::new(BridgeMetrics::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(run_leg(LegParams {
        leg: "vo",
        io: ArcMock(vo_io.clone()),
        expected_client_ip: expected,
        deadline: deadline.clone(),
        metrics: metrics.clone(),
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx: shutdown_rx.clone(),
        expiry_hook: Some(hook1.clone()),
    }));
    tasks.spawn(run_leg(LegParams {
        leg: "vi",
        io: vi_io,
        expected_client_ip: expected,
        deadline: deadline.clone(),
        metrics: metrics.clone(),
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx,
        expiry_hook: Some(hook1),
    }));
    let bridge = UsbScreenBridge {
        generation: gen1,
        local_ctrl_addr: "169.254.192.125:51000".parse().unwrap(),
        local_media_addr: "169.254.192.125:51001".parse().unwrap(),
        buffer_stats: BridgeBufferStats::default(),
        metrics: metrics.clone(),
        shutdown: shutdown_tx,
        cancelled: AtomicBool::new(false),
        tasks: Mutex::new(tasks),
    };
    let _ = registry.insert_entry("sess-expire".into(), "dmn_host".into(), 1, gen1, bridge);

    tokio::time::advance(Duration::from_secs(50)).await;
    tokio::task::yield_now().await;
    vo_down_tx
        .send(Ok((b"bad".to_vec(), bad_src)))
        .await
        .unwrap();
    vo_io.fail_up_send.store(true, Ordering::Release);
    vo_down_tx
        .send(Ok((b"fail".to_vec(), good_src)))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(deadline.refresh_count(), 0);
    assert_eq!(metrics.snapshot().dropped_unauthorised, 1);
    assert_eq!(metrics.snapshot().upstream_send_errors, 1);

    tokio::time::advance(Duration::from_secs(10)).await;
    vo_io.fail_up_send.store(false, Ordering::Release);
    vo_down_tx
        .send(Ok((b"ok".to_vec(), good_src)))
        .await
        .unwrap();
    assert_eq!(vo_up_out_rx.recv().await.unwrap(), b"ok");
    tokio::task::yield_now().await;
    assert_eq!(deadline.refresh_count(), 1);

    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert!(registry.contains("sess-expire"));

    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert!(!registry.contains("sess-expire"));

    let old_gen = registry.allocate_generation();
    let stale_hook = registry.expiry_hook("sess-swap", old_gen);
    let new_gen = registry.allocate_generation();
    let (tx2, _rx2) = watch::channel(false);
    let b2 = UsbScreenBridge {
        generation: new_gen,
        local_ctrl_addr: "169.254.192.125:52000".parse().unwrap(),
        local_media_addr: "169.254.192.125:52001".parse().unwrap(),
        buffer_stats: BridgeBufferStats::default(),
        metrics: Arc::new(BridgeMetrics::default()),
        shutdown: tx2,
        cancelled: AtomicBool::new(false),
        tasks: Mutex::new(JoinSet::new()),
    };
    let _ = registry.insert_entry("sess-swap".into(), "dmn_host".into(), 2, new_gen, b2);
    stale_hook.remove_if_current();
    assert_eq!(registry.generation_of("sess-swap"), Some(new_gen));
    assert!(
        !registry
            .remove_if_generation_and_wait("sess-swap", old_gen)
            .await
    );
    assert!(
        registry
            .remove_if_generation_and_wait("sess-swap", new_gen)
            .await
    );
    assert!(!registry.contains("sess-swap"));
}

#[tokio::test]
async fn concurrent_start_revoke_and_lockdown_never_publish_bridge_or_view() {
    for trigger_lockdown in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let coord = test_coordinator(dir.path());
        let devices = Arc::new(FakeClientDevices::active("cdv_ipad"));
        let _ = coord
            .seat
            .client_devices
            .set((devices.clone(), Principal::Person("micheal".into())));
        let target = test_peer("dmn_host", "node-host", None);
        let link = ViewedScreenLink {
            daemon: target.daemon.clone(),
            node: target.node.clone(),
            session_id: format!("screen-race-{trigger_lockdown}"),
            owner_client_device_id: Some("cdv_ipad".into()),
            agent_owned: false,
            generation: coord.next_screen_generation(),
        };
        let reply = async {
            if trigger_lockdown {
                coord.seat.store.set_locked_down(true).unwrap();
            } else {
                devices.revoke_now();
            }
            Ok(PeerSeatAnswer {
                answer: json!({
                    "protocol_version": 2,
                    "readiness": "ready",
                    "session_id": link.session_id,
                    "host_node_id": "c".repeat(64),
                    "pin_scheme": "spki_der_sha256_v2",
                    "direction": "viewer_dials_host",
                    "permissions": "view_only",
                    "control_candidates": [{ "addr": "192.168.1.5:41000", "kind": "direct_lan" }],
                    "media_candidates": [{ "addr": "192.168.1.5:41001", "kind": "direct_lan" }],
                }),
                remote_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9)),
            })
        };
        let err = coord
            .finish_remote_view_with_client_net(
                &target,
                link.clone(),
                "viewer_dials_host",
                &"a".repeat(32),
                1_800_000_030,
                VerifiedClientNet {
                    peer_ip: Some("169.254.121.132".parse().unwrap()),
                    local_ip: None,
                    viewer_link_local_ipv4: None,
                },
                reply,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.reason.as_str(),
            if trigger_lockdown {
                "SW_SEAT_LOCKDOWN_ACTIVE"
            } else {
                "SW_CLIENT_DEVICE_FORBIDDEN"
            }
        );
        assert!(locked(&coord.viewed_screens).is_empty());
        assert!(!coord.usb_bridges.contains(&link.session_id));
        assert!(
            coord
                .seat
                .store
                .has_screen_cleanup(&link.session_id)
                .unwrap()
        );
    }
}

#[tokio::test]
async fn registry_and_coordinator_lifecycle_hooks_await_bridge_teardown() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let up_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let spawn = || {
        spawn_test_bridge(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            up_ctrl.local_addr().unwrap(),
            up_media.local_addr().unwrap(),
        )
    };
    let link = |sid: &str, owner: Option<&str>, generation: u64| ViewedScreenLink {
        daemon: "dmn_linux".into(),
        node: "node-linux".into(),
        session_id: sid.into(),
        owner_client_device_id: owner.map(str::to_owned),
        agent_owned: false,
        generation,
    };

    let b1 = spawn().await.unwrap();
    let b1_ctrl = b1.local_ctrl_addr();
    coord
        .usb_bridges
        .insert_matching("sess-stop".into(), "dmn_linux".into(), 2, b1);
    coord.usb_bridges.insert_matching(
        "sess-forget".into(),
        "dmn_linux".into(),
        1,
        spawn().await.unwrap(),
    );
    coord.usb_bridges.insert_matching(
        "sess-revoke".into(),
        "dmn_linux".into(),
        3,
        spawn().await.unwrap(),
    );
    coord.usb_bridges.insert_matching(
        "sess-lockdown".into(),
        "dmn_linux".into(),
        4,
        spawn().await.unwrap(),
    );

    coord
        .send_screen_stop_with(&link("sess-stop", Some("cdv_b"), 2), async {
            Ok(json!({ "kind": "ok" }))
        })
        .await
        .unwrap();
    assert!(!coord.usb_bridges.contains("sess-stop"));
    let mut buf = [0u8; 64];
    client.send_to(b"after-stop", b1_ctrl).await.unwrap();
    tokio::task::yield_now().await;
    assert!(up_ctrl.try_recv_from(&mut buf).is_err());

    coord.forget_viewed(&link("sess-forget", Some("cdv_a"), 1));
    assert!(!coord.usb_bridges.contains("sess-forget"));

    locked(&coord.viewed_screens).push(link("sess-revoke", Some("cdv_ipad"), 3));
    let _ = coord.revoke_client_device_screens("cdv_ipad").await;
    assert!(!coord.usb_bridges.contains("sess-revoke"));

    assert!(coord.usb_bridges.contains("sess-lockdown"));
    let _ = coord.teardown_host(true, |_| true).await;
    assert!(!coord.usb_bridges.contains("sess-lockdown"));
}
