//! Round 3 regression tests for the Phase 3A USB link-local UDP forwarder:
//! - Medium #2: stalled sends still expire at the shared 90 s idle deadline and release sockets.
//! - Medium #3: off-link interface selection uses a strict allowlist and fails closed when ambiguous.
//! - Medium #4: continuous downstream traffic never starves upstream host replies.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::super::usb_forwarder_leg::{BridgeMetrics, LegIo, LegParams, SharedDeadline, run_leg};
use super::super::usb_forwarder_net::{
    InterfaceMedia, LocalV4Interface, extract_lan_subnets, is_eligible_usb_link_local_iface,
    select_link_local_candidates_with_policy,
};
use super::super::usb_forwarder_sys::{
    BridgeBufferStats, DARWIN_IFM_ETHER, DARWIN_IFM_IEEE80211, classify_darwin_media,
};
use super::*;

struct SignalOnDrop(Option<oneshot::Sender<()>>);

impl Drop for SignalOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

type DownRx = tokio::sync::Mutex<mpsc::Receiver<io::Result<(Vec<u8>, SocketAddr)>>>;

struct StalledSendLegIo {
    down_sock: Arc<UdpSocket>,
    up_sock: Arc<UdpSocket>,
    down_rx: DownRx,
    up_rx: tokio::sync::Mutex<mpsc::Receiver<io::Result<Vec<u8>>>>,
    stall_upstream: bool,
    stall_downstream: bool,
    stalled: Arc<Notify>,
    _on_drop: SignalOnDrop,
}

impl LegIo for StalledSendLegIo {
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
        let _ = (&self.down_sock, &self.up_sock);
        if self.stall_upstream {
            self.stalled.notify_one();
            return std::future::pending().await;
        }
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
        _target: SocketAddr,
    ) -> io::Result<usize> {
        let _ = (&self.down_sock, &self.up_sock);
        if self.stall_downstream {
            self.stalled.notify_one();
            return std::future::pending().await;
        }
        Ok(data.len())
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_sends_still_expire_at_idle_deadline_and_release_sockets() {
    let expected: IpAddr = "169.254.121.132".parse().unwrap();
    let client_src: SocketAddr = "169.254.121.132:50000".parse().unwrap();

    // Real bound UDP sockets held by both legs until task teardown.
    let vo_down_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let vo_up_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let vi_down_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let vi_up_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let bound_addrs = [
        vo_down_sock.local_addr().unwrap(),
        vo_up_sock.local_addr().unwrap(),
        vi_down_sock.local_addr().unwrap(),
        vi_up_sock.local_addr().unwrap(),
    ];
    let sock_weaks = [
        Arc::downgrade(&vo_down_sock),
        Arc::downgrade(&vo_up_sock),
        Arc::downgrade(&vi_down_sock),
        Arc::downgrade(&vi_up_sock),
    ];

    let registry = UsbBridgeRegistry::new();
    let generation = registry.allocate_generation();
    let hook = registry.expiry_hook("sess-stalled", generation);

    let (vo_down_tx, vo_down_rx) = mpsc::channel(4);
    let (_vo_up_tx, vo_up_rx) = mpsc::channel(4);
    let (vi_down_tx, vi_down_rx) = mpsc::channel(4);
    let (vi_up_tx, vi_up_rx) = mpsc::channel(4);
    let vo_stalled = Arc::new(Notify::new());
    let vi_stalled = Arc::new(Notify::new());
    let (vo_drop_tx, vo_drop_rx) = oneshot::channel();
    let (vi_drop_tx, vi_drop_rx) = oneshot::channel();

    let deadline = Arc::new(SharedDeadline::new(DEFAULT_IDLE_TIMEOUT));
    let metrics = Arc::new(BridgeMetrics::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = JoinSet::new();
    tasks.spawn(run_leg(LegParams {
        leg: "vo",
        io: StalledSendLegIo {
            down_sock: vo_down_sock,
            up_sock: vo_up_sock,
            down_rx: tokio::sync::Mutex::new(vo_down_rx),
            up_rx: tokio::sync::Mutex::new(vo_up_rx),
            stall_upstream: true,
            stall_downstream: false,
            stalled: vo_stalled.clone(),
            _on_drop: SignalOnDrop(Some(vo_drop_tx)),
        },
        expected_client_ip: expected,
        deadline: deadline.clone(),
        metrics: metrics.clone(),
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx: shutdown_rx.clone(),
        expiry_hook: Some(hook.clone()),
    }));
    tasks.spawn(run_leg(LegParams {
        leg: "vi",
        io: StalledSendLegIo {
            down_sock: vi_down_sock,
            up_sock: vi_up_sock,
            down_rx: tokio::sync::Mutex::new(vi_down_rx),
            up_rx: tokio::sync::Mutex::new(vi_up_rx),
            stall_upstream: false,
            stall_downstream: true,
            stalled: vi_stalled.clone(),
            _on_drop: SignalOnDrop(Some(vi_drop_tx)),
        },
        expected_client_ip: expected,
        deadline,
        metrics: metrics.clone(),
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx: shutdown_rx.clone(),
        expiry_hook: Some(hook),
    }));
    let bridge = UsbScreenBridge {
        generation,
        local_ctrl_addr: bound_addrs[0],
        local_media_addr: bound_addrs[2],
        buffer_stats: BridgeBufferStats::default(),
        metrics,
        shutdown: shutdown_tx,
        cancelled: AtomicBool::new(false),
        tasks: Mutex::new(tasks),
    };
    let _ = registry.insert_entry(
        "sess-stalled".into(),
        "dmn_host".into(),
        1,
        generation,
        bridge,
    );

    // Trigger stalled send_upstream on `vo`, and pin + trigger stalled send_downstream on `vi`.
    vo_down_tx
        .send(Ok((b"vo-stall".to_vec(), client_src)))
        .await
        .unwrap();
    vi_down_tx
        .send(Ok((b"vi-pin".to_vec(), client_src)))
        .await
        .unwrap();
    vi_up_tx.send(Ok(b"vi-stall".to_vec())).await.unwrap();
    vo_stalled.notified().await;
    vi_stalled.notified().await;

    // Before 90 s: bridge remains registered and all four sockets remain bound.
    tokio::time::advance(Duration::from_secs(89)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(registry.contains("sess-stalled"));
    assert!(!*shutdown_rx.borrow());
    for (weak, addr) in sock_weaks.iter().zip(bound_addrs) {
        assert_eq!(weak.strong_count(), 1);
        assert!(UdpSocket::bind(addr).await.is_err(), "{addr} still bound");
    }

    // Past 90 s: both stalled legs exit, registry entry is evicted, and all ports are released.
    tokio::time::advance(Duration::from_secs(2)).await;
    vo_drop_rx.await.unwrap();
    vi_drop_rx.await.unwrap();
    assert!(!registry.contains("sess-stalled"));
    assert!(*shutdown_rx.borrow());
    for (weak, addr) in sock_weaks.iter().zip(bound_addrs) {
        assert_eq!(weak.strong_count(), 0);
        let rebound = UdpSocket::bind(addr).await.expect("port must be released");
        drop(rebound);
    }

    // Also verify `bridge.is_active() == false` and natural task exit on an unhooked bridge.
    let (solo_down_tx, solo_down_rx) = mpsc::channel(4);
    let (_solo_up_tx, solo_up_rx) = mpsc::channel(4);
    let solo_stalled = Arc::new(Notify::new());
    let (solo_tx, solo_rx) = watch::channel(false);
    let solo_metrics = Arc::new(BridgeMetrics::default());
    let mut solo_tasks = JoinSet::new();
    solo_tasks.spawn(run_leg(LegParams {
        leg: "vo",
        io: StalledSendLegIo {
            down_sock: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            up_sock: Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
            down_rx: tokio::sync::Mutex::new(solo_down_rx),
            up_rx: tokio::sync::Mutex::new(solo_up_rx),
            stall_upstream: true,
            stall_downstream: false,
            stalled: solo_stalled.clone(),
            _on_drop: SignalOnDrop(None),
        },
        expected_client_ip: expected,
        deadline: Arc::new(SharedDeadline::new(DEFAULT_IDLE_TIMEOUT)),
        metrics: solo_metrics.clone(),
        shutdown_tx: solo_tx.clone(),
        shutdown_rx: solo_rx,
        expiry_hook: None,
    }));
    let solo_bridge = UsbScreenBridge {
        generation: 99,
        local_ctrl_addr: "169.254.192.125:53000".parse().unwrap(),
        local_media_addr: "169.254.192.125:53001".parse().unwrap(),
        buffer_stats: BridgeBufferStats::default(),
        metrics: solo_metrics,
        shutdown: solo_tx,
        cancelled: AtomicBool::new(false),
        tasks: Mutex::new(solo_tasks),
    };
    solo_down_tx
        .send(Ok((b"stall".to_vec(), client_src)))
        .await
        .unwrap();
    solo_stalled.notified().await;
    assert!(solo_bridge.is_active());
    tokio::time::advance(Duration::from_secs(91)).await;
    let mut joined = std::mem::take(&mut *locked(&solo_bridge.tasks));
    assert!(joined.join_next().await.unwrap().is_ok());
    assert!(joined.is_empty());
    assert!(!solo_bridge.is_active());
}

#[test]
fn off_link_interface_selection_uses_strict_allowlist_and_fails_closed_when_ambiguous() {
    let iface = |name: &str, ip: Ipv4Addr| LocalV4Interface {
        name: name.into(),
        ip,
        netmask: Ipv4Addr::new(255, 255, 0, 0),
        point_to_point: false,
        media: InterfaceMedia::WiredEthernet,
    };
    let wifi_iface = |name: &str, ip: Ipv4Addr| LocalV4Interface {
        name: name.into(),
        ip,
        netmask: Ipv4Addr::new(255, 255, 0, 0),
        point_to_point: false,
        media: InterfaceMedia::Wifi,
    };
    let unknown_iface = |name: &str, ip: Ipv4Addr| LocalV4Interface {
        name: name.into(),
        ip,
        netmask: Ipv4Addr::new(255, 255, 0, 0),
        point_to_point: false,
        media: InterfaceMedia::Unknown,
    };
    let client_ip = Ipv4Addr::new(169, 254, 121, 132);
    let en0_ll_ip = Ipv4Addr::new(169, 254, 50, 10);
    let en7_ip = Ipv4Addr::new(169, 254, 192, 125);
    let en5_ip = Ipv4Addr::new(169, 254, 10, 5);
    let en10_ip = Ipv4Addr::new(169, 254, 10, 10);

    // Name-only allowlist admits `en<digits>` (macOS wired/USB interfaces), while runtime
    // media-type discovery (`InterfaceMedia::WiredEthernet`) excludes Wi-Fi and Unknown media.
    for allowed in [
        "en7",
        "en0",
        "en10",
        "eno1",
        "enp3s0",
        "enx001122",
        "usb0",
        "eth0",
        "ncm0",
    ] {
        assert!(is_eligible_usb_link_local_iface(allowed), "{allowed}");
    }
    for denied in [
        "en", "enfoo", "eno", "enp", "enx", "usb", "eth", "ncm", "wlan0", "wl0", "wlp2s0",
        "br-lab", "bridge0", "awdl0", "llw0", "utun3", "ap0", "anpi0", "p2p0", "docker0",
        "veth123",
    ] {
        assert!(!is_eligible_usb_link_local_iface(denied), "{denied}");
    }

    // Darwin media classification fails closed on ioctl errors and unknown media values.
    assert_eq!(
        classify_darwin_media(false, DARWIN_IFM_ETHER, DARWIN_IFM_ETHER),
        InterfaceMedia::Unknown
    );
    assert_eq!(classify_darwin_media(true, 0, 0), InterfaceMedia::Unknown);
    assert_eq!(
        classify_darwin_media(true, 0x0000_0040, 0x0000_0040),
        InterfaceMedia::Unknown
    );
    assert_eq!(
        classify_darwin_media(true, DARWIN_IFM_IEEE80211, DARWIN_IFM_IEEE80211),
        InterfaceMedia::Wifi
    );
    assert_eq!(
        classify_darwin_media(true, DARWIN_IFM_IEEE80211, 0),
        InterfaceMedia::Wifi
    );
    assert_eq!(
        classify_darwin_media(true, DARWIN_IFM_ETHER, DARWIN_IFM_IEEE80211),
        InterfaceMedia::Wifi
    );
    assert_eq!(
        classify_darwin_media(true, DARWIN_IFM_ETHER, DARWIN_IFM_ETHER),
        InterfaceMedia::WiredEthernet
    );

    // macOS Wi-Fi (`en0`, `InterfaceMedia::Wifi`) carrying a self-assigned link-local address
    // must be rejected alone AND must not create ambiguity alongside a real wired USB `en7`.
    let wifi_en0_only = vec![wifi_iface("en0", en0_ll_ip)];
    assert!(
        select_link_local_candidates_with_policy(&wifi_en0_only, client_ip, None, true).is_empty()
    );
    assert!(
        select_link_local_candidates_with_policy(&wifi_en0_only, client_ip, None, false).is_empty()
    );
    assert!(
        select_link_local_candidates_with_policy(&wifi_en0_only, client_ip, Some(en0_ll_ip), true)
            .is_empty()
    );

    let wifi_en0_and_usb_en7 = vec![wifi_iface("en0", en0_ll_ip), iface("en7", en7_ip)];
    assert_eq!(
        select_link_local_candidates_with_policy(&wifi_en0_and_usb_en7, client_ip, None, true),
        vec![en7_ip]
    );
    assert_eq!(
        select_link_local_candidates_with_policy(&wifi_en0_and_usb_en7, client_ip, None, false),
        vec![en7_ip]
    );

    // Failed socket/ioctl or unknown media (`InterfaceMedia::Unknown`) also fails closed:
    // rejected alone, and never causes ambiguity alongside positively verified wired `en7`.
    let unknown_en0_only = vec![unknown_iface("en0", en0_ll_ip)];
    assert!(
        select_link_local_candidates_with_policy(&unknown_en0_only, client_ip, None, true)
            .is_empty()
    );
    assert!(
        select_link_local_candidates_with_policy(&unknown_en0_only, client_ip, None, false)
            .is_empty()
    );
    assert!(
        select_link_local_candidates_with_policy(
            &unknown_en0_only,
            client_ip,
            Some(en0_ll_ip),
            true,
        )
        .is_empty()
    );
    let unknown_en0_and_usb_en7 = vec![unknown_iface("en0", en0_ll_ip), iface("en7", en7_ip)];
    assert_eq!(
        select_link_local_candidates_with_policy(&unknown_en0_and_usb_en7, client_ip, None, true),
        vec![en7_ip]
    );

    // Upstream LAN subnet extraction remains independent of Wi-Fi / Unknown media classification.
    let lan_ifaces = vec![
        LocalV4Interface {
            name: "en0".into(),
            ip: Ipv4Addr::new(192, 168, 0, 12),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            point_to_point: false,
            media: InterfaceMedia::Wifi,
        },
        LocalV4Interface {
            name: "en9".into(),
            ip: Ipv4Addr::new(10, 42, 0, 5),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            point_to_point: false,
            media: InterfaceMedia::Unknown,
        },
    ];
    let lan_subnets = extract_lan_subnets(&lan_ifaces);
    assert_eq!(lan_subnets.len(), 2);
    assert!(
        lan_subnets
            .iter()
            .any(|s| s.contains(Ipv4Addr::new(192, 168, 0, 65)))
    );
    assert!(
        lan_subnets
            .iter()
            .any(|s| s.contains(Ipv4Addr::new(10, 42, 0, 99)))
    );

    // Single en7 alongside bridge0/awdl0/wlan0/br-lab selects en7.
    let mixed = vec![
        iface("bridge0", Ipv4Addr::new(169, 254, 2, 1)),
        iface("awdl0", Ipv4Addr::new(169, 254, 3, 1)),
        iface("wlan0", Ipv4Addr::new(169, 254, 4, 1)),
        iface("br-lab", Ipv4Addr::new(169, 254, 5, 1)),
        iface("en7", en7_ip),
    ];
    assert_eq!(
        select_link_local_candidates_with_policy(&mixed, client_ip, None, true),
        vec![en7_ip]
    );

    // wlan0 alone and br-lab alone are rejected off-link.
    let wlan_only = vec![iface("wlan0", Ipv4Addr::new(169, 254, 4, 1))];
    let br_lab_only = vec![iface("br-lab", Ipv4Addr::new(169, 254, 5, 1))];
    assert!(select_link_local_candidates_with_policy(&wlan_only, client_ip, None, true).is_empty());
    assert!(
        select_link_local_candidates_with_policy(&br_lab_only, client_ip, None, true).is_empty()
    );

    // Ambiguous en5 + en7 and en10 + en7 fail closed when expected_local_ip is None.
    let en5_and_en7 = vec![iface("en5", en5_ip), iface("en7", en7_ip)];
    let en10_and_en7 = vec![iface("en10", en10_ip), iface("en7", en7_ip)];
    assert!(
        select_link_local_candidates_with_policy(&en5_and_en7, client_ip, None, true).is_empty()
    );
    assert!(
        select_link_local_candidates_with_policy(&en10_and_en7, client_ip, None, true).is_empty()
    );
    assert!(
        select_link_local_candidates_with_policy(&en5_and_en7, client_ip, None, false).is_empty()
    );

    // On-link signalling with expected_local_ip unambiguously selects en7 even beside en5.
    assert_eq!(
        select_link_local_candidates_with_policy(&en5_and_en7, client_ip, Some(en7_ip), false),
        vec![en7_ip]
    );
}

struct FairnessMockLegIo {
    down_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    up_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    events_tx: mpsc::UnboundedSender<(&'static str, Vec<u8>)>,
}

impl LegIo for FairnessMockLegIo {
    async fn recv_downstream<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self.down_rx.lock().await.recv().await {
            Some((data, src)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
            None => std::future::pending().await,
        }
    }

    async fn send_upstream<'a>(&'a self, data: &'a [u8]) -> io::Result<usize> {
        let _ = self.events_tx.send(("down", data.to_vec()));
        Ok(data.len())
    }

    async fn recv_upstream<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<usize> {
        match self.up_rx.lock().await.recv().await {
            Some(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            }
            None => std::future::pending().await,
        }
    }

    async fn send_downstream<'a>(
        &'a self,
        data: &'a [u8],
        _target: SocketAddr,
    ) -> io::Result<usize> {
        let _ = self.events_tx.send(("up", data.to_vec()));
        Ok(data.len())
    }
}

#[tokio::test(start_paused = true)]
async fn continuous_downstream_traffic_never_starves_upstream_replies() {
    const COUNT: usize = 512;
    let expected: IpAddr = "169.254.121.132".parse().unwrap();
    let client_src: SocketAddr = "169.254.121.132:50000".parse().unwrap();

    let (down_tx, down_rx) = mpsc::channel(COUNT);
    let (up_tx, up_rx) = mpsc::channel(COUNT);
    for i in 0..COUNT {
        down_tx
            .try_send((format!("d-{i}").into_bytes(), client_src))
            .unwrap();
        up_tx.try_send(format!("u-{i}").into_bytes()).unwrap();
    }

    let (events_tx, mut events_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let task = tokio::spawn(run_leg(LegParams {
        leg: "vo",
        io: FairnessMockLegIo {
            down_rx: tokio::sync::Mutex::new(down_rx),
            up_rx: tokio::sync::Mutex::new(up_rx),
            events_tx,
        },
        expected_client_ip: expected,
        deadline: Arc::new(SharedDeadline::new(DEFAULT_IDLE_TIMEOUT)),
        metrics: Arc::new(BridgeMetrics::default()),
        shutdown_tx: shutdown_tx.clone(),
        shutdown_rx,
        expiry_hook: None,
    }));

    let mut events = Vec::with_capacity(COUNT * 2);
    for _ in 0..(COUNT * 2) {
        events.push(events_rx.recv().await.unwrap());
    }
    let first_up = events.iter().position(|(dir, _)| *dir == "up").unwrap();
    assert!(
        first_up <= 1,
        "first upstream reply must arrive within the first 2 packets, got index {first_up}"
    );
    for i in 0..COUNT {
        assert_eq!(events[i * 2], ("down", format!("d-{i}").into_bytes()));
        assert_eq!(events[i * 2 + 1], ("up", format!("u-{i}").into_bytes()));
    }

    let _ = shutdown_tx.send(true);
    task.await.unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn macos_discovery_excludes_wifi_from_off_link_usb_selection() {
    // Deterministic Darwin probe failure cases: unavailable probe socket and failed ioctl.
    assert_eq!(
        super::super::usb_forwarder_sys::probe_darwin_interface_media(None, "en0"),
        InterfaceMedia::Unknown
    );
    let probe = super::super::usb_forwarder_sys::open_darwin_media_probe()
        .expect("open AF_INET SIOCGIFMEDIA probe socket");
    assert_eq!(
        super::super::usb_forwarder_sys::probe_darwin_interface_media(Some(&probe), "en999"),
        InterfaceMedia::Unknown
    );
    assert_eq!(
        super::super::usb_forwarder_sys::probe_darwin_interface_media(Some(&probe), ""),
        InterfaceMedia::Unknown
    );

    let discovered = super::super::usb_forwarder_sys::discover_local_interfaces();
    let client_ip = Ipv4Addr::new(169, 254, 121, 132);
    let simulated_wifi_ll = Ipv4Addr::new(169, 254, 55, 10);

    // Every discovered active interface must be classified cleanly: any active Wi-Fi interface
    // (such as `en0` on MacBook) must NEVER be misclassified as `WiredEthernet` even if a
    // probe fails (which fails closed to `Unknown`).
    for iface in &discovered.v4_ifaces {
        if iface.media != InterfaceMedia::WiredEthernet {
            let mut simulated = iface.clone();
            simulated.ip = simulated_wifi_ll;
            simulated.netmask = Ipv4Addr::new(255, 255, 0, 0);
            assert!(
                select_link_local_candidates_with_policy(
                    std::slice::from_ref(&simulated),
                    client_ip,
                    None,
                    true,
                )
                .is_empty(),
                "non-wired macOS interface {} ({:?}) must never be selected alone",
                simulated.name,
                simulated.media
            );
        }
    }

    // If the host has an active `en0` interface with Wi-Fi media, explicitly verify BOTH
    // Round 4 scenarios without filtering on `is_wifi` first.
    if let Some(en0) = discovered.v4_ifaces.iter().find(|i| i.name == "en0") {
        // On a MacBook with Wi-Fi on `en0`, media is `Wifi` (never `WiredEthernet` on a
        // Wi-Fi host; on a wired-only Mac Mini/runner, `en0` is real Ethernet and skipped).
        if en0.media != InterfaceMedia::WiredEthernet {
            let mut simulated_en0 = en0.clone();
            simulated_en0.ip = simulated_wifi_ll;
            simulated_en0.netmask = Ipv4Addr::new(255, 255, 0, 0);
            assert!(
                select_link_local_candidates_with_policy(
                    std::slice::from_ref(&simulated_en0),
                    client_ip,
                    None,
                    true,
                )
                .is_empty()
            );

            let usb_ll = discovered
                .v4_ifaces
                .iter()
                .find(|iface| {
                    iface.media == InterfaceMedia::WiredEthernet
                        && is_eligible_usb_link_local_iface(&iface.name)
                        && super::super::usb_forwarder_net::is_usable_link_local_v4(iface.ip)
                })
                .cloned()
                .unwrap_or_else(|| LocalV4Interface {
                    name: "en7".into(),
                    ip: Ipv4Addr::new(169, 254, 192, 125),
                    netmask: Ipv4Addr::new(255, 255, 0, 0),
                    point_to_point: false,
                    media: InterfaceMedia::WiredEthernet,
                });
            let combined = vec![simulated_en0, usb_ll.clone()];
            assert_eq!(
                select_link_local_candidates_with_policy(&combined, client_ip, None, true),
                vec![usb_ll.ip],
                "non-wired macOS en0 must not block wired USB selection"
            );
        }
    }
}
