//! Round 2 regression and production-carrier admission tests for the Phase 3A USB forwarder.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use serde_json::json;
use sw_federation::PeerSeatAnswer;
use sw_kernel::Principal;
use tokio::net::UdpSocket;

use super::super::super::devices::sanitize;
use super::super::super::devices_agent::{ViewedScreenLink, locked};
use super::super::super::devices_screen::tests::{test_coordinator, test_peer};
use super::super::usb_forwarder_net::{
    DiscoveredInterfaces, InterfaceMedia, LocalV4Interface, VerifiedClientNet,
};
use super::tests_fakes::{FakeClientDevices, RecordingDeviceSeats};
use super::tests_runtime::spawn_test_bridge;

#[tokio::test]
async fn stop_with_wrong_peer_or_zero_generation_never_destroys_active_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let up_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let view_gen = coord.next_screen_generation();
    assert!(view_gen >= 1);
    let sid = "screen-owned-by-a";
    let link = ViewedScreenLink {
        daemon: "dmn_peer_a".into(),
        node: "node-a".into(),
        session_id: sid.into(),
        owner_client_device_id: Some("cdv_ipad".into()),
        agent_owned: false,
        generation: view_gen,
    };
    let bridge = spawn_test_bridge(
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::LOCALHOST,
        up_ctrl.local_addr().unwrap(),
        up_media.local_addr().unwrap(),
    )
    .await
    .unwrap();
    coord
        .usb_bridges
        .insert_matching(sid.into(), link.daemon.clone(), view_gen, bridge);
    locked(&coord.viewed_screens).push(link.clone());

    assert!(!coord.usb_bridges.remove_matching(sid, "dmn_peer_a", 0));
    assert!(
        !coord
            .usb_bridges
            .remove_matching_and_wait(sid, "dmn_peer_a", 0)
            .await
    );
    assert!(
        !coord
            .usb_bridges
            .remove_matching(sid, "dmn_wrong_peer", view_gen)
    );
    assert!(coord.usb_bridges.contains(sid));

    // Astra Medium #4: stop naming the wrong peer for the same session_id.
    let _ = coord
        .screen_stop_impl(Some("dmn_wrong_peer".into()), Some(sid.into()), None)
        .await;
    assert!(coord.usb_bridges.contains(sid));
    assert!(
        locked(&coord.viewed_screens)
            .iter()
            .any(|v| v.daemon == "dmn_peer_a" && v.session_id == sid && v.generation == view_gen)
    );

    assert!(
        coord
            .usb_bridges
            .remove_matching_and_wait(sid, "dmn_peer_a", view_gen)
            .await
    );
    assert!(!coord.usb_bridges.contains(sid));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lockdown_and_revocation_while_viewed_screens_locked_never_publish_or_leak_bridge() {
    for trigger_lockdown in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let coord = Arc::new(test_coordinator(dir.path()));
        let device_key = format!("p256:{}", "1".repeat(64));
        let devices = Arc::new(FakeClientDevices::with_key_and_context(
            "cdv_ipad",
            &device_key,
            Some("work"),
        ));
        let _ = coord
            .seat
            .client_devices
            .set((devices.clone(), Principal::Person("micheal".into())));
        let up_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let up_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = test_peer("dmn_host", "node-host", None);
        let view_gen = coord.next_screen_generation();
        let link = ViewedScreenLink {
            daemon: target.daemon.clone(),
            node: target.node.clone(),
            session_id: format!("screen-mutex-race-{trigger_lockdown}"),
            owner_client_device_id: Some("cdv_ipad".into()),
            agent_owned: false,
            generation: view_gen,
        };
        let (reply_done_tx, reply_done_rx) = tokio::sync::oneshot::channel();
        let lookup_done_rx = devices.notify_next_lookup();
        let coord_task = coord.clone();
        let target_task = target.clone();
        let link_task = link.clone();
        let bridge = spawn_test_bridge(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            up_ctrl.local_addr().unwrap(),
            up_media.local_addr().unwrap(),
        )
        .await
        .unwrap();

        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let coord_lock = coord.clone();
        let holder = std::thread::spawn(move || {
            let guard = coord_lock.viewed_screens.lock().unwrap();
            let _ = locked_tx.send(());
            let _ = release_rx.recv();
            drop(guard);
        });
        locked_rx.await.unwrap();
        let handle = tokio::spawn(async move {
            let coord_reply = coord_task.clone();
            let link_reply = link_task.clone();
            let reply = async move {
                coord_reply.usb_bridges.insert_matching(
                    link_reply.session_id.clone(),
                    link_reply.daemon.clone(),
                    link_reply.generation,
                    bridge,
                );
                let _ = reply_done_tx.send(());
                Ok(PeerSeatAnswer {
                    answer: json!({
                        "protocol_version": 2,
                        "readiness": "ready",
                        "session_id": link_reply.session_id,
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
            coord_task
                .finish_remote_view_with_client_net(
                    &target_task,
                    link_task,
                    "viewer_dials_host",
                    &"a".repeat(32),
                    1_800_000_030,
                    VerifiedClientNet::default(),
                    reply,
                )
                .await
        });

        reply_done_rx.await.unwrap();
        lookup_done_rx.await.unwrap();
        // Let the task finish step 1 and park on the held viewed_screens mutex.
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(
            coord
                .seat
                .store
                .has_screen_cleanup(&link.session_id)
                .unwrap(),
            "durable cleanup must stay active until publication completes"
        );
        if trigger_lockdown {
            coord.seat.store.set_locked_down(true).unwrap();
        } else {
            devices.revoke_now();
        }
        let _ = release_tx.send(());
        holder.join().unwrap();

        let err = handle.await.unwrap().unwrap_err();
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
async fn tailnet_carrier_admission_forwards_viewer_link_local_and_activates_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let coord = Arc::new(test_coordinator(dir.path()));
    let clock = Arc::new(sw_compute::ManualClock::new(
        "2026-11-20T12:00:00Z".parse().unwrap(),
    ));
    let composition = sw_core::Composer::new().compose(1).unwrap();
    let started = sw_core::driver::open(
        &composition,
        sw_core::driver::Open {
            path: &dir.path().join("swd.db"),
            policy: sw_kernel::policy::Policy {
                layers: vec![sw_kernel::policy::Layer::shipped("test").unwrap()],
                ceilings: std::collections::BTreeMap::new(),
                saved: sw_kernel::policy::Saved::new("test", Vec::new()).unwrap(),
                evaluator: sw_digest::digest("{}").unwrap(),
            },
            kernel: sw_kernel::KernelConfig::default(),
            ids: Box::new(sw_kernel::RngIds::seeded(11)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: sw_core::DriverConfig::default(),
        },
    )
    .unwrap();
    let seats = Arc::new(RecordingDeviceSeats {
        coord: coord.clone(),
        captured: Mutex::new(None),
    });
    let transport = sw_transport::Transport::new(started.daemon).with_device_seats(seats.clone());
    let device_key = format!("p256:{}", "1".repeat(64));
    let devices = Arc::new(FakeClientDevices::with_key_and_context(
        "cdv_ipad",
        &device_key,
        Some("work"),
    ));
    let app = sw_transport::remote_client_app(transport, devices).layer(axum::middleware::from_fn(
        |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            let key = req
                .headers()
                .get("x-test-device-key")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            if let Some(device_key) = key {
                req.extensions_mut()
                    .insert(sw_transport::RemoteClientEvidence {
                        device_key,
                        carrier: "tailnet".into(),
                        peer_login: Some("owner@example.com".into()),
                        remote_addr: Some("100.64.0.10:54321".parse().unwrap()),
                    });
                req.extensions_mut().insert(sw_transport::RemoteLocalAddr(
                    "100.64.0.1:7443".parse().unwrap(),
                ));
            }
            next.run(req).await
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::new();
    let url = format!("http://{addr}/v1/devices/screen/start");
    let base_body = |ll: Option<&str>| {
        let mut v = json!({
            "peer": "dmn_host",
            "viewer_node_id": "a".repeat(64),
            "viewer_media_node_id": "b".repeat(64),
            "pin_scheme": "spki_der_sha256_v2",
            "direction": "viewer_dials_host",
            "seat_request": {
                "version": 1,
                "controller_key_id": device_key,
                "controller_spki_b64": "AAAA",
                "target_daemon": "dmn_host",
                "target_seat": "host",
                "requested_caps": { "view": true },
                "viewer_vo_pin": "a".repeat(64),
                "viewer_vi_pin": "b".repeat(64),
                "nonce": "0".repeat(32),
                "issued_at_unix_s": 1_800_000_000,
                "expires_at_unix_s": 1_800_000_030,
                "signature_b64": "AAAA",
            },
        });
        if let Some(ip) = ll {
            v["viewer_link_local_ipv4"] = json!(ip);
        }
        v
    };

    // Unknown/unauthenticated device is rejected with 403 before parsing params.
    let unauth = client
        .post(&url)
        .header("X-Sw-API", "1")
        .header("content-type", "application/json")
        .header("x-test-device-key", "p256:unknown")
        .body(serde_json::to_vec(&base_body(Some("169.254.121.132"))).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::FORBIDDEN);

    // Invalid viewer_link_local_ipv4 rejected with HTTP 400 at transport and in Coordinator.
    for bad in [
        "not-an-ip",
        "192.168.1.5",
        "169.254.169.254",
        "169.254.0.1",
        "169.254.255.1",
        "",
    ] {
        let resp = client
            .post(&url)
            .header("X-Sw-API", "1")
            .header("X-Sw-Context", "work")
            .header("content-type", "application/json")
            .header("x-test-device-key", &device_key)
            .body(serde_json::to_vec(&base_body(Some(bad))).unwrap())
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body_text = resp.text().await.unwrap();
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "{bad}: {body_text}"
        );
        assert!(
            body_text.contains("viewer_link_local_ipv4"),
            "{bad}: {body_text}"
        );

        let err = coord
            .screen_start_impl(sw_transport::ScreenStartParams {
                peer: "dmn_host".into(),
                source_mode: "display".into(),
                viewer_link_local_ipv4: Some(bad.into()),
                ..sw_transport::ScreenStartParams::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS", "{bad}");
    }

    // Valid viewer_link_local_ipv4 authenticates via remote_client_guard and forwards params.
    let resp = client
        .post(&url)
        .header("X-Sw-API", "1")
        .header("X-Sw-Context", "work")
        .header("content-type", "application/json")
        .header("x-test-device-key", &device_key)
        .body(serde_json::to_vec(&base_body(Some("169.254.121.132"))).unwrap())
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body_text = resp.text().await.unwrap();
    assert_eq!(status, reqwest::StatusCode::OK, "{body_text}");
    server.abort();

    let forwarded = seats.captured.lock().unwrap().clone().expect("forwarded");
    assert_eq!(
        forwarded.owner_client_device_id.as_deref(),
        Some("cdv_ipad")
    );
    assert_eq!(
        forwarded.remote_client_peer_ip,
        Some("100.64.0.10".parse().unwrap())
    );
    assert_eq!(
        forwarded.remote_client_local_ip,
        Some("100.64.0.1".parse().unwrap())
    );
    assert_eq!(
        forwarded.viewer_link_local_ipv4.as_deref(),
        Some("169.254.121.132")
    );

    let up_ctrl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_media = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let discovered = DiscoveredInterfaces {
        v4_ifaces: vec![
            LocalV4Interface {
                name: "bridge0".into(),
                ip: Ipv4Addr::new(169, 254, 10, 1),
                netmask: Ipv4Addr::new(255, 255, 0, 0),
                point_to_point: false,
                media: InterfaceMedia::Unknown,
            },
            LocalV4Interface {
                name: "en7".into(),
                ip: Ipv4Addr::new(169, 254, 192, 125),
                netmask: Ipv4Addr::new(255, 255, 0, 0),
                point_to_point: false,
                media: InterfaceMedia::WiredEthernet,
            },
            LocalV4Interface {
                name: "en0".into(),
                ip: Ipv4Addr::new(192, 168, 0, 10),
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                point_to_point: false,
                media: InterfaceMedia::Wifi,
            },
        ],
        all_local_v4: vec![
            Ipv4Addr::new(169, 254, 10, 1),
            Ipv4Addr::new(169, 254, 192, 125),
            Ipv4Addr::new(192, 168, 0, 10),
        ],
        ..DiscoveredInterfaces::default()
    };
    let link = ViewedScreenLink {
        daemon: "dmn_host".into(),
        node: "node-host".into(),
        session_id: "screen-tailnet-usb".into(),
        owner_client_device_id: forwarded.owner_client_device_id.clone(),
        agent_owned: false,
        generation: coord.next_screen_generation(),
    };
    let mut answer = json!({
        "protocol_version": 2,
        "readiness": "ready",
        "session_id": link.session_id,
        "host_node_id": "c".repeat(64),
        "pin_scheme": "spki_der_sha256_v2",
        "direction": "viewer_dials_host",
        "permissions": "view_only",
        "control_candidates": [{ "addr": "192.168.0.65:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "192.168.0.65:41001", "kind": "direct_lan" }],
    });
    let mut grant = answer.clone();
    let client_net = VerifiedClientNet {
        peer_ip: forwarded.remote_client_peer_ip,
        local_ip: forwarded.remote_client_local_ip,
        viewer_link_local_ipv4: forwarded
            .viewer_link_local_ipv4
            .as_deref()
            .map(|s| s.parse().unwrap()),
    };
    let mut bridge_only = discovered.clone();
    bridge_only.v4_ifaces.retain(|i| i.name != "en7");
    assert!(
        !coord
            .attach_usb_bridge_with_discovered(
                &link,
                client_net,
                &bridge_only,
                &mut answer,
                &mut grant,
                true,
            )
            .await
    );
    assert!(
        coord
            .attach_usb_bridge_with_discovered(
                &link,
                client_net,
                &discovered,
                &mut answer,
                &mut grant,
                true,
            )
            .await
    );
    assert!(coord.usb_bridges.contains(&link.session_id));
    let injected_ctrl: SocketAddr = answer["control_candidates"][0]["addr"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(injected_ctrl.ip(), Ipv4Addr::LOCALHOST);
    let impostor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    impostor.send_to(b"spoof", injected_ctrl).await.unwrap();
    let mut dropped = 0;
    for _ in 0..10_000 {
        dropped = coord
            .usb_bridges
            .dropped_unauthorised(&link.session_id)
            .unwrap_or(0);
        if dropped >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        dropped >= 1,
        "bridge must observe and drop spoofed datagram"
    );
    let mut buf = [0u8; 64];
    assert_eq!(
        up_ctrl.try_recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let _ = up_media;
    let peer = test_peer("dmn_host", "node-host", Some("100.64.1.9"));
    sanitize::validate_screen_answer(
        &mut answer,
        &link.session_id,
        "viewer_dials_host",
        &peer,
        "Remote Mac",
        &[IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9))],
    )
    .unwrap();
    assert!(
        coord
            .usb_bridges
            .remove_matching_and_wait(&link.session_id, &link.daemon, link.generation)
            .await
    );
}
