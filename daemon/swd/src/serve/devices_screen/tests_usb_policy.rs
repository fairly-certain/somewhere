use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use serde_json::{Value, json};

use super::super::super::devices::sanitize;
use super::super::super::devices_agent::ViewedScreenLink;
use super::super::super::devices_screen::tests::{test_coordinator, test_peer};
use super::super::usb_forwarder_net::{
    DiscoveredInterfaces, InterfaceMedia, Ipv4Subnet, LocalV4Interface, LocalV6Interface,
    UpstreamLanPolicy, VerifiedClientNet, build_upstream_lan_policy, extract_lan_subnets,
    inject_usb_bridge_candidates, is_eligible_upstream_lan_ip, is_usable_link_local_v4,
    resolve_client_link_local, select_direct_lan_pair, select_link_local_candidates,
    select_link_local_candidates_with_policy,
};
use super::*;

#[test]
fn rfc3927_link_local_v4_validation_excludes_reserved_blocks_and_metadata() {
    for allowed in [
        "169.254.1.1",
        "169.254.10.0",
        "169.254.10.255",
        "169.254.121.132",
        "169.254.192.125",
        "169.254.254.254",
    ] {
        let ip: Ipv4Addr = allowed.parse().unwrap();
        assert!(is_usable_link_local_v4(ip), "{allowed} should be allowed");
    }
    for denied in [
        "169.254.0.0",
        "169.254.0.1",
        "169.254.0.42",
        "169.254.0.255",
        "169.254.255.0",
        "169.254.255.1",
        "169.254.255.254",
        "169.254.255.255",
        "169.254.169.254",
        "169.254.170.2",
        "192.168.0.65",
        "100.64.1.9",
        "127.0.0.1",
    ] {
        let ip: Ipv4Addr = denied.parse().unwrap();
        assert!(!is_usable_link_local_v4(ip), "{denied} should be denied");
    }
}

#[test]
fn authenticated_pin_requires_exact_expected_ip_and_allows_same_ip_rebind() {
    let expected: IpAddr = "169.254.121.132".parse().unwrap();
    let mut pinned = None;
    let bad_sources = [
        "169.254.192.125:50000",
        "192.168.0.99:50000",
        "169.254.169.254:50000",
        "169.254.170.2:50000",
        "169.254.0.5:50000",
        "169.254.255.5:50000",
        "169.254.121.132:0",
        "[fe80::1]:50000",
        "[::ffff:169.254.121.132]:50000",
    ];
    for raw in bad_sources {
        let src: SocketAddr = raw.parse().unwrap();
        assert!(
            !accept_or_rebind_client(expected, &mut pinned, src),
            "{raw}"
        );
        assert_eq!(pinned, None);
    }

    let first: SocketAddr = "169.254.121.132:50000".parse().unwrap();
    let rebound: SocketAddr = "169.254.121.132:50001".parse().unwrap();
    let impostor: SocketAddr = "169.254.121.133:50000".parse().unwrap();
    assert!(accept_or_rebind_client(expected, &mut pinned, first));
    assert_eq!(pinned, Some(first));
    assert!(!accept_or_rebind_client(expected, &mut pinned, impostor));
    assert_eq!(pinned, Some(first));
    assert!(accept_or_rebind_client(expected, &mut pinned, rebound));
    assert_eq!(pinned, Some(rebound));
}

#[test]
fn upstream_lan_verification_rejects_global_v6_mismatched_hosts_and_off_subnet_v4() {
    for allowed in [
        "10.0.0.5",
        "172.16.1.2",
        "192.168.0.65",
        "fd12:3456::1",
        "fc00::5",
    ] {
        let ip: IpAddr = allowed.parse().unwrap();
        assert!(
            is_eligible_upstream_lan_ip(ip),
            "{allowed} should be allowed"
        );
    }
    for denied in [
        "2606:4700::1",
        "2001:4860:4860::8888",
        "fe80::1",
        "fd7a:115c:a1e0::1",
        "fd00:ec2::254",
        "::1",
        "::",
        "ff02::1",
        "::ffff:192.168.0.65",
        "100.64.1.9",
        "169.254.121.132",
        "169.254.169.254",
        "127.0.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "8.8.8.8",
    ] {
        let ip: IpAddr = denied.parse().unwrap();
        assert!(
            !is_eligible_upstream_lan_ip(ip),
            "{denied} should be denied"
        );
    }

    let policy = build_upstream_lan_policy(&DiscoveredInterfaces {
        v4_ifaces: vec![LocalV4Interface {
            name: "en0".into(),
            ip: Ipv4Addr::new(192, 168, 0, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            point_to_point: false,
            media: InterfaceMedia::Wifi,
        }],
        v6_ifaces: vec![LocalV6Interface {
            name: "en0".into(),
            ip: "fd12:3456::10".parse().unwrap(),
            netmask: "ffff:ffff:ffff:ffff::".parse().unwrap(),
            point_to_point: false,
        }],
        all_local_v4: vec![Ipv4Addr::new(192, 168, 0, 10)],
        all_local_v6: vec!["fd12:3456::10".parse().unwrap()],
    });

    let global_v6 = json!({
        "control_candidates": [{ "addr": "[2606:4700::1]:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "[2606:4700::1]:41001", "kind": "direct_lan" }],
    });
    assert_eq!(select_direct_lan_pair(&global_v6, &policy), None);

    let mismatched = json!({
        "control_candidates": [{ "addr": "192.168.0.65:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "192.168.0.66:41001", "kind": "direct_lan" }],
    });
    assert_eq!(select_direct_lan_pair(&mismatched, &policy), None);

    let off_subnet = json!({
        "control_candidates": [{ "addr": "10.9.9.9:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "10.9.9.9:41001", "kind": "direct_lan" }],
    });
    assert_eq!(select_direct_lan_pair(&off_subnet, &policy), None);

    let same_port = json!({
        "control_candidates": [{ "addr": "192.168.0.65:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "192.168.0.65:41000", "kind": "direct_lan" }],
    });
    assert_eq!(select_direct_lan_pair(&same_port, &policy), None);

    // Medium #3: own local IPv4, network (.0), broadcast (.255), unrelated ULA, own ULA,
    // and subnet-router anycast ULA must all be rejected.
    for rejected in [
        ("192.168.0.10:41000", "192.168.0.10:41001"),
        ("192.168.0.0:41000", "192.168.0.0:41001"),
        ("192.168.0.255:41000", "192.168.0.255:41001"),
        ("[fd99:8877::1]:41000", "[fd99:8877::1]:41001"),
        ("[fd12:3456::10]:41000", "[fd12:3456::10]:41001"),
        ("[fd12:3456::]:41000", "[fd12:3456::]:41001"),
    ] {
        let doc = json!({
            "control_candidates": [{ "addr": rejected.0, "kind": "direct_lan" }],
            "media_candidates": [{ "addr": rejected.1, "kind": "direct_lan" }],
        });
        assert_eq!(
            select_direct_lan_pair(&doc, &policy),
            None,
            "{rejected:?} must be rejected"
        );
    }

    let valid_v4 = json!({
        "control_candidates": [
            { "addr": "100.64.1.9:41000", "kind": "tailscale" },
            { "addr": "192.168.0.65:41000", "kind": "direct_lan" },
        ],
        "media_candidates": [
            { "addr": "100.64.1.9:41001", "kind": "tailscale" },
            { "addr": "192.168.0.65:41001", "kind": "direct_lan" },
        ],
    });
    assert_eq!(
        select_direct_lan_pair(&valid_v4, &policy),
        Some((
            "192.168.0.65:41000".parse().unwrap(),
            "192.168.0.65:41001".parse().unwrap(),
        ))
    );

    let valid_v6 = json!({
        "control_candidates": [{ "addr": "[fd12:3456::65]:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "[fd12:3456::65]:41001", "kind": "direct_lan" }],
    });
    assert_eq!(
        select_direct_lan_pair(&valid_v6, &policy),
        Some((
            "[fd12:3456::65]:41000".parse().unwrap(),
            "[fd12:3456::65]:41001".parse().unwrap(),
        ))
    );

    // Non-running/extra local addresses are also excluded via all_local_v4/all_local_v6.
    let mut stricter = policy.clone();
    stricter.local_v4_addrs.push(Ipv4Addr::new(192, 168, 0, 65));
    stricter
        .local_v6_addrs
        .push("fd12:3456::65".parse().unwrap());
    assert_eq!(select_direct_lan_pair(&valid_v4, &stricter), None);
    assert_eq!(select_direct_lan_pair(&valid_v6, &stricter), None);

    // /31 point-to-point RFC 3021 subnet does not drop network/broadcast host bits.
    let ptp_policy = UpstreamLanPolicy {
        v4_subnets: vec![
            Ipv4Subnet::from_ip_mask(
                Ipv4Addr::new(192, 168, 10, 0),
                Ipv4Addr::new(255, 255, 255, 254),
            )
            .unwrap(),
        ],
        local_v4_addrs: vec![Ipv4Addr::new(192, 168, 10, 0)],
        ..UpstreamLanPolicy::default()
    };
    let ptp_doc = json!({
        "control_candidates": [{ "addr": "192.168.10.1:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "192.168.10.1:41001", "kind": "direct_lan" }],
    });
    assert_eq!(
        select_direct_lan_pair(&ptp_doc, &ptp_policy),
        Some((
            "192.168.10.1:41000".parse().unwrap(),
            "192.168.10.1:41001".parse().unwrap(),
        ))
    );
}

#[test]
fn interface_selection_prefers_usb_en_over_bridge_and_pins_exact_local_ip() {
    let iface = |name: &str, ip: Ipv4Addr, netmask: Ipv4Addr, point_to_point| LocalV4Interface {
        name: name.into(),
        ip,
        netmask,
        point_to_point,
        media: InterfaceMedia::WiredEthernet,
    };
    let m16 = Ipv4Addr::new(255, 255, 0, 0);
    let m24 = Ipv4Addr::new(255, 255, 255, 0);
    let ifaces = vec![
        iface("bridge0", Ipv4Addr::new(169, 254, 10, 1), m16, false),
        iface("utun3", Ipv4Addr::new(169, 254, 2, 1), m16, false),
        iface("en7", Ipv4Addr::new(169, 254, 192, 125), m16, false),
        iface("awdl0", Ipv4Addr::new(169, 254, 5, 1), m16, false),
        iface("llw0", Ipv4Addr::new(169, 254, 6, 1), m16, false),
        iface("anpi0", Ipv4Addr::new(169, 254, 7, 1), m16, false),
        iface("en0", Ipv4Addr::new(192, 168, 0, 10), m24, false),
        iface("utun9", Ipv4Addr::new(10, 88, 0, 2), m24, true),
    ];
    let client_ip = Ipv4Addr::new(169, 254, 121, 132);

    assert_eq!(
        select_link_local_candidates(&ifaces, client_ip, None)[0],
        Ipv4Addr::new(169, 254, 192, 125)
    );
    assert_eq!(
        select_link_local_candidates(&ifaces, client_ip, Some(Ipv4Addr::new(169, 254, 192, 125))),
        vec![Ipv4Addr::new(169, 254, 192, 125)]
    );
    assert!(
        select_link_local_candidates(&ifaces, client_ip, Some(Ipv4Addr::new(169, 254, 55, 55)))
            .is_empty()
    );

    let subnets = extract_lan_subnets(&ifaces);
    assert_eq!(subnets.len(), 1);
    assert!(subnets[0].contains(Ipv4Addr::new(192, 168, 0, 65)));
    assert!(!subnets[0].contains(Ipv4Addr::new(10, 88, 0, 5)));

    // Off-link signalling refuses every deprioritised virtual/bridge interface.
    let virtual_only = [
        "bridge0", "awdl0", "llw0", "utun3", "ap0", "anpi0", "p2p0", "docker0", "veth123",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, name)| iface(name, Ipv4Addr::new(169, 254, 20 + i as u8, 1), m16, false))
    .collect::<Vec<_>>();
    assert!(
        select_link_local_candidates_with_policy(&virtual_only, client_ip, None, true).is_empty()
    );
    assert_eq!(
        select_link_local_candidates_with_policy(&ifaces, client_ip, None, true),
        vec![Ipv4Addr::new(169, 254, 192, 125)]
    );
}

#[test]
fn resolve_client_link_local_handles_on_link_and_off_link_carriers() {
    let ll = Ipv4Addr::new(169, 254, 121, 132);
    let other_ll = Ipv4Addr::new(169, 254, 121, 133);
    let local_ll = Ipv4Addr::new(169, 254, 192, 125);
    assert_eq!(
        resolve_client_link_local(VerifiedClientNet {
            peer_ip: Some(IpAddr::V4(ll)),
            local_ip: Some(IpAddr::V4(local_ll)),
            viewer_link_local_ipv4: None,
        }),
        Some((ll, Some(local_ll), false))
    );
    assert_eq!(
        resolve_client_link_local(VerifiedClientNet {
            peer_ip: Some(IpAddr::V4(ll)),
            local_ip: Some(IpAddr::V4(local_ll)),
            viewer_link_local_ipv4: Some(ll),
        }),
        Some((ll, Some(local_ll), false))
    );
    // Disagreement fails closed.
    assert_eq!(
        resolve_client_link_local(VerifiedClientNet {
            peer_ip: Some(IpAddr::V4(ll)),
            local_ip: Some(IpAddr::V4(local_ll)),
            viewer_link_local_ipv4: Some(other_ll),
        }),
        None
    );
    // Off-link Tailscale (v4 and v6 local_ip) and iroh require explicit usable link-local,
    // ignore local_ip, and restrict to non-deprioritised interfaces.
    for (peer_ip, local_ip) in [
        (
            Some("100.64.0.10".parse().unwrap()),
            Some("100.64.0.1".parse().unwrap()),
        ),
        (
            Some("100.64.0.10".parse().unwrap()),
            Some("fd7a:115c:a1e0::1".parse().unwrap()),
        ),
        (None, None),
    ] {
        assert_eq!(
            resolve_client_link_local(VerifiedClientNet {
                peer_ip,
                local_ip,
                viewer_link_local_ipv4: Some(ll),
            }),
            Some((ll, None, true))
        );
        assert_eq!(
            resolve_client_link_local(VerifiedClientNet {
                peer_ip,
                local_ip,
                viewer_link_local_ipv4: None,
            }),
            None
        );
    }
    // On-link peer IP with IPv6 local_ip still fails closed.
    assert_eq!(
        resolve_client_link_local(VerifiedClientNet {
            peer_ip: Some(IpAddr::V4(ll)),
            local_ip: Some("fe80::1".parse().unwrap()),
            viewer_link_local_ipv4: None,
        }),
        None
    );
}

#[test]
fn candidate_injection_strips_cross_role_collisions_and_passes_validate_screen_answer() {
    let peer = test_peer("dmn_host", "node-host", Some("100.64.1.9"));
    let local_ctrl: SocketAddr = "169.254.192.125:51000".parse().unwrap();
    let local_media: SocketAddr = "169.254.192.125:51001".parse().unwrap();
    let mut answer = json!({
        "protocol_version": 2,
        "readiness": "ready",
        "session_id": "screen-disjoint",
        "host_node_id": "c".repeat(64),
        "pin_scheme": "spki_der_sha256_v2",
        "direction": "viewer_dials_host",
        "permissions": "view_only",
        "control_candidates": [
            { "addr": format!(" {local_media} "), "kind": "direct_lan" },
            { "addr": local_ctrl.to_string(), "kind": "direct_lan" },
            { "addr": "192.168.0.65:41000", "kind": "direct_lan" },
        ],
        "media_candidates": [
            { "addr": format!(" {local_ctrl} "), "kind": "direct_lan" },
            { "addr": local_media.to_string(), "kind": "direct_lan" },
            { "addr": "192.168.0.65:41001", "kind": "direct_lan" },
        ],
    });
    let mut grant = answer.clone();
    inject_usb_bridge_candidates(&mut answer, &mut grant, local_ctrl, local_media);

    for doc in [&answer, &grant] {
        let ctrl = doc["control_candidates"].as_array().unwrap();
        let media = doc["media_candidates"].as_array().unwrap();
        assert_eq!(ctrl[0]["addr"], local_ctrl.to_string());
        assert_eq!(media[0]["addr"], local_media.to_string());
        assert!(
            ctrl.iter()
                .all(|e| e["addr"].as_str().unwrap().trim() != local_media.to_string())
        );
        assert!(
            media
                .iter()
                .all(|e| e["addr"].as_str().unwrap().trim() != local_ctrl.to_string())
        );
    }
    sanitize::validate_screen_answer(
        &mut answer,
        "screen-disjoint",
        "viewer_dials_host",
        &peer,
        "Remote Mac",
        &[IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9))],
    )
    .expect("injected answer must satisfy Seat v2 cross-role disjointness");
}

#[test]
fn candidate_injection_caps_at_eight_and_preserves_best_lan_and_tailscale() {
    let mut ctrl_entries: Vec<Value> = (0..8)
        .map(|i| json!({ "addr": format!("192.168.0.{}:41000", 10 + i), "kind": "direct_lan" }))
        .collect();
    ctrl_entries.push(json!({ "addr": "100.64.1.9:41000", "kind": "tailscale" }));
    ctrl_entries.push(json!({ "addr": "100.64.1.10:41000", "kind": "tailscale" }));

    let mut answer = json!({
        "control_candidates": ctrl_entries.clone(),
        "media_candidates": ctrl_entries,
    });
    let mut grant = answer.clone();
    let local_ctrl: SocketAddr = "169.254.121.132:51000".parse().unwrap();
    let local_media: SocketAddr = "169.254.121.132:51001".parse().unwrap();
    inject_usb_bridge_candidates(&mut answer, &mut grant, local_ctrl, local_media);

    for doc in [&answer, &grant] {
        for key in ["control_candidates", "media_candidates"] {
            let list = doc[key].as_array().unwrap();
            assert_eq!(list.len(), sanitize::MAX_VALIDATED_CANDIDATES);
            assert_eq!(list[1]["addr"], "192.168.0.10:41000");
            assert!(
                list.iter().any(
                    |entry| entry["addr"] == "100.64.1.9:41000" && entry["kind"] == "tailscale"
                ),
                "best tailscale fallback must survive cap"
            );
        }
        assert_eq!(
            doc["control_candidates"][0]["addr"],
            "169.254.121.132:51000"
        );
        assert_eq!(doc["media_candidates"][0]["addr"], "169.254.121.132:51001");
    }
}

#[tokio::test]
async fn production_spawn_rejects_non_link_local_and_same_host_addresses() {
    let remote_ctrl: SocketAddr = "192.168.0.65:41000".parse().unwrap();
    let remote_media: SocketAddr = "192.168.0.65:41001".parse().unwrap();
    for (local, client, r_ctrl, r_media) in [
        (
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 121, 132),
            remote_ctrl,
            remote_media,
        ),
        (
            Ipv4Addr::new(169, 254, 192, 125),
            Ipv4Addr::new(169, 254, 192, 125),
            remote_ctrl,
            remote_media,
        ),
        (
            Ipv4Addr::new(169, 254, 192, 125),
            Ipv4Addr::new(169, 254, 121, 132),
            "192.168.0.65:41000".parse().unwrap(),
            "192.168.0.66:41001".parse().unwrap(),
        ),
        (
            Ipv4Addr::new(169, 254, 192, 125),
            Ipv4Addr::new(169, 254, 121, 132),
            "[2606:4700::1]:41000".parse().unwrap(),
            "[2606:4700::1]:41001".parse().unwrap(),
        ),
    ] {
        assert!(
            UsbScreenBridge::spawn(local, client, r_ctrl, r_media, Duration::from_secs(90))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn attach_usb_bridge_fails_closed_without_authenticated_link_local_client() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let mut answer = json!({
        "control_candidates": [{ "addr": "192.168.0.65:41000", "kind": "direct_lan" }],
        "media_candidates": [{ "addr": "192.168.0.65:41001", "kind": "direct_lan" }],
    });
    let original = answer.clone();
    let mut grant = answer.clone();

    let cases = [
        (
            "s1",
            None,
            1,
            VerifiedClientNet {
                peer_ip: Some("169.254.121.132".parse().unwrap()),
                local_ip: None,
                viewer_link_local_ipv4: None,
            },
        ),
        ("s2", Some("cdv_ipad"), 2, VerifiedClientNet::default()),
        (
            "s3",
            Some("cdv_ipad"),
            3,
            VerifiedClientNet {
                peer_ip: Some("100.64.1.9".parse().unwrap()),
                local_ip: None,
                viewer_link_local_ipv4: None,
            },
        ),
        (
            "s4",
            Some("cdv_ipad"),
            4,
            VerifiedClientNet {
                peer_ip: Some("169.254.121.132".parse().unwrap()),
                local_ip: Some("fe80::1".parse().unwrap()),
                viewer_link_local_ipv4: None,
            },
        ),
        (
            "s5",
            Some("cdv_ipad"),
            0,
            VerifiedClientNet {
                peer_ip: Some("169.254.121.132".parse().unwrap()),
                local_ip: None,
                viewer_link_local_ipv4: None,
            },
        ),
    ];
    for (sid, owner, generation, net) in cases {
        let link = ViewedScreenLink {
            daemon: "dmn_host".into(),
            node: "node-host".into(),
            session_id: sid.into(),
            owner_client_device_id: owner.map(str::to_owned),
            agent_owned: false,
            generation,
        };
        assert!(
            !coord
                .attach_usb_bridge(&link, net, &mut answer, &mut grant)
                .await
        );
        assert!(!coord.usb_bridges.contains(sid));
    }
    assert_eq!(answer, original);
    assert_eq!(grant, original);
}
