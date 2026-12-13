use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_federation::{Federation, Listener, Peer, PeerSeatCaller};
use sw_kernel::Code;
use sw_transport::ScreenStartParams;

use super::*;
use crate::serve::devices::sanitize;
use crate::serve::devices_agent::{
    HostedScreenLink, ScreenSpec, ViewedScreenLink, agent_screen_offer, fail,
    normalize_node_id_hex, normalize_screen_source_mode, peer_status_row,
};

fn test_peer(daemon: &str, node: &str, address: Option<&str>) -> Peer {
    serde_json::from_value(json!({
        "daemon": daemon,
        "epoch": 1,
        "node": node,
        "display_name": "Remote Mac",
        "address": address,
        "roles": ["authority"],
        "this": false,
        "enrolled_at": "2026-01-01T00:00:00Z"
    }))
    .expect("peer fixture")
}

/// G1: a peer reaches this host's seat only through an explicit target-local daemon grant.
pub(super) async fn grant_daemon(coord: &Coordinator, daemon: &str) {
    let req = sw_transport::seat_wire::SeatGrantRequest {
        principal_kind: "daemon".into(),
        principal_id: daemon.into(),
        ..Default::default()
    };
    coord
        .seat_admin_impl(sw_transport::seat_wire::SeatAdminOp::Grant(req))
        .await
        .expect("daemon grant");
}

pub(super) fn test_coordinator(home: &std::path::Path) -> Coordinator {
    let composer = sw_core::Composer::new();
    let fed = Arc::new(Federation::new(
        composer.daemon(),
        None,
        Listener::off(),
        None,
        Vec::new(),
    ));
    let clock = Arc::new(ManualClock::new(
        "2026-11-20T12:00:00Z".parse().expect("ts"),
    ));
    Coordinator::new(fed, home, clock)
}

#[test]
fn screen_source_mode_and_node_id_validation() {
    assert_eq!(normalize_screen_source_mode("Display").unwrap(), "display");
    assert_eq!(normalize_screen_source_mode("virtual").unwrap(), "virtual");
    assert_eq!(
        normalize_screen_source_mode("synthetic").unwrap(),
        "synthetic"
    );
    assert!(normalize_screen_source_mode("camera").is_err());

    let valid = "A".repeat(64);
    assert_eq!(
        normalize_node_id_hex(&valid, "viewer_node_id").unwrap(),
        "a".repeat(64)
    );
    assert!(normalize_node_id_hex(&"a".repeat(63), "viewer_node_id").is_err());
    assert!(normalize_node_id_hex(&"z".repeat(64), "viewer_node_id").is_err());
}

pub(super) fn owner_caller(daemon: &str) -> PeerSeatCaller {
    PeerSeatCaller {
        peer: test_peer(daemon, "node-viewer", None),
        caller_login: Some("owner@example.com".into()),
        local_login: Some("owner@example.com".into()),
        caller_ip: None,
    }
}

fn v2_offer(direction: &str, token: &str) -> serde_json::Value {
    json!({
        "protocol_version": 2,
        "session_id": "screen-v2",
        "viewer_node_id": "a".repeat(64),
        "direction": direction,
        "session_binding_token": token,
        "expires_at_unix_s": 1_700_030,
        "control_candidates": [],
        "media_candidates": [],
    })
}

#[tokio::test]
async fn accept_screen_offer_rejects_v1_offers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    grant_daemon(&coord, "dmn_viewer").await;
    let v1 = json!({
        "protocol_version": 1,
        "session_id": "screen-v1",
        "viewer_node_id": "a".repeat(64),
        "candidates": [],
        "expires_at_unix_s": 1_700_030,
    });
    let err = coord
        .accept_screen_offer_impl(owner_caller("dmn_viewer"), v1)
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL");
    assert!(coord.active_hosted_screen.lock().unwrap().is_none());
}

#[tokio::test]
async fn host_dials_viewer_offer_cannot_steer_host_at_metadata_or_loopback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    grant_daemon(&coord, "dmn_viewer").await;
    let mut offer = v2_offer("host_dials_viewer", &"f".repeat(32));
    offer["control_candidates"] = json!([{ "addr": "169.254.169.254:80", "kind": "direct_lan" }]);
    offer["media_candidates"] = json!([{ "addr": "127.0.0.1:5001", "kind": "direct_lan" }]);
    let err = coord
        .accept_screen_offer_impl(owner_caller("dmn_viewer"), offer)
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_NO_CANDIDATES");
    assert!(coord.active_hosted_screen.lock().unwrap().is_none());
}

#[tokio::test]
async fn accept_screen_offer_requires_a_well_formed_binding_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    grant_daemon(&coord, "dmn_viewer").await;
    for token in [
        json!("not-hex"),
        json!("ab".repeat(17)),
        json!(7),
        Value::Null,
    ] {
        let mut offer = v2_offer("viewer_dials_host", "");
        offer["session_binding_token"] = token.clone();
        let err = coord
            .accept_screen_offer_impl(owner_caller("dmn_viewer"), offer)
            .await
            .unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_DEVICE_SEAT_PROTOCOL", "{token}");
    }
}

#[tokio::test]
async fn screen_start_rejects_bad_v2_arguments_before_any_io() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    let base = ScreenStartParams {
        peer: "dmn_host".into(),
        source_mode: "display".into(),
        ..ScreenStartParams::default()
    };
    let cases = [
        ScreenStartParams {
            permissions: Some("interactive".into()),
            ..base.clone()
        },
        ScreenStartParams {
            pin_scheme: Some("md5".into()),
            ..base.clone()
        },
        ScreenStartParams {
            direction: Some("sideways".into()),
            ..base.clone()
        },
        ScreenStartParams {
            viewer_media_node_id: Some("xyz".into()),
            ..base.clone()
        },
    ];
    for params in cases {
        let err = coord.screen_start_impl(params).await.unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
    }
    let spec = ScreenSpec::parse(&ScreenStartParams {
        allow_input: true,
        ..base
    })
    .unwrap();
    assert_eq!((spec.permissions, spec.allow_input), ("interactive", true));
    assert_eq!(spec.direction, "viewer_dials_host");
}

#[test]
fn agent_screen_offer_fails_closed_unless_v2_with_token() {
    let token = "c".repeat(32);
    let good = json!({ "offer": {
        "protocol_version": 2, "session_binding_token": token, "expires_at_unix_s": 9 } });
    let (_, got, expires) = agent_screen_offer(&good).unwrap();
    assert_eq!((got.as_str(), expires), (token.as_str(), 9));
    let v1 = json!({ "offer": { "protocol_version": 1, "expires_at_unix_s": 9 } });
    assert_eq!(
        agent_screen_offer(&v1).unwrap_err().reason.as_str(),
        "SW_DEVICE_SEAT_PROTOCOL"
    );
    let no_token = json!({ "offer": { "protocol_version": 2, "expires_at_unix_s": 9 } });
    assert!(agent_screen_offer(&no_token).is_err());
}

#[test]
fn magicdns_enrolled_peer_retains_verified_tailscale_candidate_and_ranks_link_local_last() {
    let peer = test_peer(
        "dmn_linux",
        "node-linux",
        Some("actuallymaybe-linux.tail1234.ts.net"),
    );
    let verified_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9));
    let mut answer = json!({
        "protocol_version": 1,
        "candidates": [
            { "addr": "169.254.10.20:51000", "kind": "direct_lan" },
            { "addr": "100.64.99.99:51000", "kind": "tailscale" },
            { "addr": "100.64.1.9:51000", "kind": "tailscale" },
            { "addr": "8.8.8.8:51000", "kind": "direct_lan" }
        ]
    });
    sanitize::sanitize_kvm_candidates(&mut answer, &peer, &[verified_ip]).unwrap();
    let kept = answer["candidates"].as_array().expect("candidates array");
    assert_eq!(kept.len(), 2);
    assert_eq!(kept[0]["addr"], "100.64.1.9:51000");
    assert_eq!(kept[0]["kind"], "tailscale");
    assert_eq!(kept[1]["addr"], "169.254.10.20:51000");
}

#[test]
fn hosted_and_viewed_slots_do_not_overwrite_each_other() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    *coord.active_viewed_screen.lock().unwrap() = Some(ViewedScreenLink {
        daemon: "dmn_a".into(),
        node: "node-a".into(),
        session_id: "screen-view-a".into(),
        owner_client_device_id: None,
        agent_owned: false,
        generation: 1,
    });
    *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
        daemon: "dmn_b".into(),
        node: "node-b".into(),
        session_id: "screen-host-b".into(),
        viewer_node_id: "d".repeat(64),
        owner_client_device_id: None,
        controller_key_id: None,
        generation: 2,
        pending: false,
    });
    assert_eq!(
        coord
            .active_viewed_screen
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session_id,
        "screen-view-a"
    );
    assert_eq!(
        coord
            .active_hosted_screen
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .session_id,
        "screen-host-b"
    );
}

#[tokio::test]
async fn peer_scoped_stop_for_unrelated_peer_is_side_effect_free() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
        daemon: "dmn_a".into(),
        node: "node-a".into(),
        session_id: "screen-host-a".into(),
        viewer_node_id: "e".repeat(64),
        owner_client_device_id: None,
        controller_key_id: None,
        generation: 1,
        pending: false,
    });
    let res = coord
        .screen_stop_impl(Some("dmn_other".into()), None, None)
        .await
        .expect("mismatch stop succeeds with no side effects");
    assert!(
        res["message"]
            .as_str()
            .unwrap()
            .contains("No matching active")
    );
    assert!(coord.active_hosted_screen.lock().unwrap().is_some());
}

#[tokio::test]
async fn accept_screen_offer_refuses_unauthorized_caller() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    let caller = PeerSeatCaller {
        peer: test_peer("dmn_stranger", "node-stranger", None),
        caller_login: Some("stranger@example.com".into()),
        local_login: Some("owner@example.com".into()),
        caller_ip: None,
    };
    let err = coord
        .accept_screen_offer_impl(
            caller,
            json!({ "session_id": "screen-unauth", "viewer_node_id": "a".repeat(64) }),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::DecisionDenied);
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
}

#[tokio::test]
async fn stop_screen_session_enforces_exact_ownership() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    grant_daemon(&coord, "dmn_owner").await;
    grant_daemon(&coord, "dmn_other").await;
    *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
        daemon: "dmn_owner".into(),
        node: "node-owner".into(),
        session_id: "screen-live".into(),
        viewer_node_id: "a".repeat(64),
        owner_client_device_id: None,
        controller_key_id: None,
        generation: 1,
        pending: false,
    });
    let other = PeerSeatCaller {
        peer: test_peer("dmn_other", "node-other", None),
        caller_login: Some("owner@example.com".into()),
        local_login: Some("owner@example.com".into()),
        caller_ip: None,
    };
    let err = coord
        .stop_screen_session_impl(other, "screen-live".into())
        .await
        .unwrap_err();
    assert_eq!(err.code, Code::DecisionDenied);
    assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");

    *coord.active_hosted_screen.lock().unwrap() = None;
    let owner = PeerSeatCaller {
        peer: test_peer("dmn_owner", "node-owner", None),
        caller_login: Some("owner@example.com".into()),
        local_login: Some("owner@example.com".into()),
        caller_ip: None,
    };
    if coord.agent_hosted_screen_session().await.is_none() {
        let ok = coord
            .stop_screen_session_impl(owner, "screen-live".into())
            .await
            .expect("trailing stop when already inactive must succeed idempotently");
        assert_eq!(ok["kind"], json!("ok"));
    }
}

#[tokio::test]
async fn a_relay_that_owns_the_exact_g2_session_stops_it_without_a_daemon_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let coord = test_coordinator(dir.path());
    let relay = |node: &str| PeerSeatCaller {
        peer: test_peer("dmn_relay", node, None),
        caller_login: Some("owner@example.com".into()),
        local_login: Some("owner@example.com".into()),
        caller_ip: None,
    };
    // No hosted session and no grant: the relay proves nothing and is refused.
    if coord.agent_hosted_screen_session().await.is_none() {
        let err = coord
            .stop_screen_session_impl(relay("node-relay"), "screen-g2".into())
            .await
            .unwrap_err();
        assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
    }
    // A controller's signed request admitted the session the relay carried (G2).
    *coord.active_hosted_screen.lock().unwrap() = Some(HostedScreenLink {
        daemon: "dmn_relay".into(),
        node: "node-relay".into(),
        session_id: "screen-g2".into(),
        viewer_node_id: "a".repeat(64),
        owner_client_device_id: None,
        controller_key_id: Some(format!("p256:{}", "b".repeat(64))),
        generation: 7,
        pending: false,
    });
    // The relay's other node, or another session ID, does not own it.
    let err = coord
        .stop_screen_session_impl(relay("node-other"), "screen-g2".into())
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");
    let err = coord
        .stop_screen_session_impl(relay("node-relay"), "screen-other".into())
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");
    // The exact owner passes authorization; only the (absent) agent can fail the stop now.
    match coord
        .stop_screen_session_impl(relay("node-relay"), "screen-g2".into())
        .await
    {
        Ok(_) => assert!(coord.active_hosted_screen.lock().unwrap().is_none()),
        Err(err) => {
            assert_ne!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
            assert_ne!(err.reason.as_str(), "SW_DEVICE_STOP_FORBIDDEN");
        }
    }
}

#[test]
fn peer_status_row_includes_roles_when_reachable_and_empty_when_offline() {
    let summary = json!({
        "readiness": "ready",
        "os": "linux",
        "form_factor": "desktop",
        "roles": ["input_source", "input_sink", "screen_source", "screen_sink"],
    });
    let online = peer_status_row("dmn_linux", "maybe", "left", Ok(Ok(summary)));
    assert_eq!(
        online["roles"],
        json!(["input_source", "input_sink", "screen_source", "screen_sink"])
    );
    let offline = peer_status_row(
        "dmn_linux",
        "maybe",
        "left",
        Ok(Err(fail(
            Code::AuthorityUnavailable,
            "SW_PEER_OFFLINE",
            "timeout",
        ))),
    );
    assert_eq!(offline["roles"], json!([]));
}

#[tokio::test]
async fn ambiguous_screen_start_retries_only_the_accepted_offer() {
    for (source, fault) in [
        ("synthetic", "lost"),
        ("display", "malformed"),
        ("synthetic", "cancelled"),
        ("display", "ready"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let coord = test_coordinator(dir.path());
        let target = test_peer("dmn_host", "node-host", None);
        let link = ViewedScreenLink {
            daemon: target.daemon.clone(),
            node: target.node.clone(),
            session_id: crate::serve::devices_agent::generate_session_id("screen-"),
            owner_client_device_id: Some("tablet".into()),
            agent_owned: false,
            generation: coord.next_screen_generation(),
        };
        let (mut offer, token) =
            sanitize::build_direct_screen_offer(&sanitize::DirectScreenOfferParams {
                session_id: &link.session_id,
                viewer_node_id: &"a".repeat(64),
                viewer_media_node_id: Some(&"b".repeat(64)),
                viewer_label: "tablet",
                source_mode: source,
                pin_scheme: "spki_der_sha256_v2",
                direction: "viewer_dials_host",
                permissions: "view_only",
                allow_input: false,
                control_candidates: &[],
                media_candidates: &[],
                now_unix_s: 1_800_000_000,
            });
        let expires = offer["expires_at_unix_s"].as_u64().unwrap();
        let mut accepted = None;
        let reply = async {
            assert_eq!(
                coord.seat.store.pending_screen_cleanups().unwrap(),
                std::slice::from_ref(&link)
            );
            let viewer = test_peer("dmn_viewer", "node-viewer", None);
            accepted = Some(sanitize::validate_screen_offer(&mut offer, &viewer, &[]).unwrap());
            match fault {
                "lost" => Err(fail(
                    Code::AuthorityUnavailable,
                    "SW_PEER_OFFLINE",
                    "lost reply",
                )),
                "cancelled" => std::future::pending().await,
                "ready" => Ok(sw_federation::PeerSeatAnswer {
                    answer: json!({
                        "protocol_version": 2, "readiness": "ready", "session_id": link.session_id,
                        "host_node_id": "c".repeat(64), "pin_scheme": "spki_der_sha256_v2",
                        "direction": "viewer_dials_host", "permissions": "view_only",
                        "control_candidates": [{"addr":"192.168.1.5:41000","kind":"direct_lan"}],
                        "media_candidates": [{"addr":"192.168.1.5:41001","kind":"direct_lan"}],
                    }),
                    remote_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9)),
                }),
                _ => Ok(sw_federation::PeerSeatAnswer {
                    answer: json!({"session_id": "screen-unrelated"}),
                    remote_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 1, 9)),
                }),
            }
        };
        let start = coord.finish_remote_view(
            &target,
            link.clone(),
            "viewer_dials_host",
            &token,
            expires,
            reply,
        );
        if fault == "ready" {
            start.await.unwrap();
            assert_eq!(*locked(&coord.active_viewed_screen), Some(link));
            drop(coord);
            assert!(locked(&test_coordinator(dir.path()).pending_screen_cleanups).is_empty());
            continue;
        }
        if fault == "cancelled" {
            tokio::select! {
                biased;
                _ = start => panic!("offer should still be pending"),
                () = std::future::ready(()) => {}
            }
        } else {
            let err = start.await.unwrap_err();
            assert_eq!(
                err.reason.as_str(),
                if fault == "lost" {
                    "SW_PEER_OFFLINE"
                } else {
                    "SW_DEVICE_SEAT_UNAVAILABLE"
                }
            );
        }
        // Federation is offline, so even the compensating stop cannot be delivered.
        assert!(locked(&coord.active_viewed_screen).is_none());
        let accepted = accepted.unwrap();
        {
            let queue = locked(&coord.pending_screen_cleanups);
            assert_eq!(queue.len(), 1);
            let retry = &queue[0];
            assert_eq!(retry.session_id, accepted.session_id);
            assert_eq!(retry.daemon, target.daemon);
            assert_eq!(retry.node, target.node);
            assert_eq!(retry.owner_client_device_id.as_deref(), Some("tablet"));
            assert!(!retry.agent_owned);
        }
        coord.enqueue_cleanup(link);
        drop(coord);
        let coord = test_coordinator(dir.path());
        assert_eq!(
            locked(&coord.pending_screen_cleanups)[0].session_id,
            accepted.session_id
        );
        coord.retry_one_screen_cleanup().await;
        assert_eq!(locked(&coord.pending_screen_cleanups).len(), 1);
    }
}

#[tokio::test]
async fn failed_remote_stop_survives_restart_without_claiming_a_new_view() {
    let dir = tempfile::tempdir().unwrap();
    let coord = test_coordinator(dir.path());
    let peer = "dmn_01JBQ6F1A3C5E7G9J173N5P7R9";
    for _ in 0..2 {
        let error = coord
            .screen_stop_impl(Some(peer.into()), Some("screen-old".into()), None)
            .await
            .unwrap_err();
        assert_eq!(error.reason.as_str(), "SW_DEVICE_SCREEN_STOP_PARTIAL");
    }
    drop(coord);

    let coord = test_coordinator(dir.path());
    let pending = locked(&coord.pending_screen_cleanups).clone();
    assert_eq!(pending.len(), 1);
    let old = &pending[0];
    assert_eq!(
        (old.daemon.as_str(), old.session_id.as_str()),
        (peer, "screen-old")
    );
    let newer = ViewedScreenLink {
        session_id: "screen-new".into(),
        owner_client_device_id: Some("owner".into()),
        ..old.clone()
    };
    *locked(&coord.active_viewed_screen) = Some(newer.clone());
    let error = coord
        .screen_stop_impl(
            Some(peer.into()),
            Some("screen-old".into()),
            Some("owner".into()),
        )
        .await
        .unwrap_err();
    assert_eq!(error.reason.as_str(), "SW_CLIENT_DEVICE_FORBIDDEN");
    coord.retry_one_screen_cleanup().await;
    assert_eq!(coord.seat.store.pending_screen_cleanups().unwrap(), pending);
    coord.acknowledge_screen_cleanup(old);
    assert_eq!(*locked(&coord.active_viewed_screen), Some(newer));
    drop(coord);
    assert!(locked(&test_coordinator(dir.path()).pending_screen_cleanups).is_empty());
}

#[test]
fn offer_has_candidates_skips_empty_and_keeps_non_empty_or_malformed() {
    assert!(!offer_has_candidates(&json!({})));
    assert!(!offer_has_candidates(&json!({
        "control_candidates": [],
        "media_candidates": [],
    })));
    assert!(!offer_has_candidates(&json!({
        "control_candidates": null,
        "media_candidates": [],
    })));
    assert!(offer_has_candidates(&json!({
        "control_candidates": [{ "addr": "100.64.0.2:41000", "kind": "tailscale" }],
        "media_candidates": [],
    })));
    assert!(offer_has_candidates(&json!({
        "control_candidates": [],
        "media_candidates": [{ "addr": "100.64.0.2:41001", "kind": "tailscale" }],
    })));
    assert!(offer_has_candidates(&json!({
        "control_candidates": "malformed",
        "media_candidates": [],
    })));
}
