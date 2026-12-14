//! Wave 6 seat access flows: single-use pairing and redemption, emergency lockdown and
//! revocation teardown, the remote client's own signed request, and Seat v2 `iroh` answers.

use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::Clock as _;
use sw_transport::seat_crypto;
use sw_transport::seat_wire::{
    SeatAdminOp, SeatCapabilities, SeatGrantRequest, SeatPairRequest, SeatRedeemRequest,
    SeatRevokeRequest,
};

use super::Coordinator;
use super::seat_model::PrincipalKind;
use super::seat_tests::{
    controller, coordinator, device_grant, offer, peer_caller, seat_request, sign,
};
use crate::serve::devices_agent::{HostedScreenLink, ViewedScreenLink, locked};
use crate::serve::devices_screen::tests_self::with_test_host;

fn attach_client_devices(
    coord: &Coordinator,
    dir: &std::path::Path,
) -> Arc<sw_federation::ClientDeviceStore> {
    let clock = coord.clock.clone();
    let store = Arc::new(
        sw_federation::ClientDeviceStore::open(
            &dir.join("swd.client-devices.db"),
            Arc::new(move || clock.now()),
        )
        .expect("client devices"),
    );
    let devices: Arc<dyn sw_transport::ClientDevices> = store.clone();
    let owner: sw_kernel::Principal = "me@studio".parse().expect("principal");
    sw_transport::DeviceSeats::attach(
        coord,
        sw_transport::SeatAttachment::ClientDevices(devices, owner),
    );
    store
}

#[tokio::test]
async fn pair_redeems_once_enrols_the_controller_and_lockdown_tears_sessions_down() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let (coord, _agent) = with_test_host(coord, dir.path(), "screen-hosted").await;
    let store = attach_client_devices(&coord, dir.path());
    let now = clock.now().as_second();

    let paired = coord
        .seat_admin_impl(SeatAdminOp::Pair(SeatPairRequest::default()))
        .await
        .expect("pair");
    let token = paired["token"].as_str().expect("token").to_owned();
    assert_eq!(token.len(), 32, "128-bit token");
    assert_eq!(paired["expires_at_unix_s"], json!(now + 600));
    let uri = paired["pair_uri"].as_str().expect("uri");
    assert!(
        uri.starts_with("sw://pair?daemon=") && uri.contains(&format!("token={token}")),
        "{uri}"
    );
    let too_long = SeatPairRequest {
        ttl_s: Some(3601),
        ..SeatPairRequest::default()
    };
    assert!(
        coord
            .seat_admin_impl(SeatAdminOp::Pair(too_long))
            .await
            .is_err()
    );

    let (key, spki, key_id) = controller(11);
    let redeem = |sig: String, ts: i64| SeatRedeemRequest {
        token: token.clone(),
        controller_key_id: Some(key_id.clone()),
        controller_spki_b64: spki.clone(),
        label: "Micheál's iPad".into(),
        timestamp_unix_s: ts,
        signature_b64: sig,
    };
    let good_sig = sign(&key, &seat_crypto::seat_pair_message(&token, &key_id, now));

    // A bad signature or a stale timestamp is refused without burning the token.
    let (other, _, _) = controller(12);
    let forged = sign(
        &other,
        &seat_crypto::seat_pair_message(&token, &key_id, now),
    );
    let err = coord
        .seat_admin_impl(SeatAdminOp::Redeem(redeem(forged, now)))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_SIGNATURE");
    let stale_sig = sign(
        &key,
        &seat_crypto::seat_pair_message(&token, &key_id, now - 61),
    );
    let err = coord
        .seat_admin_impl(SeatAdminOp::Redeem(redeem(stale_sig, now - 61)))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_EXPIRED");
    // A claimed key ID that is not the SPKI's own is refused, also without burning the token.
    let mut mismatched = redeem(good_sig.clone(), now);
    mismatched.controller_key_id = Some(format!("p256:{}", "0".repeat(64)));
    let err = coord
        .seat_admin_impl(SeatAdminOp::Redeem(mismatched))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_SIGNATURE");

    let redeemed = coord
        .seat_admin_impl(SeatAdminOp::Redeem(redeem(good_sig.clone(), now)))
        .await
        .expect("redeem");
    assert_eq!(redeemed["controller_key_id"], json!(key_id));
    let device_id = redeemed["client_device_id"].as_str().expect("device id");
    let enrolled = store
        .lookup_by_key(&key_id)
        .expect("lookup")
        .expect("enrolled");
    assert_eq!(enrolled.device_id, device_id);
    assert!(
        enrolled
            .login_or_owner_grant
            .starts_with("owner_grant:seat-pair:")
    );
    assert_eq!(
        coord.seat.store.spki_for(&key_id).as_deref(),
        Some(spki.as_str())
    );

    // Single use: the same redemption again is refused.
    let err = coord
        .seat_admin_impl(SeatAdminOp::Redeem(redeem(good_sig, now)))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_PAIR_TOKEN");

    // The paired controller is admitted; then a hosted and a viewed session are live.
    let own = coord.own_daemon_id_str();
    let relay = peer_caller("dmn_relay", "x@example.com");
    let req = seat_request(
        11,
        &own,
        now,
        &"9".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    assert!(
        coord
            .admit_screen_offer(&relay, &mut offer(Some(&req), None))
            .is_ok()
    );
    *locked(&coord.active_hosted_screen) = Some(HostedScreenLink {
        daemon: "dmn_relay".into(),
        node: "node-dmn_relay".into(),
        session_id: "screen-hosted".into(),
        viewer_node_id: "a".repeat(64),
        owner_client_device_id: None,
        controller_key_id: Some(key_id.clone()),
        generation: 1,
        pending: false,
        seat: None,
        allow_input: None,
    });
    *locked(&coord.active_viewed_screen) = Some(ViewedScreenLink {
        daemon: "dmn_far".into(),
        node: "node-far".into(),
        session_id: "screen-viewed".into(),
        owner_client_device_id: None,
        agent_owned: false,
        generation: 2,
    });

    // A remote controller may not clear a lockdown, nor engage one without authority.
    let err = coord
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: false,
            controller_key_id: Some(key_id.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
    let (_, _, stranger) = controller(13);
    assert!(
        coord
            .seat_admin_impl(SeatAdminOp::Lockdown {
                locked: true,
                controller_key_id: Some(stranger)
            })
            .await
            .is_err()
    );

    // The paired standing controller engages lockdown: every session ends at once.
    let locked_down = coord
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: true,
            controller_key_id: Some(key_id.clone()),
        })
        .await
        .expect("lockdown");
    assert_eq!(locked_down["locked_down"], json!(true));
    assert_eq!(locked_down["locked"], json!(true));
    assert_eq!(locked_down["sessions_closed"], json!(2));
    assert_eq!(locked_down["leases_revoked"], json!(1));
    assert!(locked(&coord.active_hosted_screen).is_none());
    assert!(locked(&coord.active_viewed_screen).is_none());
    let t = clock.now().as_second();
    let req = seat_request(
        11,
        &own,
        t,
        &"a".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&req), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_LOCKDOWN_ACTIVE");

    // Lockdown survives a restart; only the local socket clears it.
    drop(coord);
    let (reopened, _) = coordinator(dir.path());
    assert!(reopened.seat.store.is_locked_down());
    let list = reopened
        .seat_admin_impl(SeatAdminOp::List)
        .await
        .expect("list");
    assert_eq!(list["locked_down"], json!(true));
    reopened
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: false,
            controller_key_id: None,
        })
        .await
        .expect("local clear");
    assert!(!reopened.seat.store.is_locked_down());
    // The unattended lease the lockdown revoked stays revoked once it is cleared.
    let t = clock.now().as_second();
    let req = seat_request(
        11,
        &reopened.own_daemon_id_str(),
        t,
        &"b".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = reopened
        .admit_screen_offer(&relay, &mut offer(Some(&req), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
}

#[tokio::test]
async fn revoking_a_device_grant_tears_down_its_hosted_session_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let (coord, _agent) = with_test_host(coord, dir.path(), "screen-x").await;
    let (_, spki, key_id) = controller(21);
    let mut req = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    req.principal_spki_b64 = Some(spki);
    let granted = coord
        .seat_admin_impl(SeatAdminOp::Grant(req))
        .await
        .expect("grant");
    assert_eq!(granted["grant"]["principal_kind"], json!("device"));
    let wrong_spki = SeatGrantRequest {
        principal_spki_b64: Some(controller(22).1),
        ..device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal")
    };
    assert!(
        coord
            .seat_admin_impl(SeatAdminOp::Grant(wrong_spki))
            .await
            .is_err()
    );

    *locked(&coord.active_hosted_screen) = Some(HostedScreenLink {
        daemon: "dmn_relay".into(),
        node: "node".into(),
        session_id: "screen-x".into(),
        viewer_node_id: "a".repeat(64),
        owner_client_device_id: None,
        controller_key_id: Some(key_id.clone()),
        generation: 3,
        pending: false,
        seat: None,
        allow_input: None,
    });
    let revoked = coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            principal_id: Some(key_id.clone()),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke");
    assert_eq!(revoked["revoked"][0]["principal_id"], json!(key_id));
    assert!(locked(&coord.active_hosted_screen).is_none());
    let now = coord.now_s();
    assert!(
        coord
            .seat
            .store
            .authorize(PrincipalKind::Device, &key_id, "host", now, false)
            .expect("store")
            .is_none()
    );
}

#[test]
fn relay_descriptor_refuses_public_n0_relays() {
    let d = super::seat_model::relay_descriptor_from(
        Some(
            "https://relay.example.org, https://use1-1.relay.n0.computer,http://plain.example.org,https://euw.relay.iroh.network",
        ),
        Some(" tok "),
        Some("eu-west"),
    );
    assert_eq!(d.urls, vec!["https://relay.example.org".to_owned()]);
    assert_eq!(d.admission_token.as_deref(), Some("tok"));
    assert_eq!(d.region.as_deref(), Some("eu-west"));
}

#[tokio::test]
async fn remote_client_starts_need_their_own_signed_request_and_grant() {
    use sw_transport::ScreenStartParams;
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (_, _, key_id) = controller(41);
    let base = ScreenStartParams {
        peer: "local".into(),
        source_mode: "auto".into(),
        viewer_node_id: Some("a".repeat(64)),
        viewer_media_node_id: Some("b".repeat(64)),
        owner_client_device_id: Some("cdv_phone".into()),
        controller_key_id: Some(key_id.clone()),
        ..ScreenStartParams::default()
    };
    // Unsigned: refused before the agent is called, for self-target and relay alike.
    let err = coord.screen_start_impl(base.clone()).await.unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_REQUIRED");
    let relayed = ScreenStartParams {
        peer: "dmn_far".into(),
        ..base.clone()
    };
    let err = coord.screen_start_impl(relayed).await.unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_REQUIRED");
    // Signed by another key than the device's own.
    let foreign = seat_request(
        42,
        "local",
        now,
        &"b".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .screen_start_impl(ScreenStartParams {
            seat_request: Some(foreign),
            ..base.clone()
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_REQUIRED");
    // Its own signed request, but no grant on this host.
    let own = seat_request(
        41,
        "local",
        now,
        &"c".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .screen_start_impl(ScreenStartParams {
            seat_request: Some(own),
            ..base.clone()
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
    // A viewer iroh block naming n0's public relay is refused as an argument.
    let n0 = sw_transport::seat_wire::IrohMediaEndpointsWire {
        vo_endpoint_id: "1".repeat(64),
        vi_endpoint_id: "2".repeat(64),
        relay_urls: vec!["https://use1-1.relay.n0.computer".into()],
        admission_token: None,
    };
    let err = coord
        .screen_start_impl(ScreenStartParams {
            viewer_iroh: Some(n0),
            ..base
        })
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_INTENT_ARGUMENTS");
}

#[test]
fn seat_v2_iroh_answers_need_no_lan_candidate_and_reach_the_viewer_grant() {
    use crate::serve::devices::sanitize;
    use crate::serve::devices_agent::normalize_screen_source_mode;
    assert_eq!(normalize_screen_source_mode("AUTO").expect("auto"), "auto");

    let peer = peer_caller("dmn_far", "x@example.com").peer;
    let answer = |iroh: Option<Value>| {
        let mut a = json!({
            "protocol_version": 2,
            "session_id": "screen-wan",
            "readiness": "ready",
            "host_node_id": "1".repeat(64),
            "host_media_node_id": "2".repeat(64),
            "direction": "viewer_dials_host",
            "control_candidates": [],
            "media_candidates": [],
        });
        if let Some(i) = iroh {
            a["iroh"] = i;
        }
        a
    };
    let validate = |a: &mut Value| {
        sanitize::validate_screen_answer(a, "screen-wan", "viewer_dials_host", &peer, "far", &[])
    };
    let mut lan_only = answer(None);
    assert_eq!(
        validate(&mut lan_only).unwrap_err().reason.as_str(),
        "SW_DEVICE_SEAT_NO_CANDIDATES"
    );
    let iroh = json!({
        "vo_endpoint_id": "C".repeat(64),
        "vi_endpoint_id": "d".repeat(64),
        "relay_urls": ["https://relay.example.org"],
        "admission_token": "adm-1",
    });
    let mut wan = answer(Some(iroh.clone()));
    validate(&mut wan).expect("an iroh block carries the session off-LAN");
    let grant =
        sanitize::build_viewer_session_grant(&wan, "far", &"e".repeat(32), 9).expect("grant");
    assert_eq!(grant["iroh"]["vo_endpoint_id"], json!("c".repeat(64)));
    assert_eq!(
        grant["iroh"]["relay_urls"],
        json!(["https://relay.example.org"])
    );

    let mut same = answer(Some(
        json!({ "vo_endpoint_id": "d".repeat(64), "vi_endpoint_id": "d".repeat(64) }),
    ));
    assert_eq!(
        validate(&mut same).unwrap_err().reason.as_str(),
        "SW_DEVICE_SEAT_PROTOCOL"
    );
    let mut public = answer(Some(json!({
        "vo_endpoint_id": "c".repeat(64),
        "vi_endpoint_id": "d".repeat(64),
        "relay_urls": ["https://aps1-1.relay.iroh.network"],
    })));
    assert_eq!(
        validate(&mut public).unwrap_err().reason.as_str(),
        "SW_DEVICE_SEAT_PROTOCOL"
    );
}

/// `sw admin seat grant` and `pair` bodies (short field names, CLI enums, `caps_preset`) are
/// served as they are, and the answers carry what the CLI reads.
#[tokio::test]
async fn cli_shaped_grant_pair_and_list_bodies_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let (_, _, key_id) = controller(31);
    let grant: SeatGrantRequest = serde_json::from_value(json!({
        "principal": key_id,
        "kind": "device",
        "seat": "machine:dev",
        "caps_preset": "view",
        "presence": "unattended",
        "context": "org",
    }))
    .expect("CLI grant body");
    let granted = coord
        .seat_admin_impl(SeatAdminOp::Grant(grant))
        .await
        .expect("grant");
    let grant_id = granted["grant_id"].as_str().expect("top-level grant_id");
    assert_eq!(granted["grant"]["grant_id"], json!(grant_id));
    assert_eq!(granted["grant"]["presence"], json!("standing_unattended"));
    assert_eq!(granted["grant"]["target_seat"], json!("machine:dev"));
    assert_eq!(granted["grant"]["context_kind"], json!("org"));
    assert_eq!(granted["grant"]["capabilities"]["input"], json!(false));

    let pair: SeatPairRequest = serde_json::from_value(json!({
        "seat": "host",
        "caps_preset": "full",
        "presence": "ask-authority",
        "context": "personal",
        "ttl_s": 300,
    }))
    .expect("CLI pair body");
    let paired = coord
        .seat_admin_impl(SeatAdminOp::Pair(pair))
        .await
        .expect("pair");
    assert!(
        paired["pair_uri"]
            .as_str()
            .expect("uri")
            .starts_with("sw://pair?")
    );

    let list = coord
        .seat_admin_impl(SeatAdminOp::List)
        .await
        .expect("list");
    assert_eq!(list["locked"], json!(false));
    assert_eq!(list["locked_down"], json!(false));
    let row = &list["grants"][0];
    for key in [
        "grant_id",
        "principal_kind",
        "principal_id",
        "target_seat",
        "capabilities",
        "presence",
        "context_kind",
        "active",
        "lease_expires_at_unix_s",
    ] {
        assert!(row.get(key).is_some(), "{key} missing from {row}");
    }
    assert!(list.get("relay_descriptor").is_some());
}
