//! Regression tests for S1 (seat-scoped `ClientDevices` revoke/lockdown cleanup),
//! S2 (explicit `mic` and `camera` capability clamping), and S3 (signed federated access
//! requests, verification code, and per-peer pending cap).

use std::collections::BTreeSet;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::Clock as _;
use sw_federation::{ClientDeviceStore, PeerSeatAccessRequest, PeerSeatBackend as _};
use sw_kernel_types::ContextId;
use sw_transport::seat_crypto;
use sw_transport::seat_wire::{
    SeatAccessRequestSubmit, SeatAdminOp, SeatCapabilities, SeatRevokeRequest,
};
use sw_transport::{DeviceSeats as _, EnrollClientDeviceRequest, SeatAttachment};

use super::seat_authz::clamp_offer_capabilities;
use super::seat_store::{
    ACCESS_REQUEST_DEFAULT_TTL_S, MAX_PENDING_ACCESS_REQUESTS_PER_PEER,
    SW_SEAT_ACCESS_REQUEST_LIMIT, SeatAccessRequest,
};
use super::seat_tests::{
    controller, coordinator, device_grant, offer, peer_caller, seat_request, sign,
};

fn attach_client_devices(
    coord: &super::Coordinator,
    dir: &std::path::Path,
) -> Arc<ClientDeviceStore> {
    let clock = coord.clock.clone();
    let store = Arc::new(
        ClientDeviceStore::open(
            &dir.join("swd.client-devices.db"),
            Arc::new(move || clock.now()),
        )
        .expect("client devices"),
    );
    coord.attach(SeatAttachment::ClientDevices(
        store.clone(),
        "owner@example.com".parse().expect("principal"),
    ));
    store
}

#[tokio::test]
async fn s1_seat_revoke_and_lockdown_clean_up_orphaned_seat_client_devices() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let devices = attach_client_devices(&coord, dir.path());

    // Enrol a non-seat API client device (must NEVER be revoked by seat_revoke/seat_lockdown).
    let api_dev = devices
        .enroll(EnrollClientDeviceRequest {
            device_id: None,
            device_key: "tailscale:api-cli".into(),
            principal: Some("owner@example.com".parse().expect("principal")),
            login_or_owner_grant: "owner@example.com".into(),
            allowed_contexts: BTreeSet::from([ContextId::new("default").expect("ctx")]),
            device_label: "CLI".into(),
        })
        .expect("enroll api device");

    // Device A gets two grants (host + machine:dev). Revoking one keeps its ClientDevices active.
    let (_, spki_a, key_a) = controller(201);
    let mut g_host = device_grant(&key_a, SeatCapabilities::VIEW_AND_INPUT, "personal");
    g_host.principal_spki_b64 = Some(spki_a.clone());
    g_host.target_seat = Some("host".into());
    let r_host = coord
        .seat_admin_impl(SeatAdminOp::Grant(g_host))
        .await
        .expect("grant host");
    let host_gid = r_host["grant_id"].as_str().expect("gid").to_owned();

    let mut g_mach = device_grant(&key_a, SeatCapabilities::VIEW_ONLY, "personal");
    g_mach.principal_spki_b64 = Some(spki_a);
    g_mach.target_seat = Some("machine:dev".into());
    let r_mach = coord
        .seat_admin_impl(SeatAdminOp::Grant(g_mach))
        .await
        .expect("grant machine");
    let mach_gid = r_mach["grant_id"].as_str().expect("gid").to_owned();

    assert!(devices.lookup_by_key(&key_a).unwrap().unwrap().is_active());

    // Revoking host grant leaves machine:dev grant active -> ClientDevices remains active.
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(host_gid),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke host grant");
    assert!(
        devices.lookup_by_key(&key_a).unwrap().unwrap().is_active(),
        "must stay active while another active grant remains"
    );

    // Revoking the last active grant revokes the seat-scoped ClientDevices record.
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(mach_gid),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke last grant");
    assert!(
        !devices.lookup_by_key(&key_a).unwrap().unwrap().is_active(),
        "last grant revoked must revoke seat-scoped ClientDevices record"
    );

    // Device B has a standing_unattended grant; lockdown revokes it and its ClientDevices record.
    let (_, spki_b, key_b) = controller(202);
    let mut g_b = device_grant(&key_b, SeatCapabilities::VIEW_AND_INPUT, "personal");
    g_b.principal_spki_b64 = Some(spki_b);
    g_b.presence = Some("standing_unattended".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_b))
        .await
        .expect("grant b");
    assert!(devices.lookup_by_key(&key_b).unwrap().unwrap().is_active());

    coord
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: true,
            controller_key_id: None,
        })
        .await
        .expect("lockdown");
    assert!(!devices.lookup_by_key(&key_b).unwrap().unwrap().is_active());
    assert!(
        devices
            .lookup_by_id(&api_dev.device_id)
            .unwrap()
            .unwrap()
            .is_active(),
        "non-seat API client device must remain active across lockdown"
    );
}

#[tokio::test]
async fn s2_view_only_grant_clamps_mic_and_camera_to_false_on_offers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (_, spki_v, key_v) = controller(211);
    let (_, spki_i, key_i) = controller(212);

    let mut g_view = device_grant(&key_v, SeatCapabilities::VIEW_ONLY, "personal");
    g_view.principal_spki_b64 = Some(spki_v);
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_view))
        .await
        .expect("grant view only");

    let mut g_int = device_grant(&key_i, SeatCapabilities::VIEW_AND_INPUT, "personal");
    g_int.principal_spki_b64 = Some(spki_i);
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_int))
        .await
        .expect("grant interactive");

    let own = coord.own_daemon_id_str();
    let relay = peer_caller("dmn_relay", "owner@example.com");

    // View-only request claiming mic+camera is clamped to false on relayed offer.
    let mut view_offer = offer(
        Some(&seat_request(
            211,
            &own,
            now,
            &"1".repeat(32),
            SeatCapabilities::VIEW_AND_INPUT,
        )),
        None,
    );
    view_offer["allow_mic"] = json!(true);
    view_offer["allow_camera"] = json!(true);
    let admitted = coord
        .admit_screen_offer(&relay, &mut view_offer)
        .expect("view-only admitted");
    assert!(!admitted.effective.mic);
    assert!(!admitted.effective.camera);
    assert_eq!(view_offer["allow_input"], json!(false));
    assert_eq!(view_offer["allow_mic"], json!(false));
    assert_eq!(view_offer["allow_camera"], json!(false));

    // Self-target clamp helper sets explicit false for view-only and true for interactive.
    let mut self_view = json!({ "allow_input": true, "permissions": "interactive" });
    clamp_offer_capabilities(&mut self_view, &SeatCapabilities::VIEW_ONLY);
    assert_eq!(self_view["allow_input"], json!(false));
    assert_eq!(self_view["allow_mic"], json!(false));
    assert_eq!(self_view["allow_camera"], json!(false));

    let mut int_offer = offer(
        Some(&seat_request(
            212,
            &own,
            now,
            &"2".repeat(32),
            SeatCapabilities::VIEW_AND_INPUT,
        )),
        Some("interactive"),
    );
    let admitted_int = coord
        .admit_screen_offer(&relay, &mut int_offer)
        .expect("interactive admitted");
    assert!(admitted_int.effective.mic);
    assert!(admitted_int.effective.camera);
    assert_eq!(int_offer["allow_mic"], json!(true));
    assert_eq!(int_offer["allow_camera"], json!(true));
}

#[tokio::test]
async fn s3_signed_access_request_verification_code_and_per_peer_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (sk, spki, key_id) = controller(221);
    let expected_code = seat_crypto::controller_short_code(&spki).expect("short code");

    let mut g = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    g.principal_spki_b64 = Some(spki.clone());
    g.label = Some("My Phone".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g))
        .await
        .expect("grant");

    // known_controllers includes verification_code.
    let known = coord.known_controllers_json();
    assert_eq!(known[0]["verification_code"], json!(expected_code));

    // Unsigned remote controller submission is rejected.
    let err = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_target".into(),
                ..SeatAccessRequestSubmit::default()
            },
            Some(&key_id),
            Some("dmn_target"),
        )
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_SIGNATURE");

    // Stale remote controller signature is rejected.
    let stale_ts = now - 120;
    let stale_sig = sign(
        &sk,
        &seat_crypto::seat_access_request_message(&key_id, "dmn_target", "My Phone", stale_ts),
    );
    let err = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_target".into(),
                timestamp_unix_s: Some(stale_ts),
                signature_b64: Some(stale_sig),
                ..SeatAccessRequestSubmit::default()
            },
            Some(&key_id),
            Some("dmn_target"),
        )
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_EXPIRED");

    // Valid signature on Host B stores controller_signed = true and verification_code.
    let target_dir = tempfile::tempdir().expect("target dir");
    let (target, _) = coordinator(target_dir.path());
    let target_id = target.own_daemon_id_str();
    let sig = sign(
        &sk,
        &seat_crypto::seat_access_request_message(&key_id, &target_id, "My Phone", now),
    );
    let caller = peer_caller("dmn_relay", "owner@example.com");
    let resp = target
        .receive_access_request(
            caller.clone(),
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki.clone(),
                label: "My Phone".into(),
                timestamp_unix_s: Some(now),
                signature_b64: Some(sig),
            },
        )
        .await
        .expect("signed request accepted");
    assert_eq!(resp["controller_signed"], json!(true));
    assert_eq!(resp["verification_code"], json!(expected_code));

    let list = target.seat.store.list_access_requests(now).expect("list");
    assert!(list[0].controller_signed);
    assert_eq!(list[0].verification_code, expected_code);

    // Invalid signature on Host B is rejected.
    let bad = target
        .receive_access_request(
            caller.clone(),
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki.clone(),
                label: "My Phone".into(),
                timestamp_unix_s: Some(now),
                signature_b64: Some("AAAA".into()),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad.reason.as_str(), "SW_SEAT_REQUEST_SIGNATURE");

    // Per-peer cap (8) stops one peer from filling all 32 slots while another peer still succeeds.
    for i in 1..=(MAX_PENDING_ACCESS_REQUESTS_PER_PEER as u8) {
        let (_, p_spki, p_key) = controller(230 + i);
        target
            .seat
            .store
            .upsert_access_request(
                SeatAccessRequest {
                    controller_key_id: p_key,
                    controller_spki_b64: p_spki.clone(),
                    label: format!("Spam {i}"),
                    requested_by_daemon: "dmn_spammer".into(),
                    requested_by_label: "Spammer".into(),
                    requested_at_unix_s: now + i64::from(i),
                    expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                    controller_signed: false,
                    verification_code: seat_crypto::controller_short_code(&p_spki)
                        .unwrap_or_default(),
                },
                now,
            )
            .expect("within per-peer cap");
    }
    let (_, extra_spki, extra_key) = controller(249);
    let capped = target
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: extra_key.clone(),
                controller_spki_b64: extra_spki.clone(),
                label: "Spam 9".into(),
                requested_by_daemon: "dmn_spammer".into(),
                requested_by_label: "Spammer".into(),
                requested_at_unix_s: now + 99,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: seat_crypto::controller_short_code(&extra_spki)
                    .unwrap_or_default(),
            },
            now,
        )
        .unwrap_err();
    assert_eq!(capped.reason.as_str(), SW_SEAT_ACCESS_REQUEST_LIMIT);

    // Another peer is unaffected and can still submit.
    target
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: extra_key,
                controller_spki_b64: extra_spki.clone(),
                label: "Legit".into(),
                requested_by_daemon: "dmn_other_peer".into(),
                requested_by_label: "Other".into(),
                requested_at_unix_s: now + 100,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: seat_crypto::controller_short_code(&extra_spki)
                    .unwrap_or_default(),
            },
            now,
        )
        .expect("other peer unaffected by spammer's per-peer cap");

    clock.advance(SignedDuration::from_secs(1));
}

#[tokio::test]
async fn s3_unsigned_request_never_overwrites_signed_pending_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (target, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let target_id = target.own_daemon_id_str();
    let (sk, spki, key_id) = controller(251);
    let sig = sign(
        &sk,
        &seat_crypto::seat_access_request_message(&key_id, &target_id, "Verified Phone", now),
    );
    let caller = peer_caller("dmn_relay", "owner@example.com");
    let signed_resp = target
        .receive_access_request(
            caller.clone(),
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki.clone(),
                label: "Verified Phone".into(),
                timestamp_unix_s: Some(now),
                signature_b64: Some(sig),
            },
        )
        .await
        .expect("signed pending");
    assert_eq!(signed_resp["controller_signed"], json!(true));
    let original_exp = signed_resp["expires_at_unix_s"].as_i64().unwrap();

    clock.advance(SignedDuration::from_secs(10));
    let unsigned_resp = target
        .receive_access_request(
            caller,
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki,
                label: "Evil Overwrite".into(),
                timestamp_unix_s: None,
                signature_b64: None,
            },
        )
        .await
        .expect("unsigned returns existing pending");
    assert_eq!(unsigned_resp["controller_signed"], json!(true));
    assert_eq!(unsigned_resp["expires_at_unix_s"], json!(original_exp));

    let list = target.seat.store.list_access_requests(now).expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].label, "Verified Phone");
    assert!(list[0].controller_signed);
    assert_eq!(list[0].expires_at_unix_s, original_exp);
}

#[tokio::test]
async fn upgrade_order_omitted_mic_camera_and_legacy_sqlite_rows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let own = coord.own_daemon_id_str();

    // (a) SeatSessionRequest omitting mic/camera on the wire (upgrade-order compatible with old swd).
    let (sk_i, spki_i, key_i) = controller(161);
    let mut g_int = device_grant(&key_i, SeatCapabilities::VIEW_AND_INPUT, "personal");
    g_int.principal_spki_b64 = Some(spki_i.clone());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_int))
        .await
        .expect("grant interactive");

    let (sk_no_av, spki_no_av, key_no_av) = controller(162);
    let no_av_caps = SeatCapabilities {
        view: true,
        input: true,
        mic: false,
        camera: false,
        ..SeatCapabilities::default()
    };
    let mut g_no_av = device_grant(&key_no_av, no_av_caps, "personal");
    g_no_av.principal_spki_b64 = Some(spki_no_av.clone());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_no_av))
        .await
        .expect("grant interactive no av");

    let (sk_v, spki_v, key_v) = controller(163);
    let mut g_view = device_grant(&key_v, SeatCapabilities::VIEW_ONLY, "personal");
    g_view.principal_spki_b64 = Some(spki_v.clone());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(g_view))
        .await
        .expect("grant view only");

    let omitted_caps = SeatCapabilities {
        view: true,
        input: true,
        mic: false,
        camera: false,
        ..SeatCapabilities::default()
    };
    let omitted_json = serde_json::to_value(omitted_caps).expect("serialize");
    assert!(omitted_json.get("mic").is_none(), "mic=false omitted");
    assert!(omitted_json.get("camera").is_none(), "camera=false omitted");

    let make_req = |sk: &p256::ecdsa::SigningKey, spki: &str, key_id: &str, nonce: &str, caps| {
        let mut req = sw_transport::seat_wire::SeatSessionRequestWire {
            version: 1,
            controller_key_id: key_id.to_owned(),
            controller_spki_b64: spki.to_owned(),
            target_daemon: own.clone(),
            target_seat: "host".into(),
            requested_caps: caps,
            viewer_vo_pin: "a".repeat(64),
            viewer_vi_pin: "b".repeat(64),
            nonce: nonce.to_owned(),
            issued_at_unix_s: now,
            expires_at_unix_s: now + 60,
            signature_b64: String::new(),
        };
        req.signature_b64 = sign(sk, &req.signing_message());
        req
    };

    let relay = peer_caller("dmn_relay", "owner@example.com");
    let mut o_int = offer(
        Some(&make_req(
            &sk_i,
            &spki_i,
            &key_i,
            &"1".repeat(32),
            omitted_caps,
        )),
        Some("interactive"),
    );
    let adm_int = coord.admit_screen_offer(&relay, &mut o_int).expect("admit");
    assert_eq!(o_int["allow_mic"], json!(true));
    assert_eq!(o_int["allow_camera"], json!(true));
    assert!(adm_int.effective.mic && adm_int.effective.camera);

    let mut o_no_av = offer(
        Some(&make_req(
            &sk_no_av,
            &spki_no_av,
            &key_no_av,
            &"2".repeat(32),
            omitted_caps,
        )),
        Some("interactive"),
    );
    let adm_no_av = coord
        .admit_screen_offer(&relay, &mut o_no_av)
        .expect("admit no av");
    assert_eq!(o_no_av["allow_mic"], json!(false));
    assert_eq!(o_no_av["allow_camera"], json!(false));
    assert!(!adm_no_av.effective.mic && !adm_no_av.effective.camera);

    let mut o_view = offer(
        Some(&make_req(
            &sk_v,
            &spki_v,
            &key_v,
            &"3".repeat(32),
            SeatCapabilities::VIEW_ONLY,
        )),
        None,
    );
    let adm_view = coord
        .admit_screen_offer(&relay, &mut o_view)
        .expect("admit view");
    assert_eq!(o_view["allow_mic"], json!(false));
    assert_eq!(o_view["allow_camera"], json!(false));
    assert!(!adm_view.effective.mic && !adm_view.effective.camera);

    // (b) Legacy SQLite rows without mic/camera keys upgrade only when input == true.
    let db_path = dir.path().join("legacy.seat-grants.db");
    let missing_legacy = dir.path().join("missing.json");
    drop(super::seat_store::SeatGrantStore::open(
        &db_path,
        &missing_legacy,
        now,
    ));
    let conn = rusqlite::Connection::open(&db_path).expect("open raw sqlite");
    for (id, caps_raw) in [
        ("sgr_leg_int", r#"{"view":true,"input":true}"#),
        ("sgr_leg_view", r#"{"view":true,"input":false}"#),
        (
            "sgr_exp_deny",
            r#"{"view":true,"input":true,"mic":false,"camera":false}"#,
        ),
    ] {
        conn.execute(
            "INSERT INTO seat_grants VALUES (?1,'device',?2,NULL,?1,'host',?3,'standing_unattended','personal',?4,?4,7776000,NULL,NULL)",
            rusqlite::params![id, format!("p256:{}", "a".repeat(64)), caps_raw, now],
        )
        .expect("insert row");
    }
    drop(conn);

    let reopened = super::seat_store::SeatGrantStore::open(&db_path, &missing_legacy, now);
    let rows = reopened.list().expect("list legacy rows");
    let find = |id: &str| rows.iter().find(|r| r.grant_id == id).unwrap().capabilities;
    assert!(find("sgr_leg_int").mic && find("sgr_leg_int").camera);
    assert!(!find("sgr_leg_view").mic && !find("sgr_leg_view").camera);
    assert!(!find("sgr_exp_deny").mic && !find("sgr_exp_deny").camera);
}
