//! Regression tests for Astra 6.3 findings #2–#4:
//! - #2: Preserving stored SPKI on SPKI-omitted updates and key-only grant behaviour.
//! - #3: Transactional grant upserts never mutating or returning revoked rows.
//! - #4: Atomic `seat_access_requests` dismissal on grant/redeem/revoke and transactional submission.

use std::sync::Arc;

use serde_json::json;
use sw_compute::Clock as _;
use sw_transport::seat_crypto;
use sw_transport::seat_wire::{
    SeatAccessRequestSubmit, SeatAdminOp, SeatCapabilities, SeatPairRequest, SeatRedeemRequest,
    SeatRevokeRequest,
};
use sw_transport::{ClientDevices, DeviceSeats as _};

use super::seat_store::{ACCESS_REQUEST_DEFAULT_TTL_S, AccessRequestOutcome, SeatAccessRequest};
use super::seat_tests::{
    controller, coordinator, device_grant, offer, peer_caller, seat_request, sign,
};

#[tokio::test]
async fn finding2_update_without_spki_preserves_spki_and_new_key_only_grant_works() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (_, spki_a, key_a) = controller(131);
    let (_, spki_b, key_b) = controller(132);

    // (a) Existing SPKI-bearing device grant updated with principal_spki_b64: None preserves SPKI.
    let mut initial = device_grant(&key_a, SeatCapabilities::VIEW_AND_INPUT, "personal");
    initial.principal_spki_b64 = Some(spki_a.clone());
    initial.label = Some("Original iPad".into());
    let first = coord
        .seat_admin_impl(SeatAdminOp::Grant(initial))
        .await
        .expect("initial grant");
    let grant_id = first["grant_id"].as_str().expect("grant_id").to_owned();

    let mut update = device_grant(&key_a, SeatCapabilities::FULL, "personal");
    update.principal_spki_b64 = None;
    update.label = Some("Renamed iPad".into());
    let updated = coord
        .seat_admin_impl(SeatAdminOp::Grant(update))
        .await
        .expect("update without spki");
    assert_eq!(updated["grant_id"], json!(grant_id));
    assert_eq!(updated["grant"]["principal_spki_b64"], json!(spki_a));
    assert_eq!(
        coord.seat.store.spki_for(&key_a).as_deref(),
        Some(spki_a.as_str())
    );

    let known = coord.known_controllers_json();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0]["controller_key_id"], json!(key_a));
    assert_eq!(known[0]["controller_spki_b64"], json!(spki_a));
    assert_eq!(known[0]["label"], json!("Renamed iPad"));

    let req_payload = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_peer".into(),
                timestamp_unix_s: Some(now),
                signature_b64: Some(sign(
                    &controller(131).0,
                    &seat_crypto::seat_access_request_message(
                        &key_a,
                        "dmn_peer",
                        "Renamed iPad",
                        now,
                    ),
                )),
                ..SeatAccessRequestSubmit::default()
            },
            Some(&key_a),
            Some("dmn_peer"),
        )
        .expect("seat_access_request still works with preserved SPKI");
    assert_eq!(req_payload.controller_spki_b64, spki_a);
    assert_eq!(req_payload.label, "Renamed iPad");

    // (b) Brand-new key-only grant (no SPKI) succeeds, authorizes signed requests, and is omitted
    //     from peer known_controllers discovery until SPKI is supplied.
    let key_only = device_grant(&key_b, SeatCapabilities::VIEW_AND_INPUT, "personal");
    let created = coord
        .seat_admin_impl(SeatAdminOp::Grant(key_only))
        .await
        .expect("key-only grant succeeds");
    assert!(created["grant"].get("principal_spki_b64").is_none());
    let own = coord.own_daemon_id_str();
    let relay = peer_caller("dmn_relay", "owner@example.com");
    let signed = seat_request(
        132,
        &own,
        now,
        &"e".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let admitted = coord
        .admit_screen_offer(&relay, &mut offer(Some(&signed), Some("interactive")))
        .expect("key-only grant authorizes signed session request");
    assert_eq!(admitted.controller_key_id.as_deref(), Some(key_b.as_str()));
    assert!(
        !coord
            .known_controllers_json()
            .iter()
            .any(|c| c["controller_key_id"] == json!(key_b)),
        "key-only grant must be omitted from known_controllers"
    );

    // Supplying SPKI later promotes it into known_controllers.
    let mut with_spki = device_grant(&key_b, SeatCapabilities::VIEW_AND_INPUT, "personal");
    with_spki.principal_spki_b64 = Some(spki_b.clone());
    let _ = coord
        .seat_admin_impl(SeatAdminOp::Grant(with_spki))
        .await
        .expect("add spki");
    assert!(coord.known_controllers_json().iter().any(
        |c| c["controller_key_id"] == json!(key_b) && c["controller_spki_b64"] == json!(spki_b)
    ));
}

#[tokio::test]
async fn finding3_revoked_grant_is_never_mutated_and_regrant_creates_fresh_active_row() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let (_, spki, key_id) = controller(141);

    let mut req = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    req.principal_spki_b64 = Some(spki.clone());
    req.label = Some("First Grant".into());
    let first = coord
        .seat_admin_impl(SeatAdminOp::Grant(req))
        .await
        .expect("first grant");
    let id1 = first["grant_id"].as_str().expect("id1").to_owned();

    // Revoke id1, then re-grant via seat_grant: must create a fresh grant_id and keep id1 revoked.
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(id1.clone()),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke id1");

    let mut second_req = device_grant(&key_id, SeatCapabilities::FULL, "personal");
    second_req.principal_spki_b64 = Some(spki);
    second_req.label = Some("Second Grant".into());
    let second = coord
        .seat_admin_impl(SeatAdminOp::Grant(second_req))
        .await
        .expect("re-grant");
    let id2 = second["grant_id"].as_str().expect("id2").to_owned();
    assert_ne!(id1, id2, "re-grant must mint a fresh grant_id");
    assert_eq!(second["grant"]["active"], json!(true));

    // Revoke id2 and call store.upsert directly with a stale struct carrying the revoked id1
    // (simulating a concurrent revoke race): must NEVER overwrite id1 or return active for id1.
    let stale_revoked = coord
        .seat
        .store
        .list()
        .expect("list")
        .into_iter()
        .find(|g| g.grant_id == id1)
        .expect("id1 row");
    assert!(stale_revoked.revoked_at_unix_s.is_some());
    assert_eq!(stale_revoked.label, "First Grant");

    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(id2.clone()),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke id2");

    let mut racing_update = stale_revoked;
    racing_update.revoked_at_unix_s = None;
    racing_update.label = "Racing Update".into();
    let persisted = coord
        .seat
        .store
        .upsert(racing_update)
        .expect("upsert creates fresh row");
    assert_ne!(persisted.grant_id, id1);
    assert_ne!(persisted.grant_id, id2);
    assert!(persisted.revoked_at_unix_s.is_none());
    assert_eq!(persisted.label, "Racing Update");

    let all = coord.seat.store.list().expect("list all");
    let row1 = all.iter().find(|g| g.grant_id == id1).expect("row1");
    assert!(row1.revoked_at_unix_s.is_some(), "id1 must remain revoked");
    assert_eq!(row1.label, "First Grant", "id1 must never be mutated");
    let row2 = all.iter().find(|g| g.grant_id == id2).expect("row2");
    assert!(row2.revoked_at_unix_s.is_some(), "id2 must remain revoked");
}

#[tokio::test]
async fn finding4_access_request_transactional_check_and_atomic_dismissal_on_grant_redeem_revoke() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let store_clock = coord.clock.clone();
    let cd_store = Arc::new(
        sw_federation::ClientDeviceStore::open(
            &dir.path().join("swd.client-devices.db"),
            Arc::new(move || store_clock.now()),
        )
        .expect("client devices"),
    );
    let devices: Arc<dyn ClientDevices> = cd_store;
    let owner: sw_kernel_types::Principal = "me@studio".parse().expect("principal");
    coord.attach(sw_transport::SeatAttachment::ClientDevices(devices, owner));
    let now = clock.now().as_second();

    let (_, spki_g, key_g) = controller(151);
    let (sk_r, spki_r, key_r) = controller(152);
    let make_req = |key_id: &str, spki: &str, label: &str| SeatAccessRequest {
        controller_key_id: key_id.to_owned(),
        controller_spki_b64: spki.to_owned(),
        label: label.to_owned(),
        requested_by_daemon: "dmn_mac".into(),
        requested_by_label: "Mac".into(),
        requested_at_unix_s: now,
        expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
        controller_signed: false,
        verification_code: seat_crypto::controller_short_code(spki).unwrap_or_default(),
    };

    // 1. Transactional record_access_request_if_ungranted: Pending when ungranted.
    let outcome = coord
        .seat
        .store
        .record_access_request_if_ungranted(make_req(&key_g, &spki_g, "Phone G"), now)
        .expect("record pending");
    assert_eq!(
        outcome,
        AccessRequestOutcome::Pending {
            expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
            controller_signed: false,
        }
    );
    assert_eq!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("list")
            .len(),
        1
    );

    // 2. seat_grant atomically dismisses the pending request in the same SQLite transaction.
    let mut grant_g = device_grant(&key_g, SeatCapabilities::VIEW_AND_INPUT, "personal");
    grant_g.principal_spki_b64 = Some(spki_g.clone());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(grant_g))
        .await
        .expect("grant g");
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("empty after grant")
            .is_empty()
    );

    // 3. Subsequent transactional record_access_request_if_ungranted returns AlreadyGranted.
    let already = coord
        .seat
        .store
        .record_access_request_if_ungranted(make_req(&key_g, &spki_g, "Phone G"), now)
        .expect("already granted");
    assert_eq!(already, AccessRequestOutcome::AlreadyGranted);
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("still empty")
            .is_empty()
    );

    // 4. seat_redeem atomically dismisses a pending request for the redeeming controller.
    let pending_r = coord
        .seat
        .store
        .record_access_request_if_ungranted(make_req(&key_r, &spki_r, "iPad R"), now)
        .expect("record r");
    assert!(matches!(pending_r, AccessRequestOutcome::Pending { .. }));
    let paired = coord
        .seat_admin_impl(SeatAdminOp::Pair(SeatPairRequest::default()))
        .await
        .expect("pair");
    let token = paired["token"].as_str().expect("token").to_owned();
    let sig = sign(&sk_r, &seat_crypto::seat_pair_message(&token, &key_r, now));
    coord
        .seat_admin_impl(SeatAdminOp::Redeem(SeatRedeemRequest {
            token,
            controller_key_id: Some(key_r.clone()),
            controller_spki_b64: spki_r.clone(),
            label: "iPad R".into(),
            timestamp_unix_s: now,
            signature_b64: sig,
        }))
        .await
        .expect("redeem");
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("dismissed by redeem")
            .is_empty()
    );

    // 5. seat_revoke atomically dismisses any pending request for the revoked device.
    coord
        .seat
        .store
        .upsert_access_request(make_req(&key_r, &spki_r, "iPad R"), now)
        .expect("re-insert");
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            principal_id: Some(key_r.clone()),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke r");
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("dismissed by revoke")
            .is_empty()
    );
}

#[tokio::test]
async fn finding4_unrelated_seat_grants_and_revokes_preserve_pending_host_access_requests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (_, spki, key_id) = controller(153);

    let make_req = || SeatAccessRequest {
        controller_key_id: key_id.clone(),
        controller_spki_b64: spki.clone(),
        label: "Field Tablet".into(),
        requested_by_daemon: "dmn_mac".into(),
        requested_by_label: "Mac".into(),
        requested_at_unix_s: now,
        expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
        controller_signed: false,
        verification_code: seat_crypto::controller_short_code(&spki).unwrap_or_default(),
    };

    // Pending request is for HOST_SEAT.
    coord
        .seat
        .store
        .record_access_request_if_ungranted(make_req(), now)
        .expect("record pending");
    assert_eq!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("list")
            .len(),
        1
    );

    // 1. Granting an unrelated seat (`machine:dev`) must NOT dismiss the pending host request.
    let mut dev_grant = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    dev_grant.principal_spki_b64 = Some(spki.clone());
    dev_grant.target_seat = Some("machine:dev".into());
    let dev_resp = coord
        .seat_admin_impl(SeatAdminOp::Grant(dev_grant))
        .await
        .expect("machine:dev grant");
    let dev_grant_id = dev_resp["grant_id"].as_str().expect("id").to_owned();
    assert_eq!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("intact after machine:dev grant")
            .len(),
        1
    );

    // 2. Revoking that unrelated `machine:dev` grant must NOT dismiss the pending host request.
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(dev_grant_id),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke machine:dev");
    assert_eq!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("intact after machine:dev revoke")
            .len(),
        1
    );

    // 3. Granting `host` dismisses the pending host request.
    let mut host_grant = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    host_grant.principal_spki_b64 = Some(spki.clone());
    host_grant.target_seat = Some("host".into());
    let host_resp = coord
        .seat_admin_impl(SeatAdminOp::Grant(host_grant))
        .await
        .expect("host grant");
    let host_grant_id = host_resp["grant_id"].as_str().expect("id").to_owned();
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("dismissed by host grant")
            .is_empty()
    );

    // 4. Revoking the `host` grant dismisses a pending host request.
    coord
        .seat
        .store
        .upsert_access_request(make_req(), now)
        .expect("re-insert");
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(host_grant_id),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke host");
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("dismissed by host revoke")
            .is_empty()
    );

    // 5. Granting `*` covers `host` and dismisses a pending host request; revoking `*` does too.
    coord
        .seat
        .store
        .upsert_access_request(make_req(), now)
        .expect("re-insert for wildcard");
    let mut star_grant = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    star_grant.principal_spki_b64 = Some(spki.clone());
    star_grant.target_seat = Some("*".into());
    let star_resp = coord
        .seat_admin_impl(SeatAdminOp::Grant(star_grant))
        .await
        .expect("wildcard grant");
    let star_grant_id = star_resp["grant_id"].as_str().expect("id").to_owned();
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("dismissed by wildcard grant")
            .is_empty()
    );
    coord
        .seat
        .store
        .upsert_access_request(make_req(), now)
        .expect("re-insert for wildcard revoke");
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            grant_id: Some(star_grant_id),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke wildcard");
    assert!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("dismissed by wildcard revoke")
            .is_empty()
    );
}

#[tokio::test]
async fn finding1_unresolved_pending_enrolment_blocks_grant_and_redeem_without_consuming_token() {
    use std::sync::atomic::Ordering;

    use super::seat_enrolment::enrolment_owner_grant;
    use super::seat_model::{self, PrincipalKind};
    use super::seat_tests_enrolment::{attach_faulty_devices, enroll_directly_with_grant};

    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let (store, faulty) = attach_faulty_devices(&coord, dir.path());
    let now = clock.now().as_second();
    let (sk, spki, key_id) = controller(130);
    let orphan_op = "enr_unresolved_orphan";
    let orphan =
        enroll_directly_with_grant(&store, &key_id, &enrolment_owner_grant(orphan_op), "Orphan");
    coord
        .seat
        .store
        .record_pending_enrolment(orphan_op, &key_id, now)
        .expect("record");
    coord
        .seat
        .store
        .set_pending_enrolment_device_id(orphan_op, &orphan.device_id)
        .expect("set id");
    faulty.fail_revoke.store(true, Ordering::SeqCst);

    let mut grant_req = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    grant_req.principal_spki_b64 = Some(spki.clone());
    let grant_err = coord
        .seat_admin_impl(SeatAdminOp::Grant(grant_req))
        .await
        .expect_err("grant refuses");
    assert_eq!(grant_err.reason.as_str(), seat_model::SW_SEAT_STORE);
    assert!(
        coord
            .seat
            .store
            .authorize(PrincipalKind::Device, &key_id, "host", now, false)
            .unwrap()
            .is_none()
    );

    let token = coord
        .seat_admin_impl(SeatAdminOp::Pair(SeatPairRequest::default()))
        .await
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let sig = sign(&sk, &seat_crypto::seat_pair_message(&token, &key_id, now));
    let redeem_req = SeatRedeemRequest {
        token,
        controller_key_id: Some(key_id.clone()),
        controller_spki_b64: spki,
        label: "Phone After Recovery".into(),
        timestamp_unix_s: now,
        signature_b64: sig,
    };
    let redeem_err = coord
        .seat_admin_impl(SeatAdminOp::Redeem(redeem_req.clone()))
        .await
        .expect_err("redeem refuses");
    assert_eq!(redeem_err.reason.as_str(), seat_model::SW_SEAT_STORE);

    // Once revoke recovers, the unconsumed token redeems cleanly and replaces the revoked orphan.
    faulty.fail_revoke.store(false, Ordering::SeqCst);
    clock.advance(jiff::SignedDuration::from_secs(2));
    let redeemed = coord
        .seat_admin_impl(SeatAdminOp::Redeem(redeem_req))
        .await
        .expect("token unconsumed");
    let new_dev_id = redeemed["client_device_id"].as_str().expect("new_dev_id");
    assert_ne!(new_dev_id, orphan.device_id);
    assert!(
        !store
            .lookup_by_id(&orphan.device_id)
            .unwrap()
            .is_some_and(|d| d.is_active()),
        "orphan must no longer be active after reconciliation and replacement"
    );
    assert!(store.lookup_by_id(new_dev_id).unwrap().unwrap().is_active());
}
