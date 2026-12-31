//! Pair-once federated grant-access, multi-host direct failover discovery, and zero-trust
//! seat access request tests (ADR-006).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::Clock as _;
use sw_federation::{PeerSeatAccessRequest, PeerSeatBackend as _};
use sw_kernel_types::{Code, EffectError, EffectFuture, Reason};
use sw_transport::seat_wire::{
    SeatAccessRequestDismiss, SeatAccessRequestSubmit, SeatAdminOp, SeatCapabilities,
    SeatRevokeRequest,
};
use sw_transport::{
    ClientDevices, DeviceSeats as _, EnrollClientDeviceRequest, EnrolledClientDevice,
};

use super::Coordinator;
use super::seat_model::PrincipalKind;
use super::seat_store::{
    ACCESS_REQUEST_DEFAULT_TTL_S, MAX_PENDING_ACCESS_REQUESTS, SW_SEAT_ACCESS_REQUEST_LIMIT,
    SeatAccessRequest,
};
use super::seat_tests::{controller, coordinator, device_grant, peer_caller};

#[derive(Debug)]
struct FlakyClientDevices {
    inner: Arc<sw_federation::ClientDeviceStore>,
    fail_enroll: AtomicBool,
}

impl ClientDevices for FlakyClientDevices {
    fn list(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>> {
        self.inner.list_future()
    }

    fn lookup_by_key(
        &self,
        device_key: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let key = device_key.to_owned();
        Box::pin(async move { self.inner.lookup_by_key(&key) })
    }

    fn lookup_by_id(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<Option<EnrolledClientDevice>, EffectError>> {
        let id = device_id.to_owned();
        Box::pin(async move { self.inner.lookup_by_id(&id) })
    }

    fn enroll(
        &self,
        request: EnrollClientDeviceRequest,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        let fail = self.fail_enroll.load(Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                return Err(EffectError::new(
                    Code::Failed,
                    Reason::new("SW_CLIENT_DEVICE_STORE"),
                    "simulated client device enrolment failure",
                ));
            }
            self.inner.enroll(request)
        })
    }

    fn revoke(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        let id = device_id.to_owned();
        Box::pin(async move { self.inner.revoke(&id) })
    }
}

trait ClientDeviceStoreExt {
    fn list_future(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>>;
}

impl ClientDeviceStoreExt for sw_federation::ClientDeviceStore {
    fn list_future(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>> {
        Box::pin(async move { self.list() })
    }
}

fn attach_flaky_devices(
    coord: &Coordinator,
    dir: &std::path::Path,
) -> (
    Arc<sw_federation::ClientDeviceStore>,
    Arc<FlakyClientDevices>,
) {
    let clock = coord.clock.clone();
    let store = Arc::new(
        sw_federation::ClientDeviceStore::open(
            &dir.join("swd.client-devices.db"),
            Arc::new(move || clock.now()),
        )
        .expect("client devices"),
    );
    let flaky = Arc::new(FlakyClientDevices {
        inner: Arc::clone(&store),
        fail_enroll: AtomicBool::new(false),
    });
    let devices: Arc<dyn ClientDevices> = flaky.clone();
    let owner: sw_kernel_types::Principal = "me@studio".parse().expect("principal");
    coord.attach(sw_transport::SeatAttachment::ClientDevices(devices, owner));
    (store, flaky)
}

#[tokio::test]
async fn seat_grant_enrols_device_rolls_back_on_error_and_preserves_existing_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let (store, flaky) = attach_flaky_devices(&coord, dir.path());

    // 1. New device grant fails enrolment -> cleanly rolled back (no grant left active or created).
    let (_, spki1, key1) = controller(51);
    flaky.fail_enroll.store(true, Ordering::SeqCst);
    let mut req1 = device_grant(&key1, SeatCapabilities::VIEW_AND_INPUT, "personal");
    req1.principal_spki_b64 = Some(spki1.clone());
    let err = coord
        .seat_admin_impl(SeatAdminOp::Grant(req1.clone()))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_CLIENT_DEVICE_STORE");
    assert!(
        coord.seat.store.list().expect("list").is_empty(),
        "failed enrolment must not leave a partial grant"
    );
    assert!(store.lookup_by_key(&key1).expect("lookup").is_none());

    // 2. Enrolment succeeds -> grant is stored, device is enrolled in ClientDevices, response carries client_device_id.
    flaky.fail_enroll.store(false, Ordering::SeqCst);
    let granted = coord
        .seat_admin_impl(SeatAdminOp::Grant(req1))
        .await
        .expect("grant succeeds");
    let grant_id = granted["grant_id"].as_str().expect("grant_id").to_owned();
    let device_id = granted["client_device_id"]
        .as_str()
        .expect("client_device_id")
        .to_owned();
    let enrolled = store
        .lookup_by_key(&key1)
        .expect("lookup")
        .expect("enrolled");
    assert_eq!(enrolled.device_id, device_id);
    assert!(
        enrolled
            .login_or_owner_grant
            .starts_with("owner_grant:seat-grant:enr_"),
        "expected per-operation enrolment grant tag, got {}",
        enrolled.login_or_owner_grant
    );
    assert!(enrolled.is_active());

    // 3. Updating an existing grant while ClientDevices already has the active device reuses it.
    let mut update = device_grant(&key1, SeatCapabilities::FULL, "personal");
    update.principal_spki_b64 = Some(spki1.clone());
    update.label = Some("iPad Pro".into());
    let updated = coord
        .seat_admin_impl(SeatAdminOp::Grant(update))
        .await
        .expect("update succeeds");
    assert_eq!(updated["grant_id"], json!(grant_id));
    assert_eq!(updated["client_device_id"], json!(device_id));
    assert_eq!(updated["grant"]["label"], json!("iPad Pro"));

    // 4. If ClientDevices was revoked and re-enrolment fails during a grant update, the
    //    pre-existing active seat grant is NOT revoked or clobbered.
    let _ = store.revoke(&device_id).expect("revoke client device");
    flaky.fail_enroll.store(true, Ordering::SeqCst);
    let mut bad_update = device_grant(&key1, SeatCapabilities::VIEW_ONLY, "org");
    bad_update.principal_spki_b64 = Some(spki1);
    bad_update.label = Some("Should Not Overwrite".into());
    assert!(
        coord
            .seat_admin_impl(SeatAdminOp::Grant(bad_update))
            .await
            .is_err()
    );
    let still_active = coord
        .seat
        .store
        .authorize(PrincipalKind::Device, &key1, "host", coord.now_s(), false)
        .expect("authorize")
        .expect("pre-existing grant must remain active");
    assert_eq!(still_active.grant_id, grant_id);
    assert_eq!(still_active.label, "iPad Pro");
    assert_eq!(still_active.capabilities, SeatCapabilities::FULL);
}

#[tokio::test]
async fn access_requests_store_lifecycle_cap_expiry_and_auto_dismiss() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();

    // Upsert 32 distinct requests across 4 peers (reaches global cap); refreshing an existing key still succeeds.
    let mut keys = Vec::new();
    for i in 1..=(MAX_PENDING_ACCESS_REQUESTS as u8) {
        let (_, spki, key_id) = controller(100 + i);
        let peer_idx = (i - 1) / 8;
        let row = SeatAccessRequest {
            controller_key_id: key_id.clone(),
            controller_spki_b64: spki.clone(),
            label: format!("Device {i}"),
            requested_by_daemon: format!("dmn_mac_{peer_idx}"),
            requested_by_label: format!("Mac {peer_idx}"),
            requested_at_unix_s: now + i64::from(i),
            expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
            controller_signed: false,
            verification_code: sw_transport::seat_crypto::controller_short_code(&spki)
                .unwrap_or_default(),
        };
        coord
            .seat
            .store
            .upsert_access_request(row, now)
            .expect("within cap");
        keys.push(key_id);
    }

    // Refreshing an existing controller is allowed even at cap.
    let (_, spki_first, _) = controller(101);
    coord
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: keys[0].clone(),
                controller_spki_b64: spki_first.clone(),
                label: "Device 1 Refreshed".into(),
                requested_by_daemon: "dmn_mac_0".into(),
                requested_by_label: "Mac 0".into(),
                requested_at_unix_s: now + 99,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: sw_transport::seat_crypto::controller_short_code(&spki_first)
                    .unwrap_or_default(),
            },
            now,
        )
        .expect("refresh existing succeeds at cap");

    // 33rd distinct controller is refused with SW_SEAT_ACCESS_REQUEST_LIMIT.
    let (_, spki33, key33) = controller(200);
    let err = coord
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: key33.clone(),
                controller_spki_b64: spki33.clone(),
                label: "Device 33".into(),
                requested_by_daemon: "dmn_mac_fresh".into(),
                requested_by_label: "Mac Fresh".into(),
                requested_at_unix_s: now + 100,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: sw_transport::seat_crypto::controller_short_code(&spki33)
                    .unwrap_or_default(),
            },
            now,
        )
        .unwrap_err();
    assert_eq!(err.reason.as_str(), SW_SEAT_ACCESS_REQUEST_LIMIT);

    // Ordered newest first; seat_list includes pending_access_requests.
    let list = coord
        .seat_admin_impl(SeatAdminOp::List)
        .await
        .expect("list");
    let pending = list["pending_access_requests"].as_array().expect("pending");
    assert_eq!(pending.len(), MAX_PENDING_ACCESS_REQUESTS);
    assert_eq!(pending[0]["controller_key_id"], json!(keys[0]));
    assert_eq!(pending[0]["label"], json!("Device 1 Refreshed"));

    // Explicit dismiss removes a row and returns true, second dismiss returns false.
    let dismissed = coord
        .seat_admin_impl(SeatAdminOp::DismissAccessRequest(
            SeatAccessRequestDismiss {
                controller_key_id: keys[1].clone(),
            },
        ))
        .await
        .expect("dismiss");
    assert_eq!(dismissed["dismissed"], json!(true));
    let dismissed_again = coord
        .seat_admin_impl(SeatAdminOp::DismissAccessRequest(
            SeatAccessRequestDismiss {
                controller_key_id: keys[1].clone(),
            },
        ))
        .await
        .expect("dismiss again");
    assert_eq!(dismissed_again["dismissed"], json!(false));

    // seat_grant automatically clears any pending request for that controller.
    let mut grant_req = device_grant(&keys[0], SeatCapabilities::VIEW_AND_INPUT, "personal");
    grant_req.principal_spki_b64 = Some(spki_first);
    coord
        .seat_admin_impl(SeatAdminOp::Grant(grant_req))
        .await
        .expect("grant clears pending");
    assert!(
        !coord
            .seat
            .store
            .list_access_requests(now)
            .expect("list")
            .iter()
            .any(|r| r.controller_key_id == keys[0])
    );

    // seat_revoke also clears any pending request for the revoked device principal.
    let (_, spki_third, key_third) = controller(103);
    let mut grant_third = device_grant(&key_third, SeatCapabilities::VIEW_AND_INPUT, "personal");
    grant_third.principal_spki_b64 = Some(spki_third.clone());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(grant_third))
        .await
        .expect("grant third");
    // Re-insert a pending request (e.g. from a racing call) and verify revoke clears it.
    coord
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: key_third.clone(),
                controller_spki_b64: spki_third.clone(),
                label: "Device 3".into(),
                requested_by_daemon: "dmn_mac".into(),
                requested_by_label: "Mac".into(),
                requested_at_unix_s: now + 101,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: sw_transport::seat_crypto::controller_short_code(&spki_third)
                    .unwrap_or_default(),
            },
            now,
        )
        .expect("re-insert");
    coord
        .seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            principal_id: Some(key_third.clone()),
            ..SeatRevokeRequest::default()
        }))
        .await
        .expect("revoke");
    assert!(
        !coord
            .seat
            .store
            .list_access_requests(now)
            .expect("list")
            .iter()
            .any(|r| r.controller_key_id == key_third)
    );

    // Advancing past the 24h TTL prunes expired rows and allows new inserts.
    clock.advance(SignedDuration::from_hours(25));
    let later = clock.now().as_second();
    assert!(
        coord
            .seat
            .store
            .list_access_requests(later)
            .expect("pruned")
            .is_empty()
    );
    coord
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: key33,
                controller_spki_b64: spki33.clone(),
                label: "Device 33".into(),
                requested_by_daemon: "dmn_mac".into(),
                requested_by_label: "Mac".into(),
                requested_at_unix_s: later,
                expires_at_unix_s: later + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: sw_transport::seat_crypto::controller_short_code(&spki33)
                    .unwrap_or_default(),
            },
            later,
        )
        .expect("fits after expiry prune");
}

#[tokio::test]
async fn receive_access_request_enforces_validation_lockdown_and_zero_trust() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let caller = peer_caller("dmn_mac", "owner@example.com");
    let now = clock.now().as_second();
    let (_, spki, key_id) = controller(61);

    // Bad SPKI / key mismatch rejected.
    let bad = coord
        .receive_access_request(
            caller.clone(),
            PeerSeatAccessRequest {
                controller_key_id: format!("p256:{}", "0".repeat(64)),
                controller_spki_b64: spki.clone(),
                label: "Phone".into(),
                timestamp_unix_s: None,
                signature_b64: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad.reason.as_str(), "SW_INTENT_ARGUMENTS");

    // Valid request records pending and NEVER mints a grant (ADR-006).
    let pending = coord
        .receive_access_request(
            caller.clone(),
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki.clone(),
                label: "Phone".into(),
                timestamp_unix_s: None,
                signature_b64: None,
            },
        )
        .await
        .expect("pending");
    assert_eq!(pending["status"], json!("pending"));
    assert_eq!(pending["controller_key_id"], json!(key_id));
    assert_eq!(pending["controller_signed"], json!(false));
    assert_eq!(
        pending["expires_at_unix_s"],
        json!(now + ACCESS_REQUEST_DEFAULT_TTL_S)
    );
    assert!(
        coord
            .seat
            .store
            .authorize(PrincipalKind::Device, &key_id, "host", now, false)
            .expect("authz")
            .is_none(),
        "receive_access_request must NEVER mint a grant"
    );

    // Lockdown refuses new access requests.
    coord
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: true,
            controller_key_id: None,
        })
        .await
        .expect("engage lockdown");
    let locked_err = coord
        .receive_access_request(
            caller.clone(),
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki.clone(),
                label: "Phone".into(),
                timestamp_unix_s: None,
                signature_b64: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(locked_err.reason.as_str(), "SW_SEAT_LOCKDOWN_ACTIVE");
    coord
        .seat_admin_impl(SeatAdminOp::Lockdown {
            locked: false,
            controller_key_id: None,
        })
        .await
        .expect("clear lockdown");

    // Once granted locally, receive_access_request returns already_granted.
    let mut grant_req = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    grant_req.principal_spki_b64 = Some(spki.clone());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(grant_req))
        .await
        .expect("grant");
    let already = coord
        .receive_access_request(
            caller,
            PeerSeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki,
                label: "Phone".into(),
                timestamp_unix_s: None,
                signature_b64: None,
            },
        )
        .await
        .expect("already granted");
    assert_eq!(already["status"], json!("already_granted"));
    assert_eq!(already["controller_key_id"], json!(key_id));
}

#[tokio::test]
async fn seat_access_request_enforces_caller_identity_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let now = clock.now().as_second();
    let (sk_a, spki_a, key_a) = controller(71);
    let (_, spki_b, key_b) = controller(72);

    // Grant key_a on this host with SPKI.
    let mut grant_a = device_grant(&key_a, SeatCapabilities::VIEW_AND_INPUT, "personal");
    grant_a.principal_spki_b64 = Some(spki_a.clone());
    grant_a.label = Some("iPhone A".into());
    coord
        .seat_admin_impl(SeatAdminOp::Grant(grant_a))
        .await
        .expect("grant a");

    // 1. Remote client key_a must sign for target daemon using its canonical stored label;
    //    its stored SPKI is always used and a spoofed label is refused even if validly signed.
    let spoof_sig = super::seat_tests::sign(
        &sk_a,
        &sw_transport::seat_crypto::seat_access_request_message(
            &key_a,
            "dmn_linux",
            "Spoofed",
            now,
        ),
    );
    let spoof_label = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                controller_key_id: None,
                controller_spki_b64: Some(spki_b.clone()),
                label: Some("Spoofed".into()),
                timestamp_unix_s: Some(now),
                signature_b64: Some(spoof_sig),
            },
            Some(&key_a),
            Some("dmn_linux"),
        )
        .unwrap_err();
    assert_eq!(spoof_label.code, Code::DecisionDenied);
    assert_eq!(spoof_label.reason.as_str(), "SW_CLIENT_DEVICE_FORBIDDEN");

    let sig_a = super::seat_tests::sign(
        &sk_a,
        &sw_transport::seat_crypto::seat_access_request_message(
            &key_a,
            "dmn_linux",
            "iPhone A",
            now,
        ),
    );
    let payload = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                controller_key_id: None,
                controller_spki_b64: Some(spki_b.clone()),
                label: None,
                timestamp_unix_s: Some(now),
                signature_b64: Some(sig_a.clone()),
            },
            Some(&key_a),
            Some("dmn_linux"),
        )
        .expect("own key with canonical stored label resolves");
    assert_eq!(payload.controller_key_id, key_a);
    assert_eq!(payload.controller_spki_b64, spki_a);
    assert_eq!(payload.label, "iPhone A");
    assert_eq!(payload.timestamp_unix_s, Some(now));
    assert_eq!(payload.signature_b64.as_deref(), Some(sig_a.as_str()));

    // 2. Remote client key_a trying to request on behalf of key_b is refused with DecisionDenied.
    let spoof = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                controller_key_id: Some(key_b.clone()),
                ..SeatAccessRequestSubmit::default()
            },
            Some(&key_a),
            Some("dmn_linux"),
        )
        .unwrap_err();
    assert_eq!(spoof.code, Code::DecisionDenied);
    assert_eq!(spoof.reason.as_str(), "SW_CLIENT_DEVICE_FORBIDDEN");

    // 3. Unpaired remote client key_b (no active grant on this host) is refused with SW_SEAT_GRANT_REQUIRED.
    let unpaired = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                ..SeatAccessRequestSubmit::default()
            },
            Some(&key_b),
            Some("dmn_linux"),
        )
        .unwrap_err();
    assert_eq!(unpaired.code, Code::DecisionDenied);
    assert_eq!(unpaired.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");

    // 4. Local socket can request for paired device key_a by key_id alone (resolves stored SPKI & label).
    let local_paired = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                controller_key_id: Some(key_a.clone()),
                ..SeatAccessRequestSubmit::default()
            },
            None,
            Some("dmn_linux"),
        )
        .expect("local socket for paired device");
    assert_eq!(local_paired.controller_key_id, key_a);
    assert_eq!(local_paired.controller_spki_b64, spki_a);
    assert_eq!(local_paired.label, "iPhone A");
    assert!(local_paired.signature_b64.is_none());

    // 5. Local socket with explicit SPKI validates key_id match; mismatch is rejected.
    let local_mismatch = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                controller_key_id: Some(key_a),
                controller_spki_b64: Some(spki_b),
                label: Some("Mismatch".into()),
                ..SeatAccessRequestSubmit::default()
            },
            None,
            Some("dmn_linux"),
        )
        .unwrap_err();
    assert_eq!(local_mismatch.reason.as_str(), "SW_INTENT_ARGUMENTS");

    // 6. Local socket without key_id or SPKI is rejected.
    let local_missing = coord
        .resolve_access_request_payload(
            &SeatAccessRequestSubmit {
                peer: "dmn_linux".into(),
                ..SeatAccessRequestSubmit::default()
            },
            None,
            Some("dmn_linux"),
        )
        .unwrap_err();
    assert_eq!(local_missing.reason.as_str(), "SW_INTENT_ARGUMENTS");
}
