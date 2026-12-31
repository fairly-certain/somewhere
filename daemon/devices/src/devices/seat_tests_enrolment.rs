//! Regression tests for Astra 6.3 finding #1 (1a + 1b):
//! Per-operation `op_id`-keyed durable pending `ClientDevices` enrolments, compensation revoke
//! on grant-write failure, error preservation on compensation revoke failure, unconditional
//! startup reconciliation of uncommitted enrolments (even when older seat grants exist),
//! tag-matched `device_id == None` recovery, and `seat_redeem` serialization with `enrolment_lock`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sw_compute::Clock as _;
use sw_kernel_types::{Code, EffectError, EffectFuture, Reason};
use sw_transport::seat_crypto;
use sw_transport::seat_wire::{SeatAdminOp, SeatCapabilities, SeatPairRequest, SeatRedeemRequest};
use sw_transport::{
    ClientDevices, DeviceSeats as _, EnrollClientDeviceRequest, EnrolledClientDevice,
};

use super::Coordinator;
use super::seat_enrolment::enrolment_owner_grant;
use super::seat_store::{ACCESS_REQUEST_DEFAULT_TTL_S, SeatAccessRequest};
use super::seat_tests::{controller, coordinator, device_grant, sign};

#[derive(Debug)]
pub(super) struct FaultyClientDevices {
    inner: Arc<sw_federation::ClientDeviceStore>,
    pub(super) fail_revoke: AtomicBool,
    enroll_delay_ms: AtomicUsize,
}

impl ClientDevices for FaultyClientDevices {
    fn list(&self) -> EffectFuture<'_, Result<Vec<EnrolledClientDevice>, EffectError>> {
        Box::pin(async move { self.inner.list() })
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
        let delay = self.enroll_delay_ms.load(Ordering::SeqCst);
        Box::pin(async move {
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
            }
            self.inner.enroll(request)
        })
    }

    fn revoke(
        &self,
        device_id: &str,
    ) -> EffectFuture<'_, Result<EnrolledClientDevice, EffectError>> {
        let id = device_id.to_owned();
        let fail = self.fail_revoke.load(Ordering::SeqCst);
        Box::pin(async move {
            if fail {
                return Err(EffectError::new(
                    Code::Failed,
                    Reason::new("SW_CLIENT_DEVICE_STORE"),
                    "simulated revoke failure",
                ));
            }
            self.inner.revoke(&id)
        })
    }
}

pub(super) fn attach_faulty_devices(
    coord: &Coordinator,
    dir: &std::path::Path,
) -> (
    Arc<sw_federation::ClientDeviceStore>,
    Arc<FaultyClientDevices>,
) {
    let clock = coord.clock.clone();
    let store = Arc::new(
        sw_federation::ClientDeviceStore::open(
            &dir.join("swd.client-devices.db"),
            Arc::new(move || clock.now()),
        )
        .expect("client devices"),
    );
    let faulty = Arc::new(FaultyClientDevices {
        inner: Arc::clone(&store),
        fail_revoke: AtomicBool::new(false),
        enroll_delay_ms: AtomicUsize::new(0),
    });
    let devices: Arc<dyn ClientDevices> = faulty.clone();
    let owner: sw_kernel_types::Principal = "me@studio".parse().expect("principal");
    coord.attach(sw_transport::SeatAttachment::ClientDevices(devices, owner));
    (store, faulty)
}

fn install_grant_insert_abort_trigger(dir: &std::path::Path) {
    let db = rusqlite::Connection::open(dir.join("swd.seat-grants.db")).expect("open db");
    db.execute_batch(
        "CREATE TRIGGER fail_seat_grant_insert
         BEFORE INSERT ON seat_grants
         BEGIN
             SELECT RAISE(ABORT, 'simulated grant write failure');
         END;",
    )
    .expect("create trigger");
}

fn drop_grant_insert_abort_trigger(dir: &std::path::Path) {
    let db = rusqlite::Connection::open(dir.join("swd.seat-grants.db")).expect("open db");
    db.execute_batch("DROP TRIGGER IF EXISTS fail_seat_grant_insert;")
        .expect("drop trigger");
}

pub(super) fn enroll_directly_with_grant(
    store: &sw_federation::ClientDeviceStore,
    device_key: &str,
    login_or_owner_grant: &str,
    label: &str,
) -> EnrolledClientDevice {
    let contexts =
        std::collections::BTreeSet::from([sw_kernel_types::ContextId::new("default").unwrap()]);
    store
        .enroll(EnrollClientDeviceRequest {
            device_id: None,
            device_key: device_key.to_owned(),
            principal: Some("me@studio".parse().expect("principal")),
            login_or_owner_grant: login_or_owner_grant.to_owned(),
            allowed_contexts: contexts,
            device_label: label.to_owned(),
        })
        .expect("direct enroll")
}

#[tokio::test]
async fn finding1_grant_write_failure_revokes_enrolled_device_and_clears_pending_marker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let (store, _faulty) = attach_faulty_devices(&coord, dir.path());
    let now = clock.now().as_second();
    let (_, spki, key_id) = controller(121);

    // Seed a pending access request too, verifying rollback keeps it intact on failed grant write.
    coord
        .seat
        .store
        .upsert_access_request(
            SeatAccessRequest {
                controller_key_id: key_id.clone(),
                controller_spki_b64: spki.clone(),
                label: "Tablet".into(),
                requested_by_daemon: "dmn_peer".into(),
                requested_by_label: "Peer".into(),
                requested_at_unix_s: now,
                expires_at_unix_s: now + ACCESS_REQUEST_DEFAULT_TTL_S,
                controller_signed: false,
                verification_code: sw_transport::seat_crypto::controller_short_code(&spki)
                    .unwrap_or_default(),
            },
            now,
        )
        .expect("seed pending request");

    install_grant_insert_abort_trigger(dir.path());
    let mut req = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    req.principal_spki_b64 = Some(spki);
    let err = coord
        .seat_admin_impl(SeatAdminOp::Grant(req))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_STORE");
    assert!(
        err.message.contains("simulated grant write failure"),
        "{}",
        err.message
    );

    // Compensation revoked the newly enrolled client device and cleared the pending marker.
    let device = store
        .lookup_by_key(&key_id)
        .expect("lookup")
        .expect("device row");
    assert!(!device.is_active(), "orphaned device must be revoked");
    assert!(
        coord
            .seat
            .store
            .list_pending_enrolments()
            .expect("pending enrolments")
            .is_empty(),
        "pending marker must be cleared after successful compensation revoke"
    );
    assert!(coord.seat.store.list().expect("grants").is_empty());
    assert_eq!(
        coord
            .seat
            .store
            .list_access_requests(now)
            .expect("requests")
            .len(),
        1
    );
}

#[tokio::test]
async fn finding1_compensation_revoke_failure_keeps_pending_marker_and_preserves_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let (store, faulty) = attach_faulty_devices(&coord, dir.path());
    let (_, spki, key_id) = controller(122);

    install_grant_insert_abort_trigger(dir.path());
    faulty.fail_revoke.store(true, Ordering::SeqCst);

    let mut req = device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal");
    req.principal_spki_b64 = Some(spki);
    let err = coord
        .seat_admin_impl(SeatAdminOp::Grant(req))
        .await
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_STORE");
    assert!(
        err.message.contains("simulated grant write failure"),
        "must preserve grant error: {}",
        err.message
    );
    assert!(
        err.message.contains("simulated revoke failure"),
        "must preserve compensation revoke error: {}",
        err.message
    );

    let enrolled = store
        .lookup_by_key(&key_id)
        .expect("lookup")
        .expect("enrolled");
    assert!(
        enrolled.is_active(),
        "revoke failed so device is still active"
    );
    let pending = coord
        .seat
        .store
        .list_pending_enrolments()
        .expect("pending enrolments");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].device_key, key_id);
    assert_eq!(
        pending[0].device_id.as_deref(),
        Some(enrolled.device_id.as_str())
    );

    // Once revocation recovers, reconciliation finishes cleanup and clears the marker.
    drop_grant_insert_abort_trigger(dir.path());
    faulty.fail_revoke.store(false, Ordering::SeqCst);
    coord
        .reconcile_pending_enrolments()
        .await
        .expect("reconcile succeeds");
    assert!(
        !store
            .lookup_by_id(&enrolled.device_id)
            .expect("lookup")
            .expect("row")
            .is_active()
    );
    assert!(
        coord
            .seat
            .store
            .list_pending_enrolments()
            .expect("pending")
            .is_empty()
    );
}

#[tokio::test]
async fn finding1a_reconciliation_revokes_uncommitted_reenrolment_even_with_active_older_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let (store, _) = attach_faulty_devices(&coord, dir.path());
    let now = clock.now().as_second();

    let (_, spki_reenroll, key_reenroll) = controller(123);
    let (_, _, key_no_id_match) = controller(124);
    let (_, spki_unrelated, key_unrelated) = controller(125);
    let (_, _, key_auto_startup) = controller(126);

    // 1. Device had an active seat grant + ClientDevice, then was revoked in ClientDevices while
    //    its older seat grant remained active, then re-enrolled and crashed before grant commit:
    //    startup reconciliation MUST revoke the uncommitted re-enrolled device_id!
    let mut initial_req = device_grant(&key_reenroll, SeatCapabilities::VIEW_AND_INPUT, "personal");
    initial_req.principal_spki_b64 = Some(spki_reenroll);
    let initial_resp = coord
        .seat_admin_impl(SeatAdminOp::Grant(initial_req))
        .await
        .expect("initial grant");
    let initial_dev_id = initial_resp["client_device_id"]
        .as_str()
        .expect("initial_dev_id")
        .to_owned();
    store
        .revoke(&initial_dev_id)
        .expect("revoke in client devices");

    // Advance clock so the re-enrolled device gets a distinct device_id.
    clock.advance(jiff::SignedDuration::from_secs(5));
    let op_reenroll = "enr_crashed_reenroll";
    let reenrolled = enroll_directly_with_grant(
        &store,
        &key_reenroll,
        &enrolment_owner_grant(op_reenroll),
        "Crashed Re-enrolment",
    );
    assert_ne!(reenrolled.device_id, initial_dev_id);
    coord
        .seat
        .store
        .record_pending_enrolment(op_reenroll, &key_reenroll, now + 5)
        .expect("record reenroll");
    coord
        .seat
        .store
        .set_pending_enrolment_device_id(op_reenroll, &reenrolled.device_id)
        .expect("set reenroll id");

    // 2. Crash after devices.enroll before device_id was stored (device_id == None) with matching
    //    op_id grant tag -> reconciliation finds and revokes it.
    let op_no_id = "enr_crash_before_id";
    let dev_no_id = enroll_directly_with_grant(
        &store,
        &key_no_id_match,
        &enrolment_owner_grant(op_no_id),
        "Crash No ID",
    );
    coord
        .seat
        .store
        .record_pending_enrolment(op_no_id, &key_no_id_match, now)
        .expect("record no id");

    // 3. Pending row with device_id == None for a key that already has an active device from an
    //    UNRELATED earlier op -> reconciliation must NOT revoke the unrelated device.
    let mut unrelated_req =
        device_grant(&key_unrelated, SeatCapabilities::VIEW_AND_INPUT, "personal");
    unrelated_req.principal_spki_b64 = Some(spki_unrelated);
    let unrelated_resp = coord
        .seat_admin_impl(SeatAdminOp::Grant(unrelated_req))
        .await
        .expect("unrelated grant");
    let unrelated_dev_id = unrelated_resp["client_device_id"]
        .as_str()
        .expect("unrelated_dev_id")
        .to_owned();
    coord
        .seat
        .store
        .record_pending_enrolment("enr_other_aborted_op", &key_unrelated, now)
        .expect("record unrelated op");

    coord
        .reconcile_pending_enrolments()
        .await
        .expect("reconcile");
    assert!(
        !store
            .lookup_by_id(&reenrolled.device_id)
            .expect("reenrolled")
            .expect("row")
            .is_active(),
        "uncommitted re-enrolment must be revoked even when an older seat grant is active"
    );
    assert!(
        !store
            .lookup_by_id(&dev_no_id.device_id)
            .expect("no id")
            .expect("row")
            .is_active(),
        "device_id == None crash with matching op_id tag must be revoked"
    );
    assert!(
        store
            .lookup_by_id(&unrelated_dev_id)
            .expect("unrelated")
            .expect("row")
            .is_active(),
        "unrelated earlier device must remain active"
    );
    assert!(
        coord
            .seat
            .store
            .list_pending_enrolments()
            .expect("empty")
            .is_empty()
    );

    // 4. Verify startup attachment automatically spawns reconciliation on a fresh Coordinator.
    let op_startup = "enr_startup_leftover";
    let dev4 = enroll_directly_with_grant(
        &store,
        &key_auto_startup,
        &enrolment_owner_grant(op_startup),
        "Startup Leftover",
    );
    coord
        .seat
        .store
        .record_pending_enrolment(op_startup, &key_auto_startup, now)
        .expect("record 4");
    coord
        .seat
        .store
        .set_pending_enrolment_device_id(op_startup, &dev4.device_id)
        .expect("set id 4");
    drop(coord);

    let (reopened, _) = coordinator(dir.path());
    let devices: Arc<dyn ClientDevices> = store.clone();
    let owner: sw_kernel_types::Principal = "me@studio".parse().expect("principal");
    reopened.attach(sw_transport::SeatAttachment::ClientDevices(devices, owner));
    let mut tasks = std::mem::take(&mut *crate::devices_agent::locked(
        &reopened.seat.enrolment_reconciles,
    ));
    assert_eq!(tasks.len(), 1, "attach must spawn startup reconciliation");
    while let Some(res) = tasks.join_next().await {
        res.expect("startup reconciliation task");
    }
    assert!(
        !store
            .lookup_by_id(&dev4.device_id)
            .expect("d4")
            .expect("row")
            .is_active()
    );
    assert!(
        reopened
            .seat
            .store
            .list_pending_enrolments()
            .expect("empty")
            .is_empty()
    );
}

#[tokio::test]
async fn finding1b_seat_redeem_serializes_with_seat_grant_and_preserves_other_pending_markers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let (store, faulty) = attach_faulty_devices(&coord, dir.path());
    let now = clock.now().as_second();

    let (sk_pair, spki_pair, key_pair) = controller(127);
    let (_, _, key_grant) = controller(128);

    // 1. A surviving pending marker from another op must NOT be deleted by seat_redeem,
    //    and a stale device_id == None marker for the redeeming key must NOT revoke the
    //    newly redeemed device when reconciliation later runs.
    let paired1 = coord
        .seat_admin_impl(SeatAdminOp::Pair(SeatPairRequest::default()))
        .await
        .expect("pair 1");
    let token1 = paired1["token"].as_str().expect("token1").to_owned();
    let sig1 = sign(
        &sk_pair,
        &seat_crypto::seat_pair_message(&token1, &key_pair, now),
    );

    // Seed an unrelated pending marker with device_id = Some(...) and a stale device_id = None
    // marker for key_pair before calling seat_redeem directly via redeem_pair_token + enroll.
    let other_dev = enroll_directly_with_grant(
        &store,
        &key_grant,
        &enrolment_owner_grant("enr_unrelated_pending"),
        "Unrelated Pending",
    );
    coord
        .seat
        .store
        .record_pending_enrolment("enr_unrelated_pending", &key_grant, now)
        .expect("record unrelated");
    coord
        .seat
        .store
        .set_pending_enrolment_device_id("enr_unrelated_pending", &other_dev.device_id)
        .expect("set unrelated id");
    coord
        .seat
        .store
        .record_pending_enrolment("enr_stale_for_pair_key", &key_pair, now)
        .expect("record stale for pair key");

    // Simulate seat_redeem running directly while those pending markers exist (bypassing
    // seat_admin_impl's pre-reconcile hook to verify seat_redeem itself never deletes markers).
    let redeem_resp = coord
        .seat_redeem_for_test(SeatRedeemRequest {
            token: token1,
            controller_key_id: Some(key_pair.clone()),
            controller_spki_b64: spki_pair.clone(),
            label: "Paired Phone".into(),
            timestamp_unix_s: now,
            signature_b64: sig1,
        })
        .await
        .expect("seat_redeem");
    let redeemed_dev_id = redeem_resp["client_device_id"]
        .as_str()
        .expect("redeemed_dev_id")
        .to_owned();
    let surviving_ops: Vec<String> = coord
        .seat
        .store
        .list_pending_enrolments()
        .expect("pending")
        .into_iter()
        .map(|p| p.op_id)
        .collect();
    assert!(
        surviving_ops.contains(&"enr_unrelated_pending".to_owned()),
        "seat_redeem must never delete another key's pending marker"
    );
    assert!(
        !surviving_ops.contains(&"enr_stale_for_pair_key".to_owned()),
        "seat_redeem must reconcile stale pending markers for its own key before redeeming"
    );

    // Now reconcile: revokes other_dev, cleans up both markers, and leaves redeemed_dev_id active!
    coord
        .reconcile_pending_enrolments()
        .await
        .expect("reconcile after redeem");
    assert!(
        !store
            .lookup_by_id(&other_dev.device_id)
            .expect("other_dev")
            .expect("row")
            .is_active(),
        "unrelated pending op's device must be revoked by reconciliation"
    );
    assert!(
        store
            .lookup_by_id(&redeemed_dev_id)
            .expect("redeemed_dev")
            .expect("row")
            .is_active(),
        "redeemed device must remain active after reconciliation"
    );
    assert!(
        coord
            .seat
            .store
            .list_pending_enrolments()
            .expect("empty")
            .is_empty()
    );

    // 2. Concurrent seat_grant and seat_redeem for the SAME controller key are serialized by
    //    enrolment_lock so neither fails with a duplicate active enrolment error.
    let (sk_race, spki_race, key_race) = controller(129);
    let paired2 = coord
        .seat_admin_impl(SeatAdminOp::Pair(SeatPairRequest::default()))
        .await
        .expect("pair 2");
    let token2 = paired2["token"].as_str().expect("token2").to_owned();
    let sig2 = sign(
        &sk_race,
        &seat_crypto::seat_pair_message(&token2, &key_race, now),
    );

    faulty.enroll_delay_ms.store(25, Ordering::SeqCst);
    let mut race_grant = device_grant(&key_race, SeatCapabilities::VIEW_AND_INPUT, "personal");
    race_grant.principal_spki_b64 = Some(spki_race.clone());
    race_grant.target_seat = Some("machine:dev".into());

    let race_redeem = SeatRedeemRequest {
        token: token2,
        controller_key_id: Some(key_race.clone()),
        controller_spki_b64: spki_race,
        label: "Racing Tablet".into(),
        timestamp_unix_s: now,
        signature_b64: sig2,
    };

    let (grant_res, redeem_res) = tokio::join!(
        coord.seat_admin_impl(SeatAdminOp::Grant(race_grant)),
        coord.seat_admin_impl(SeatAdminOp::Redeem(race_redeem)),
    );
    let grant_out = grant_res.expect("concurrent grant succeeds");
    let redeem_out = redeem_res.expect("concurrent redeem succeeds");
    assert_eq!(
        grant_out["client_device_id"], redeem_out["client_device_id"],
        "serialized grant and redeem must share the enrolled client device"
    );
    assert!(
        store
            .lookup_by_key(&key_race)
            .expect("lookup race")
            .expect("row")
            .is_active()
    );
    assert!(
        coord
            .seat
            .store
            .list_pending_enrolments()
            .expect("no leaked markers")
            .is_empty()
    );
}
