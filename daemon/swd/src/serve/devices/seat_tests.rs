//! Wave 6 zero-trust seat access: G1 (no implicit same-login access), G2 (target-verified
//! signed controller requests through a relay), sliding leases, single-use pairing,
//! emergency lockdown, and Seat v2 `iroh` signaling.

use std::sync::Arc;

use base64::Engine as _;
use jiff::SignedDuration;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use serde_json::{Value, json};
use sw_compute::{Clock as _, ManualClock};
use sw_federation::{Federation, Listener, Peer, PeerSeatCaller};
use sw_transport::seat_crypto;
use sw_transport::seat_wire::{
    SeatAdminOp, SeatCapabilities, SeatGrantRequest, SeatRevokeRequest, SeatSessionRequestWire,
};

use super::Coordinator;

pub(crate) const T0: &str = "2026-11-20T12:00:00Z";

/// A coordinator over `home` on a manual clock the test moves.
pub(crate) fn coordinator(home: &std::path::Path) -> (Coordinator, Arc<ManualClock>) {
    let composer = sw_core::Composer::new();
    let fed = Arc::new(Federation::new(
        composer.daemon(),
        None,
        Listener::off(),
        None,
        Vec::new(),
    ));
    let clock = Arc::new(ManualClock::new(T0.parse().expect("ts")));
    (Coordinator::new(fed, home, clock.clone()), clock)
}

/// A deterministic hardware controller: its key, SPKI Base64 and `p256:` key ID.
pub(crate) fn controller(seed: u8) -> (SigningKey, String, String) {
    let key = SigningKey::from_slice(&[seed; 32]).expect("scalar");
    let der = key.verifying_key().to_public_key_der().expect("spki");
    let spki = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
    (key, spki, seat_crypto::key_id_of_spki(der.as_bytes()))
}

pub(crate) fn sign(key: &SigningKey, message: &str) -> String {
    let sig: Signature = key.sign(message.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes())
}

/// A signed request from controller `seed` for `target` with pins `a…`/`b…`.
pub(crate) fn seat_request(
    seed: u8,
    target: &str,
    now: i64,
    nonce: &str,
    caps: SeatCapabilities,
) -> SeatSessionRequestWire {
    let (key, spki, key_id) = controller(seed);
    let mut req = SeatSessionRequestWire {
        version: 1,
        controller_key_id: key_id,
        controller_spki_b64: spki,
        target_daemon: target.into(),
        target_seat: "host".into(),
        requested_caps: caps,
        viewer_vo_pin: "a".repeat(64),
        viewer_vi_pin: "b".repeat(64),
        nonce: nonce.into(),
        issued_at_unix_s: now,
        expires_at_unix_s: now + 60,
        signature_b64: String::new(),
    };
    req.signature_b64 = sign(&key, &req.signing_message());
    req
}

pub(crate) fn peer_caller(daemon: &str, login: &str) -> PeerSeatCaller {
    let peer: Peer = serde_json::from_value(json!({
        "daemon": daemon, "epoch": 1, "node": format!("node-{daemon}"), "display_name": daemon,
        "address": null, "roles": ["authority"], "this": false,
        "enrolled_at": "2026-01-01T00:00:00Z"
    }))
    .expect("peer");
    PeerSeatCaller {
        peer,
        caller_login: Some(login.into()),
        local_login: Some(login.into()),
        caller_ip: None,
    }
}

pub(crate) fn offer(
    seat_request: Option<&SeatSessionRequestWire>,
    permissions: Option<&str>,
) -> Value {
    let mut offer = json!({
        "protocol_version": 2,
        "session_id": "screen-relay",
        "viewer_node_id": "a".repeat(64),
        "viewer_media_node_id": "b".repeat(64),
        "direction": "viewer_dials_host",
        "allow_input": true,
        "session_binding_token": "f".repeat(32),
        "expires_at_unix_s": 1_800_000_000u64,
        "control_candidates": [],
        "media_candidates": [],
    });
    if let Some(r) = seat_request {
        offer["seat_request"] = serde_json::to_value(r).expect("wire");
    }
    if let Some(p) = permissions {
        offer["permissions"] = json!(p);
    }
    offer
}

pub(crate) fn grant(coord: &Coordinator, req: SeatGrantRequest) -> Value {
    futures_block(coord.seat_admin_impl(SeatAdminOp::Grant(req))).expect("grant")
}

fn futures_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(f)
}

pub(crate) fn device_grant(
    key_id: &str,
    caps: SeatCapabilities,
    context: &str,
) -> SeatGrantRequest {
    SeatGrantRequest {
        principal_kind: "device".into(),
        principal_id: key_id.into(),
        label: Some("iPad".into()),
        capabilities: Some(caps),
        context_kind: Some(context.into()),
        ..SeatGrantRequest::default()
    }
}

#[test]
fn g1_same_login_peer_is_refused_without_an_explicit_daemon_grant() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, _) = coordinator(dir.path());
    let same_login = peer_caller("dmn_laptop", "owner@example.com");

    assert!(!coord.is_authorized_caller(&same_login));
    let err = coord
        .admit_screen_offer(&same_login, &mut offer(None, None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
    assert!(
        err.message.contains("sw admin seat grant"),
        "{}",
        err.message
    );
    let kvm = coord.admit_kvm_offer(&same_login).unwrap_err();
    assert_eq!(kvm.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");

    // A view-only daemon grant admits a screen but never the KVM input path.
    let view_only = SeatCapabilities {
        view: true,
        ..SeatCapabilities::default()
    };
    grant(
        &coord,
        SeatGrantRequest {
            principal_kind: "daemon".into(),
            principal_id: "dmn_laptop".into(),
            capabilities: Some(view_only),
            ..SeatGrantRequest::default()
        },
    );
    assert!(coord.is_authorized_caller(&same_login));
    let mut implicit = offer(None, None);
    let admitted = coord
        .admit_screen_offer(&same_login, &mut implicit)
        .expect("admitted");
    assert!(!admitted.effective.input);
    assert_eq!(
        implicit["allow_input"],
        json!(false),
        "clamped to view-only"
    );
    assert_eq!(implicit["permissions"], json!("view_only"));
    let explicit = coord.admit_screen_offer(&same_login, &mut offer(None, Some("interactive")));
    assert_eq!(
        explicit.unwrap_err().reason.as_str(),
        "SW_SEAT_CAPABILITY_DENIED"
    );
    let kvm = coord.admit_kvm_offer(&same_login).unwrap_err();
    assert_eq!(kvm.reason.as_str(), "SW_SEAT_CAPABILITY_DENIED");
}

#[test]
fn legacy_device_grants_json_is_imported_once_as_daemon_grants() {
    let dir = tempfile::tempdir().expect("tempdir");
    sw_store::durable::replace(&dir.path().join("device_grants.json"), br#"["dmn_old"]"#)
        .expect("write");
    let (coord, _) = coordinator(dir.path());
    assert!(coord.is_authorized_caller(&peer_caller("dmn_old", "x@example.com")));
    assert!(
        coord
            .admit_kvm_offer(&peer_caller("dmn_old", "x@example.com"))
            .is_ok()
    );
    // The implicit import holds view and input only: never diagnostics_stress or clipboard.
    let imported = coord.seat.store.list().expect("list");
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].capabilities, SeatCapabilities::VIEW_AND_INPUT);
    let db = dir.path().join("swd.seat-grants.db");
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&db).expect("db").permissions());
    assert_eq!(mode & 0o777, 0o600, "the grants store is owner-only");

    // Revoking the imported grant sticks: a reopen does not import device_grants.json again.
    let revoked = futures_block(
        coord.seat_admin_impl(SeatAdminOp::Revoke(SeatRevokeRequest {
            principal_id: Some("dmn_old".into()),
            ..SeatRevokeRequest::default()
        })),
    )
    .expect("revoke");
    assert_eq!(revoked["revoked"].as_array().map(Vec::len), Some(1));
    drop(coord);
    let (reopened, _) = coordinator(dir.path());
    assert!(!reopened.is_authorized_caller(&peer_caller("dmn_old", "x@example.com")));
}

#[test]
fn g2_confused_deputy_relay_needs_a_target_verified_signed_request_and_slides_the_lease() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let own = coord.own_daemon_id_str();
    let relay = peer_caller("dmn_relay", "owner@example.com");
    let now = clock.now().as_second();
    let (_, _, key_id) = controller(7);

    // The relay holds no daemon grant and the controller no device grant: refused.
    let err = coord
        .admit_screen_offer(&relay, &mut offer(None, None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
    let req = seat_request(
        7,
        &own,
        now,
        &"1".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&req), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");

    grant(
        &coord,
        device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "personal"),
    );

    // A tampered request, one for another target, or one for other viewer pins fails.
    let mut tampered = seat_request(
        7,
        &own,
        now,
        &"2".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    tampered.requested_caps.clipboard_write = true;
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&tampered), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_SIGNATURE");
    let elsewhere = seat_request(
        7,
        "dmn_other",
        now,
        &"3".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&elsewhere), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_INVALID");
    // A request signed for the relay's own seat (`local`) is never accepted on another host.
    let for_relay = seat_request(
        7,
        "local",
        now,
        &"d".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&for_relay), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_INVALID");
    let mut other_pins = offer(Some(&req), None);
    other_pins["viewer_media_node_id"] = json!("c".repeat(64));
    let err = coord
        .admit_screen_offer(&relay, &mut other_pins)
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_INVALID");

    // 30 days on, the standing unattended grant still admits with zero host clicks and
    // slides its 90-day lease forward; the request is stripped before the agent sees it.
    clock.advance(SignedDuration::from_hours(24 * 30));
    let later = clock.now().as_second();
    let fresh = seat_request(
        7,
        &own,
        later,
        &"4".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let mut relayed = offer(Some(&fresh), Some("interactive"));
    let admitted = coord
        .admit_screen_offer(&relay, &mut relayed)
        .expect("admitted");
    assert_eq!(admitted.controller_key_id.as_deref(), Some(key_id.as_str()));
    assert!(admitted.effective.input);
    assert!(relayed.get("seat_request").is_none());
    assert_eq!(
        admitted.grant.last_authenticated_unix_s, later,
        "lease renewed"
    );

    // The very same request again is a replay.
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&fresh), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_REQUEST_REPLAYED");

    // 89 days after that last use it still admits; 91 days after a use it has lapsed.
    clock.advance(SignedDuration::from_hours(24 * 89));
    let t = clock.now().as_second();
    let ok = seat_request(
        7,
        &own,
        t,
        &"5".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    assert!(
        coord
            .admit_screen_offer(&relay, &mut offer(Some(&ok), None))
            .is_ok()
    );
    clock.advance(SignedDuration::from_hours(24 * 91));
    let t = clock.now().as_second();
    let lapsed = seat_request(
        7,
        &own,
        t,
        &"6".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&lapsed), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
}

#[test]
fn org_grants_lapse_after_thirty_idle_days() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (coord, clock) = coordinator(dir.path());
    let own = coord.own_daemon_id_str();
    let (_, _, key_id) = controller(9);
    grant(
        &coord,
        device_grant(&key_id, SeatCapabilities::VIEW_AND_INPUT, "org"),
    );
    let relay = peer_caller("dmn_relay", "x@example.com");
    clock.advance(SignedDuration::from_hours(24 * 29));
    let t = clock.now().as_second();
    let req = seat_request(
        9,
        &own,
        t,
        &"7".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    assert!(
        coord
            .admit_screen_offer(&relay, &mut offer(Some(&req), None))
            .is_ok()
    );
    clock.advance(SignedDuration::from_hours(24 * 31));
    let t = clock.now().as_second();
    let req = seat_request(
        9,
        &own,
        t,
        &"8".repeat(32),
        SeatCapabilities::VIEW_AND_INPUT,
    );
    let err = coord
        .admit_screen_offer(&relay, &mut offer(Some(&req), None))
        .unwrap_err();
    assert_eq!(err.reason.as_str(), "SW_SEAT_GRANT_REQUIRED");
}

#[test]
fn legacy_cleanup_upgrade_preserves_grants_and_rollback_reader() {
    use crate::serve::devices_agent::ViewedScreenLink;
    let dir = tempfile::tempdir().unwrap();
    sw_store::durable::replace(&dir.path().join("device_grants.json"), br#"["dmn_legacy"]"#)
        .unwrap();
    let (coord, _) = coordinator(dir.path());
    let grants = coord.seat.store.list().unwrap();
    assert_eq!(grants.len(), 1);
    drop(coord);
    let link = ViewedScreenLink {
        daemon: "dmn_host".into(),
        node: "node-host".into(),
        session_id: "screen-old".into(),
        owner_client_device_id: None,
        agent_owned: true,
        generation: 7,
    };
    let db = rusqlite::Connection::open(dir.path().join("swd.seat-grants.db")).unwrap();
    db.execute(
        "INSERT INTO seat_state (key,value) VALUES ('screen-cleanup:8:dmn_host/screen-old',?1)",
        [serde_json::to_string(&link).unwrap()],
    )
    .unwrap();
    let (coord, _) = coordinator(dir.path());
    assert_eq!(coord.seat.store.list().unwrap(), grants);
    assert_eq!(
        coord.seat.store.pending_screen_cleanups().unwrap(),
        std::slice::from_ref(&link)
    );
    assert!(coord.seat.store.hosted().unwrap().is_empty());
    let raw: String = db
        .query_row(
            "SELECT value FROM seat_state WHERE key GLOB 'screen-cleanup:*'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let upgraded: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(upgraded["created_at"], coord.now_s());
    assert_eq!(
        serde_json::from_str::<ViewedScreenLink>(&raw).unwrap(),
        link
    );
}
