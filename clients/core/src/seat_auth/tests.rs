use std::sync::Arc;

use p256::ecdsa::{Signature, SigningKey};

use super::*;

fn fixed_identity() -> SoftwareP256Identity {
    let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let der = key.to_pkcs8_der().unwrap();
    SoftwareP256Identity::from_pkcs8_der(der.as_bytes()).unwrap()
}

fn controller() -> ControllerKey {
    ControllerKey::new(Arc::new(fixed_identity())).unwrap()
}

fn params() -> SeatSessionParams {
    SeatSessionParams {
        target_daemon: "dmn_host".into(),
        target_seat: "host".into(),
        requested_caps: SeatCapabilities::interactive(),
        viewer_vo_pin: "vo-pin".into(),
        viewer_vi_pin: "vi-pin".into(),
        issued_at_unix_s: 1_796_832_000,
        ttl_s: 60,
    }
}

#[test]
fn key_id_is_p256_prefixed_sha256_of_spki() {
    let id = fixed_identity();
    let spki = id.spki_der().unwrap();
    let key_id = key_id_from_spki(&spki);
    assert!(key_id.starts_with("p256:"));
    assert_eq!(key_id.len(), 5 + 64);
    assert_eq!(key_id, format!("p256:{}", sha256_hex(&spki)));
    assert_eq!(controller().key_id(), key_id);
    assert_eq!(seat_key_id_from_public_key(spki.clone()).unwrap(), key_id);
    // A SEC1 point resolves to the same key ID as its SPKI.
    let sec1 = SigningKey::from_slice(&[7u8; 32])
        .unwrap()
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    assert_eq!(seat_key_id_from_public_key(sec1).unwrap(), key_id);
}

#[test]
fn pkcs8_round_trips_and_generate_is_random() {
    let id = fixed_identity();
    let der = id.to_pkcs8_der().unwrap();
    let back = SoftwareP256Identity::from_pkcs8_der(&der).unwrap();
    assert_eq!(back.spki_der().unwrap(), id.spki_der().unwrap());
    let a = SoftwareP256Identity::generate().unwrap();
    let b = SoftwareP256Identity::generate().unwrap();
    assert_ne!(a.spki_der().unwrap(), b.spki_der().unwrap());
    assert!(SoftwareP256Identity::from_pkcs8_der(b"nope").is_err());
}

#[test]
fn session_message_matches_the_frozen_layout() {
    let req = SeatSessionRequest {
        version: 1,
        controller_key_id: "p256:abc".into(),
        target_daemon: "dmn_host".into(),
        target_seat: "host".into(),
        requested_caps: SeatCapabilities::interactive(),
        viewer_vo_pin: "vo".into(),
        viewer_vi_pin: "vi".into(),
        nonce: "n1".into(),
        issued_at_unix_s: 100,
        expires_at_unix_s: 160,
        ..SeatSessionRequest::default()
    };
    assert_eq!(
        req.signing_message(),
        "sw-seat-session-v1\np256:abc\ndmn_host\nhost\ncamera,input,mic,view\nvo\nvi\nn1\n100\n160"
    );
    assert_eq!(
        pair_redeem_message("tok", "p256:abc", 42),
        "sw-seat-pair-v1\ntok\np256:abc\n42"
    );
    assert_eq!(
        tailnet_bind_message("post", "/v1/devices/seat/list?x=1", 42, &[0xab; 32]),
        format!(
            "sw-tailnet-bind-v1\nPOST\n/v1/devices/seat/list?x=1\n42\n{}",
            "ab".repeat(32)
        )
    );
}

#[test]
fn signed_session_request_verifies_and_detects_tampering() {
    let key = controller();
    let req = SeatSessionRequest::sign(&key, params()).unwrap();
    assert_eq!(req.version, 1);
    assert_eq!(req.nonce.len(), 32);
    assert_eq!(req.expires_at_unix_s - req.issued_at_unix_s, 60);
    req.verify(None).unwrap();
    req.verify(Some(1_796_832_030)).unwrap();
    assert!(req.verify(Some(1_796_832_200)).is_err());
    assert!(req.verify(Some(1_796_831_900)).is_err());

    let json = serde_json::to_string(&req).unwrap();
    let back: SeatSessionRequest = serde_json::from_str(&json).unwrap();
    back.verify(None).unwrap();

    let mut widened = req.clone();
    widened.requested_caps = SeatCapabilities::full();
    assert!(matches!(
        widened.verify(None),
        Err(SeatAuthError::Verify { .. })
    ));
    let mut retargeted = req.clone();
    retargeted.target_daemon = "dmn_other".into();
    assert!(retargeted.verify(None).is_err());
    let mut swapped = req.clone();
    swapped.controller_key_id = format!("p256:{}", "0".repeat(64));
    assert!(swapped.verify(None).is_err());

    let mut too_long = params();
    too_long.ttl_s = 61;
    assert!(SeatSessionRequest::sign(&key, too_long).is_err());
    let mut injected = params();
    injected.target_seat = "host\nview".into();
    assert!(SeatSessionRequest::sign(&key, injected).is_err());
    let mut no_caps = params();
    no_caps.requested_caps = SeatCapabilities::default();
    assert!(SeatSessionRequest::sign(&key, no_caps).is_err());
}

#[test]
fn hardware_callback_raw_signatures_are_normalised_to_der() {
    let hw_key = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let sec1 = hw_key
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .to_vec();
    let signer = ExternalP256Signer::new(
        &sec1,
        Box::new(move |msg: &[u8]| {
            let sig: Signature = hw_key.sign(msg);
            Ok(sig.to_bytes().to_vec())
        }),
    )
    .unwrap();
    let key = ControllerKey::new(Arc::new(signer)).unwrap();
    let redeem = SeatPairRedeemRequest::sign(&key, "tok_1", "iPad", 1_796_832_000).unwrap();
    redeem.verify().unwrap();
    let der = B64.decode(&redeem.signature_b64).unwrap();
    assert!(Signature::from_der(&der).is_ok());
    let mut forged = redeem.clone();
    forged.token = "tok_2".into();
    assert!(forged.verify().is_err());
}

#[test]
fn a_signer_that_lies_is_refused_before_the_wire() {
    let honest = SoftwareP256Identity::generate().unwrap();
    let liar = SoftwareP256Identity::generate().unwrap();
    let signer = ExternalP256Signer::new(
        &honest.spki_der().unwrap(),
        Box::new(move |msg: &[u8]| liar.sign_prehash_or_msg(msg)),
    )
    .unwrap();
    let key = ControllerKey::new(Arc::new(signer)).unwrap();
    assert!(matches!(
        key.sign_b64("x"),
        Err(SeatAuthError::Signer { .. })
    ));
}

#[test]
fn tailnet_bind_headers_bind_method_path_and_exporter() {
    let key = controller();
    let exporter = [3u8; 32];
    let h = TailnetBindHeaders::sign(&key, "GET", "/v1/views/machines", 1_796_832_000, &exporter)
        .unwrap();
    h.verify("GET", "/v1/views/machines", &exporter).unwrap();
    assert!(h.verify("POST", "/v1/views/machines", &exporter).is_err());
    assert!(h.verify("GET", "/v1/views/peers", &exporter).is_err());
    assert!(h.verify("GET", "/v1/views/machines", &[4u8; 32]).is_err());
    let headers = h.to_headers();
    assert_eq!(headers[0].0, "X-Sw-Client-Key-Id");
    assert_eq!(headers[0].1, key.key_id());
    assert_eq!(headers[2].1, "1796832000");
    assert_eq!(headers[3].0, "X-Sw-Client-Bind-Sig");
}

#[test]
fn lockdown_engage_is_signed_over_the_frozen_message() {
    let key = controller();
    let signed = SeatLockdownRequest::sign(&key, 1_796_832_000).unwrap();
    assert!(signed.locked);
    assert_eq!(
        seat_lockdown_message(key.key_id(), 1_796_832_000),
        format!("sw-seat-lockdown-v1\n{}\n1796832000", key.key_id())
    );
    signed.verify().unwrap();
    let mut later = signed.clone();
    later.timestamp_unix_s += 1;
    assert!(later.verify().is_err());
    let mut clear = signed;
    clear.locked = false;
    assert!(clear.verify().is_err());
}

#[test]
fn short_code_and_access_request_message_match_daemon() {
    let key = controller();
    let code = controller_short_code(&key.spki_b64()).unwrap();
    assert_eq!(code.len(), 14);
    assert_eq!(code.as_bytes()[4], b'-');
    assert_eq!(code.as_bytes()[9], b'-');
    assert_eq!(
        seat_access_request_message("p256:abc", "dmn_peer", "Phone", 42),
        "sw-seat-access-request-v1\np256:abc\ndmn_peer\nPhone\n42"
    );
}
