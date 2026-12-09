//! RFC 9266-style channel binding on the tailnet listener: the exporter binds a signature to
//! one TLS connection, so a signature lifted from another connection never verifies.

use std::sync::Arc;

use axum::body::Body;
use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use super::*;
use crate::tls::{Certificates, certified};

/// The listener tests' self-signed P-256 pair for `node.example.ts.net`.
const PAIR: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgiGtRgnvOpnkDHts4
AsaRY8ZKu4GqmjKbPi07ctdpHXehRANCAAS74AG9Rvz+zLK/01rP/cuxv0b7Mhq1
kSsI8g5L9HHEs+ltNhvQQtde32VCnOzjauhWDGE/XINsp3wz4Z+3j9B+
-----END PRIVATE KEY-----
-----BEGIN CERTIFICATE-----
MIIBqzCCAVCgAwIBAgIUIQ2CJYUJcjFzktheow1LBsLYoH8wCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTbm9kZS5leGFtcGxlLnRzLm5ldDAgFw0yNjEyMDcyMTQ4MDla
GA8yMTI2MTExMzIxNDgwOVowHjEcMBoGA1UEAwwTbm9kZS5leGFtcGxlLnRzLm5l
dDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABLvgAb1G/P7Msr/TWs/9y7G/Rvsy
GrWRKwjyDkv0ccSz6W02G9BC117fZUKc7ONq6FYMYT9cg2ynfDPhn7eP0H6jajBo
MB0GA1UdDgQWBBRtY3lnLodX8gQXmQiBtalEqol91DAPBgNVHRMBAf8EBTADAQH/
MDYGA1UdEQQvMC2CE25vZGUuZXhhbXBsZS50cy5uZXSCFnJlbmFtZWQuZXhhbXBs
ZS50cy5uZXQwCgYIKoZIzj0EAwIDSQAwRgIhAP+GnOOpyiHQHeZaftsHqv0EOW4g
9YoRfFysDOPVR2CzAiEA5nOTL2IeBYg3GWKZmRh/j8tdpxcaBBRoRotxQNiUNck=
-----END CERTIFICATE-----
";

#[derive(Debug)]
struct TrustAny;

impl ServerCertVerifier for TrustAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// One in-memory TLS 1.3 handshake against the listener's own server configuration; answers
/// the exporter each side derives.
fn handshake(certs: &Arc<Certificates>) -> ([u8; 32], [u8; 32]) {
    let server_cfg = Arc::new(certs.server_config().expect("server config"));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustAny))
        .with_no_client_auth();
    let name = ServerName::try_from("node.example.ts.net").expect("name");
    let mut client = rustls::ClientConnection::new(Arc::new(client_cfg), name).expect("client");
    let mut server = rustls::ServerConnection::new(server_cfg).expect("server");
    for _ in 0..8 {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).expect("client write");
        }
        if !buf.is_empty() {
            server.read_tls(&mut buf.as_slice()).expect("server read");
            server.process_new_packets().expect("server process");
        }
        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).expect("server write");
        }
        if !buf.is_empty() {
            client.read_tls(&mut buf.as_slice()).expect("client read");
            client.process_new_packets().expect("client process");
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    let s = server
        .export_keying_material([0u8; 32], TAILNET_EXPORTER_LABEL, None)
        .expect("server exporter");
    let c = client
        .export_keying_material([0u8; 32], TAILNET_EXPORTER_LABEL, None)
        .expect("client exporter");
    (s, c)
}

fn controller() -> (SigningKey, String, String) {
    let key = SigningKey::from_slice(&[0x42; 32]).expect("scalar");
    let der = key.verifying_key().to_public_key_der().expect("spki");
    let spki = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());
    let key_id = seat_crypto::key_id_of_spki(der.as_bytes());
    (key, spki, key_id)
}

fn signed_request(
    key: &SigningKey,
    key_id: &str,
    spki: Option<&str>,
    ts: i64,
    exporter: &[u8; 32],
) -> Request {
    let path = "/v1/views/machines?limit=5";
    let message = seat_crypto::tailnet_bind_message("GET", path, ts, exporter);
    let sig: Signature = key.sign(message.as_bytes());
    let sig = base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes());
    let mut builder = axum::http::Request::builder()
        .method("GET")
        .uri(path)
        .header(HEADER_CLIENT_KEY_ID, key_id)
        .header(HEADER_CLIENT_TIMESTAMP, ts.to_string())
        .header(HEADER_CLIENT_BIND_SIG, sig);
    if let Some(spki) = spki {
        builder = builder.header(HEADER_CLIENT_SPKI, spki);
    }
    builder.body(Body::empty()).expect("request")
}

#[test]
fn exporter_binds_one_connection_and_a_stolen_signature_fails_on_another() {
    let certs = Arc::new(Certificates::default());
    certs.set(certified(PAIR.as_bytes()).expect("pair"));
    let pin = certs.spki_sha256().expect("spki pin");
    assert_eq!(pin.len(), 64);

    let (server_a, client_a) = handshake(&certs);
    let (server_b, _) = handshake(&certs);
    assert_eq!(server_a, client_a, "both ends derive the same exporter");
    assert_ne!(server_a, server_b, "each connection has its own exporter");

    let (key, spki, key_id) = controller();
    let now = 1_796_840_000;
    let none = |_: &str| None;
    // A valid binding over connection A, proved by the X-Sw-Client-Spki header.
    let req = signed_request(&key, &key_id, Some(&spki), now, &client_a);
    let evidence = verify_client_binding(
        &req,
        &server_a,
        Some("me@example.com".into()),
        None,
        &none,
        now,
    )
    .expect("binding verifies");
    assert_eq!(evidence.device_key, key_id);
    assert_eq!(evidence.carrier, TAILNET_P256_CARRIER);
    assert_eq!(evidence.peer_login.as_deref(), Some("me@example.com"));

    // The SPKI may come from the host's seat grants instead of the header.
    let enrolled = spki.clone();
    let resolver = move |id: &str| (id == key_id).then(|| enrolled.clone());
    let req = signed_request(&key, &evidence.device_key, None, now, &client_a);
    assert!(verify_client_binding(&req, &server_a, None, None, &resolver, now).is_ok());
    let req = signed_request(&key, &evidence.device_key, None, now, &client_a);
    assert!(verify_client_binding(&req, &server_a, None, None, &none, now).is_err());

    // The same signed request replayed on connection B: its exporter differs, so it fails.
    let stolen = signed_request(&key, &evidence.device_key, Some(&spki), now, &client_a);
    let (reason, _) =
        verify_client_binding(&stolen, &server_b, None, None, &none, now).expect_err("stolen");
    assert_eq!(reason, "SW_SEAT_REQUEST_SIGNATURE");

    // A stale timestamp and a key ID the SPKI does not derive are refused.
    let stale = signed_request(&key, &evidence.device_key, Some(&spki), now - 61, &client_a);
    assert!(verify_client_binding(&stale, &server_a, None, None, &none, now).is_err());
    let other_id = format!("p256:{}", "0".repeat(64));
    let wrong = signed_request(&key, &other_id, Some(&spki), now, &client_a);
    assert!(verify_client_binding(&wrong, &server_a, None, None, &none, now).is_err());
}
