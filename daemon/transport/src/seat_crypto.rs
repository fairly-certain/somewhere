//! Hardware-anchored P-256 controller identity shared by the seat routes, the tailnet client
//! listener and the `iroh` client carrier (Wave 6, frozen wire contract).
//!
//! - A controller's public key travels as X.509 SubjectPublicKeyInfo DER, Base64 or
//!   Base64URL, padded or not.
//! - Its key ID is `p256:` followed by the lowercase hex SHA-256 of that DER (69 characters).
//! - Signatures are ECDSA P-256 over SHA-256, accepted as ASN.1 DER (Apple Secure Enclave,
//!   Android Keystore) or fixed 64-byte IEEE P1363 (Rust signers).
//!
//! The canonical messages each signature covers are built here and nowhere else, so the
//! clients and the daemon cannot drift apart.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use sha2::{Digest as _, Sha256};

/// The prefix of every P-256 controller key ID.
pub const KEY_ID_PREFIX: &str = "p256:";
/// The domain separator of a signed `SeatSessionRequest`.
pub const SEAT_SESSION_DOMAIN: &str = "sw-seat-session-v1";
/// The domain separator of a pairing redemption.
pub const SEAT_PAIR_DOMAIN: &str = "sw-seat-pair-v1";
/// The domain separator of a tailnet client request's TLS channel binding.
pub const TAILNET_BIND_DOMAIN: &str = "sw-tailnet-bind-v1";
/// The domain separator of a remote controller's signed emergency lockdown.
pub const SEAT_LOCKDOWN_DOMAIN: &str = "sw-seat-lockdown-v1";
/// The domain separator of a remote controller's signed federated access request.
pub const SEAT_ACCESS_REQUEST_DOMAIN: &str = "sw-seat-access-request-v1";
/// Crockford Base32 alphabet for short human verification codes (no I, L, O, U).
const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The RFC 9266-style TLS 1.3 exporter label the tailnet client listener binds requests to.
pub const TAILNET_EXPORTER_LABEL: &[u8] = b"EXPORTER-sw-tailnet-client-v1";
/// How far a signed timestamp may stray from the verifier's clock, either way.
pub const MAX_CLOCK_SKEW_S: i64 = 30;
/// The widest validity window a signed seat session request may claim.
pub const MAX_SEAT_REQUEST_WINDOW_S: i64 = 60;
/// How far a pairing redemption's or a channel binding's timestamp may stray.
pub const MAX_SIGNED_TIMESTAMP_AGE_S: i64 = 60;

/// Why a controller proof was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SeatCryptoError {
    #[error("{0} is not valid Base64 or Base64URL")]
    Encoding(&'static str),
    #[error("the controller public key is not a P-256 SubjectPublicKeyInfo")]
    PublicKey,
    #[error("the signature is neither ASN.1 DER nor 64-byte IEEE P1363")]
    SignatureEncoding,
    #[error("the P-256 signature does not verify")]
    BadSignature,
    #[error("{0} is not a p256:<64 lowercase hex> key ID")]
    KeyId(String),
    #[error("the key ID {presented} does not match its public key ({derived})")]
    KeyMismatch { presented: String, derived: String },
}

/// Decodes standard Base64 or Base64URL, padded or not.
pub fn decode_b64(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|engine| engine.decode(trimmed).ok())
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// `p256:` and the lowercase hex SHA-256 of `spki_der`.
pub fn key_id_of_spki(spki_der: &[u8]) -> String {
    format!("{KEY_ID_PREFIX}{}", hex(&Sha256::digest(spki_der)))
}

/// Deterministic 12-char Crockford Base32 verification code (`XXXX-XXXX-XXXX`, 60 bits)
/// derived from the first 60 bits (8 bytes) of `SHA-256(spki_der)`.
pub fn controller_short_code_from_spki_der(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let bits = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]) >> 4;
    let mut out = String::with_capacity(14);
    for i in 0..12 {
        if i == 4 || i == 8 {
            out.push('-');
        }
        let shift = (11 - i) * 5;
        let idx = ((bits >> shift) & 0x1f) as usize;
        out.push(char::from(CROCKFORD_BASE32[idx]));
    }
    out
}

/// Decodes `spki_b64` and returns its `XXXX-XXXX-XXXX` Crockford Base32 verification code.
pub fn controller_short_code(spki_b64: &str) -> Result<String, SeatCryptoError> {
    let der = decode_b64(spki_b64).ok_or(SeatCryptoError::Encoding("controller_spki_b64"))?;
    let _ = VerifyingKey::from_public_key_der(&der).map_err(|_| SeatCryptoError::PublicKey)?;
    Ok(controller_short_code_from_spki_der(&der))
}

/// `raw` as a normalized `p256:<64 lowercase hex>` key ID.
pub fn normalize_key_id(raw: &str) -> Result<String, SeatCryptoError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix(KEY_ID_PREFIX)
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| SeatCryptoError::KeyId(trimmed.chars().take(80).collect()))?;
    Ok(format!("{KEY_ID_PREFIX}{}", hex_part.to_ascii_lowercase()))
}

/// Whether `raw` is a well-formed P-256 key ID.
pub fn is_key_id(raw: &str) -> bool {
    normalize_key_id(raw).is_ok()
}

/// A controller public key decoded from its SPKI Base64, with the key ID it derives.
#[derive(Debug, Clone)]
pub struct ControllerKey {
    pub key_id: String,
    verifying: VerifyingKey,
}

impl ControllerKey {
    /// Decodes `spki_b64` (Base64 or Base64URL SubjectPublicKeyInfo DER).
    pub fn from_spki_b64(spki_b64: &str) -> Result<Self, SeatCryptoError> {
        let der = decode_b64(spki_b64).ok_or(SeatCryptoError::Encoding("controller_spki_b64"))?;
        Self::from_spki_der(&der)
    }

    /// Decodes SubjectPublicKeyInfo DER.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, SeatCryptoError> {
        let verifying =
            VerifyingKey::from_public_key_der(der).map_err(|_| SeatCryptoError::PublicKey)?;
        Ok(Self {
            key_id: key_id_of_spki(der),
            verifying,
        })
    }

    /// Fails unless this key derives `presented`.
    pub fn expect_key_id(&self, presented: &str) -> Result<(), SeatCryptoError> {
        let presented = normalize_key_id(presented)?;
        if presented == self.key_id {
            Ok(())
        } else {
            Err(SeatCryptoError::KeyMismatch {
                presented,
                derived: self.key_id.clone(),
            })
        }
    }

    /// Verifies `signature_b64` (DER or P1363, Base64 or Base64URL) over `message`.
    pub fn verify(&self, message: &[u8], signature_b64: &str) -> Result<(), SeatCryptoError> {
        let raw = decode_b64(signature_b64).ok_or(SeatCryptoError::Encoding("signature_b64"))?;
        let signature = parse_signature(&raw)?;
        let signature = signature.normalize_s();
        self.verifying
            .verify(message, &signature)
            .map_err(|_| SeatCryptoError::BadSignature)
    }
}

fn parse_signature(raw: &[u8]) -> Result<Signature, SeatCryptoError> {
    if raw.len() == 64
        && let Ok(sig) = Signature::from_slice(raw)
    {
        return Ok(sig);
    }
    Signature::from_der(raw).map_err(|_| SeatCryptoError::SignatureEncoding)
}

/// Verifies `signature_b64` over `message` with the key `spki_b64` and answers its key ID.
pub fn verify_p256(
    spki_b64: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<String, SeatCryptoError> {
    let key = ControllerKey::from_spki_b64(spki_b64)?;
    key.verify(message, signature_b64)?;
    Ok(key.key_id)
}

/// `sw-seat-pair-v1\n{token}\n{controller_key_id}\n{timestamp_unix_s}`.
pub fn seat_pair_message(token: &str, controller_key_id: &str, timestamp_unix_s: i64) -> String {
    format!("{SEAT_PAIR_DOMAIN}\n{token}\n{controller_key_id}\n{timestamp_unix_s}")
}

/// `sw-tailnet-bind-v1\n{METHOD}\n{path_and_query}\n{timestamp}\n{lowercase_hex(exporter)}`.
pub fn tailnet_bind_message(
    method: &str,
    path_and_query: &str,
    timestamp_unix_s: i64,
    exporter: &[u8],
) -> String {
    format!(
        "{TAILNET_BIND_DOMAIN}\n{}\n{path_and_query}\n{timestamp_unix_s}\n{}",
        method.to_ascii_uppercase(),
        hex(exporter)
    )
}

/// `sw-seat-lockdown-v1\n{controller_key_id}\n{timestamp_unix_s}`.
pub fn seat_lockdown_message(controller_key_id: &str, timestamp_unix_s: i64) -> String {
    format!("{SEAT_LOCKDOWN_DOMAIN}\n{controller_key_id}\n{timestamp_unix_s}")
}

/// `sw-seat-access-request-v1\n{controller_key_id}\n{target_daemon}\n{label}\n{timestamp_unix_s}`.
pub fn seat_access_request_message(
    controller_key_id: &str,
    target_daemon: &str,
    label: &str,
    timestamp_unix_s: i64,
) -> String {
    format!(
        "{SEAT_ACCESS_REQUEST_DOMAIN}\n{controller_key_id}\n{target_daemon}\n{label}\n{timestamp_unix_s}"
    )
}

/// Whether `timestamp` lies within `max_age` seconds of `now`, either way.
pub fn fresh(now: i64, timestamp: i64, max_age: i64) -> bool {
    now.abs_diff(timestamp) <= max_age.unsigned_abs()
}

/// A bounded replay cache of single-use nonces, each held until its signed expiry passes.
#[derive(Debug)]
pub struct NonceCache {
    capacity: usize,
    seen: Mutex<BTreeMap<String, i64>>,
}

impl NonceCache {
    /// A cache holding at most `capacity` live nonces.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            seen: Mutex::new(BTreeMap::new()),
        }
    }

    /// Records `nonce` until `expires_at`; `false` when it was already seen, or the cache is
    /// full of live nonces (fail closed rather than forget one).
    pub fn admit(&self, nonce: &str, expires_at: i64, now: i64) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|_, exp| *exp + MAX_CLOCK_SKEW_S >= now);
        if seen.contains_key(nonce) || seen.len() >= self.capacity {
            return false;
        }
        let _ = seen.insert(nonce.to_owned(), expires_at);
        true
    }
}

#[cfg(test)]
pub mod test_keys {
    //! Deterministic P-256 controller keys for tests across the workspace's daemon crates.
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use p256::pkcs8::EncodePublicKey as _;

    /// A controller whose secret scalar is `seed` repeated.
    pub fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed.max(1); 32]).expect("valid scalar")
    }

    pub fn spki_b64(key: &SigningKey) -> String {
        let der = key.verifying_key().to_public_key_der().expect("spki der");
        STANDARD.encode(der.as_bytes())
    }

    pub fn sign_der_b64(key: &SigningKey, message: &str) -> String {
        let sig: Signature = key.sign(message.as_bytes());
        STANDARD.encode(sig.to_der().as_bytes())
    }

    pub fn sign_p1363_b64url(key: &SigningKey, message: &str) -> String {
        let sig: Signature = key.sign(message.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::*;
    use super::*;

    #[test]
    fn key_id_is_p256_and_64_hex_of_spki_sha256() {
        let key = signing_key(7);
        let ck = ControllerKey::from_spki_b64(&spki_b64(&key)).unwrap();
        assert_eq!(ck.key_id.len(), 69);
        assert!(is_key_id(&ck.key_id));
        assert!(!is_key_id("p256:xyz"));
        assert_eq!(
            normalize_key_id(&ck.key_id.to_ascii_uppercase().replace("P256:", "p256:")).unwrap(),
            ck.key_id
        );
    }

    #[test]
    fn verifies_der_and_p1363_signatures_in_base64_and_base64url() {
        let key = signing_key(3);
        let spki = spki_b64(&key);
        let spki_url = URL_SAFE_NO_PAD.encode(decode_b64(&spki).unwrap());
        let msg = seat_pair_message("ab".repeat(16).as_str(), "p256:00", 42);
        for sig in [sign_der_b64(&key, &msg), sign_p1363_b64url(&key, &msg)] {
            assert!(verify_p256(&spki, msg.as_bytes(), &sig).is_ok());
            assert!(verify_p256(&spki_url, msg.as_bytes(), &sig).is_ok());
            assert_eq!(
                verify_p256(&spki, b"tampered", &sig),
                Err(SeatCryptoError::BadSignature)
            );
        }
        let other = spki_b64(&signing_key(9));
        let sig = sign_der_b64(&key, &msg);
        assert!(verify_p256(&other, msg.as_bytes(), &sig).is_err());
        assert!(verify_p256(&spki, msg.as_bytes(), "!!!").is_err());
    }

    #[test]
    fn nonce_cache_rejects_replay_and_forgets_expired() {
        let cache = NonceCache::new(2);
        assert!(cache.admit("n1", 100, 50));
        assert!(!cache.admit("n1", 100, 51));
        assert!(cache.admit("n2", 100, 52));
        assert!(!cache.admit("n3", 100, 53), "full cache fails closed");
        assert!(cache.admit("n3", 300, 200), "expired entries are evicted");
        assert!(fresh(100, 130, 30) && !fresh(100, 131, 30) && fresh(100, 70, 30));
    }

    #[test]
    fn tailnet_bind_message_uppercases_method_and_hexes_exporter() {
        let m = tailnet_bind_message("get", "/v1/views/x?a=1", 9, &[0xab, 0x01]);
        assert_eq!(m, "sw-tailnet-bind-v1\nGET\n/v1/views/x?a=1\n9\nab01");
    }

    #[test]
    fn short_code_is_crockford_12_chars_and_access_request_message_is_frozen() {
        let key = signing_key(7);
        let spki = spki_b64(&key);
        let code = controller_short_code(&spki).unwrap();
        assert_eq!(code.len(), 14);
        assert_eq!(code.as_bytes()[4], b'-');
        assert_eq!(code.as_bytes()[9], b'-');
        assert!(
            code.bytes()
                .all(|b| b == b'-' || CROCKFORD_BASE32.contains(&b))
        );
        assert_eq!(
            seat_access_request_message("p256:abc", "dmn_peer", "Phone", 42),
            "sw-seat-access-request-v1\np256:abc\ndmn_peer\nPhone\n42"
        );
    }
}
