//! Wave 6 zero-trust seat custody: hardware-anchorable `P-256` controller keys, the signed
//! 60-second `SeatSessionRequest`, signed pairing redemption, and the RFC 9266 Tailnet
//! channel-binding signature.
//!
//! Every wire string here is frozen and shared with `swd`'s verifier:
//! - Key ID: `"p256:" + lowercase_hex(sha256(spki_der))`.
//! - Session: `sw-seat-session-v1\n{controller_key_id}\n{target_daemon}\n{target_seat}\n`
//!   `{caps_csv}\n{viewer_vo_pin}\n{viewer_vi_pin}\n{nonce}\n{issued_at_unix_s}\n{expires_at_unix_s}`.
//! - Pair redeem: `sw-seat-pair-v1\n{token}\n{controller_key_id}\n{timestamp_unix_s}`.
//! - Lockdown engage: `sw-seat-lockdown-v1\n{controller_key_id}\n{timestamp_unix_s}`.
//! - Tailnet bind: `sw-tailnet-bind-v1\n{method}\n{path_and_query}\n{timestamp_unix_s}\n`
//!   `{lowercase_hex(exporter_32)}`.
//!
//! Signatures are ECDSA-P256-SHA256 over the UTF-8 message (the signer hashes), DER-encoded
//! and base64 (standard alphabet, padded) on the wire. A raw 64-byte `r || s` signature from
//! a platform keystore is normalised to DER before it leaves the client.

#![forbid(unsafe_code)]

mod pair_uri;
mod sha256;
mod types;

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{
    DecodePrivateKey as _, DecodePublicKey as _, EncodePrivateKey as _, EncodePublicKey as _,
};
use rand::TryRng as _;
use serde::{Deserialize, Serialize};

pub use pair_uri::SeatPairUri;
pub use types::{
    FORBIDDEN_PUBLIC_N0_SUFFIXES, IrohMediaEndpoints, RelayDescriptor, SEAT_CAPABILITY_NAMES,
    SeatCapabilities, is_public_n0_relay_host, url_host,
};

/// The domain-separation prefix of a signed seat session request.
pub const SEAT_SESSION_DOMAIN: &str = "sw-seat-session-v1";
/// The domain-separation prefix of a signed pairing redemption.
pub const SEAT_PAIR_DOMAIN: &str = "sw-seat-pair-v1";
/// The domain-separation prefix of a remote controller's signed emergency lockdown.
pub const SEAT_LOCKDOWN_DOMAIN: &str = "sw-seat-lockdown-v1";
/// The domain-separation prefix of a remote controller's signed federated access request.
pub const SEAT_ACCESS_REQUEST_DOMAIN: &str = "sw-seat-access-request-v1";
/// Crockford Base32 alphabet for short human verification codes (excludes I, L, O, U).
const CROCKFORD_BASE32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The domain-separation prefix of a Tailnet channel-binding signature.
pub const TAILNET_BIND_DOMAIN: &str = "sw-tailnet-bind-v1";
/// The RFC 5705 / RFC 9266 TLS exporter label the Tailnet binding signs (32 bytes, no context).
pub const TAILNET_EXPORTER_LABEL: &[u8] = b"EXPORTER-sw-tailnet-client-v1";
/// The `SeatSessionRequest.version` this client writes.
pub const SEAT_SESSION_VERSION: u32 = 1;
/// The longest lifetime a signed seat session request may claim.
pub const SEAT_SESSION_MAX_TTL_S: i64 = 60;
/// The clock skew a verifier tolerates on either side.
pub const SEAT_CLOCK_SKEW_S: i64 = 30;

/// The controller key ID header of a Tailnet-bound request.
pub const HEADER_CLIENT_KEY_ID: &str = "X-Sw-Client-Key-Id";
/// The controller's base64 SPKI DER header.
pub const HEADER_CLIENT_SPKI: &str = "X-Sw-Client-Spki";
/// The signing timestamp header (Unix seconds).
pub const HEADER_CLIENT_TIMESTAMP: &str = "X-Sw-Client-Timestamp";
/// The base64 DER channel-binding signature header.
pub const HEADER_CLIENT_BIND_SIG: &str = "X-Sw-Client-Bind-Sig";

/// Why a seat-custody key, request or signature was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum SeatAuthError {
    #[error("invalid seat custody input: {detail}")]
    Invalid { detail: String },
    #[error("controller key error: {detail}")]
    Key { detail: String },
    #[error("controller signer failed: {detail}")]
    Signer { detail: String },
    #[error("signature verification failed: {detail}")]
    Verify { detail: String },
    #[error("refused public n0 relay {url:?} (host {host:?}): configure an operator-owned relay")]
    Sovereignty { url: String, host: String },
}

impl From<SeatAuthError> for crate::CoreError {
    fn from(e: SeatAuthError) -> Self {
        crate::CoreError::Invalid {
            detail: e.to_string(),
        }
    }
}

fn invalid(detail: impl Into<String>) -> SeatAuthError {
    SeatAuthError::Invalid {
        detail: detail.into(),
    }
}

/// A `P-256` signer: a software key, or a callback into Apple's Secure Enclave or Android
/// Keystore (StrongBox/TEE). `sign_prehash_or_msg` signs `message` with ECDSA-P256-SHA256
/// (the signer hashes) and returns a DER or raw 64-byte `r || s` signature.
pub trait P256Signer: Send + Sync {
    /// The public key as `SubjectPublicKeyInfo` DER (a 65-byte SEC1 point is accepted too).
    fn spki_der(&self) -> Result<Vec<u8>, SeatAuthError>;
    /// ECDSA-P256-SHA256 over `message`.
    fn sign_prehash_or_msg(&self, message: &[u8]) -> Result<Vec<u8>, SeatAuthError>;
}

/// Lowercase hex of `bytes`.
#[must_use]
pub fn lowercase_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// The controller key ID of an SPKI DER: `p256:` and the lowercase hex SHA-256 of the DER.
#[must_use]
pub fn key_id_from_spki(spki_der: &[u8]) -> String {
    format!("p256:{}", lowercase_hex(&sha256::sha256(spki_der)))
}

/// Deterministic 12-char Crockford Base32 verification code (`XXXX-XXXX-XXXX`, 60 bits)
/// derived from the first 60 bits (8 bytes) of `SHA-256(spki_der)`.
#[must_use]
pub fn controller_short_code_from_spki_der(spki_der: &[u8]) -> String {
    let digest = sha256::sha256(spki_der);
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

/// Decodes a base64 SPKI DER and returns its `XXXX-XXXX-XXXX` Crockford Base32 verification code.
pub fn controller_short_code(spki_b64: &str) -> Result<String, SeatAuthError> {
    let der = decode_b64(spki_b64, "controller SPKI")?;
    let normalized = normalize_spki_der(&der)?;
    Ok(controller_short_code_from_spki_der(&normalized))
}

/// The SHA-256 of `bytes` as 64 lowercase hex digits.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    lowercase_hex(&sha256::sha256(bytes))
}

/// Normalises a public key to `SubjectPublicKeyInfo` DER: SPKI DER passes through after a
/// parse, and a SEC1 point (65-byte uncompressed or 33-byte compressed) is wrapped.
pub fn normalize_spki_der(public_key: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
    let key = VerifyingKey::from_public_key_der(public_key)
        .or_else(|_| VerifyingKey::from_sec1_bytes(public_key))
        .map_err(|e| SeatAuthError::Key {
            detail: format!("not a P-256 SPKI DER or SEC1 point: {e}"),
        })?;
    let doc = key.to_public_key_der().map_err(|e| SeatAuthError::Key {
        detail: format!("encoding SPKI DER: {e}"),
    })?;
    Ok(doc.as_bytes().to_vec())
}

/// Normalises an ECDSA signature (DER, or raw 64-byte `r || s`) to DER.
pub fn normalize_signature_der(signature: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
    let sig = Signature::from_der(signature)
        .or_else(|_| Signature::from_slice(signature))
        .map_err(|e| SeatAuthError::Verify {
            detail: format!("not a DER or raw P-256 signature: {e}"),
        })?;
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Verifies an ECDSA-P256-SHA256 `signature` (DER or raw) over `message` under `spki_der`.
pub fn verify_signature(
    spki_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SeatAuthError> {
    let key = VerifyingKey::from_public_key_der(spki_der).map_err(|e| SeatAuthError::Key {
        detail: format!("bad SPKI DER: {e}"),
    })?;
    let sig = Signature::from_der(signature)
        .or_else(|_| Signature::from_slice(signature))
        .map_err(|e| SeatAuthError::Verify {
            detail: format!("bad signature encoding: {e}"),
        })?;
    key.verify(message, &sig)
        .map_err(|_| SeatAuthError::Verify {
            detail: "the signature does not match the controller key".into(),
        })
}

/// Verifies a base64 signature over `message` under a base64 SPKI, and that the SPKI hashes
/// to `controller_key_id`.
pub fn verify_b64(
    controller_key_id: &str,
    spki_b64: &str,
    message: &str,
    signature_b64: &str,
) -> Result<(), SeatAuthError> {
    let spki = decode_b64(spki_b64, "controller SPKI")?;
    if key_id_from_spki(&spki) != controller_key_id {
        return Err(SeatAuthError::Verify {
            detail: "the controller key ID does not match its SPKI".into(),
        });
    }
    let sig = decode_b64(signature_b64, "signature")?;
    verify_signature(&spki, message.as_bytes(), &sig)
}

fn decode_b64(text: &str, what: &str) -> Result<Vec<u8>, SeatAuthError> {
    B64.decode(text.trim())
        .map_err(|e| invalid(format!("{what} is not base64: {e}")))
}

/// 16 random bytes from the OS, as 32 lowercase hex digits.
pub fn random_nonce_hex() -> Result<String, SeatAuthError> {
    let mut bytes = [0u8; 16];
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| SeatAuthError::Key {
            detail: format!("OS randomness unavailable: {e}"),
        })?;
    Ok(lowercase_hex(&bytes))
}

/// A software `P-256` controller identity (`custody: "software"`), for desktops without a
/// secure element and for tests. It emits DER signatures.
#[derive(Clone)]
pub struct SoftwareP256Identity {
    key: SigningKey,
}

impl std::fmt::Debug for SoftwareP256Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let spki = self.spki_der().unwrap_or_default();
        f.debug_struct("SoftwareP256Identity")
            .field("key_id", &key_id_from_spki(&spki))
            .finish_non_exhaustive()
    }
}

impl SoftwareP256Identity {
    /// A fresh key from the OS random source.
    pub fn generate() -> Result<Self, SeatAuthError> {
        for _ in 0..8 {
            let mut bytes = [0u8; 32];
            rand::rngs::SysRng
                .try_fill_bytes(&mut bytes)
                .map_err(|e| SeatAuthError::Key {
                    detail: format!("OS randomness unavailable: {e}"),
                })?;
            if let Ok(key) = SigningKey::from_slice(&bytes) {
                return Ok(Self { key });
            }
        }
        Err(SeatAuthError::Key {
            detail: "could not draw a valid P-256 scalar".into(),
        })
    }

    /// Loads a PKCS#8 DER private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, SeatAuthError> {
        SigningKey::from_pkcs8_der(der)
            .map(|key| Self { key })
            .map_err(|e| SeatAuthError::Key {
                detail: format!("bad PKCS#8 P-256 key: {e}"),
            })
    }

    /// The private key as PKCS#8 DER, for the host's keychain.
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, SeatAuthError> {
        self.key
            .to_pkcs8_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|e| SeatAuthError::Key {
                detail: format!("encoding PKCS#8: {e}"),
            })
    }
}

impl P256Signer for SoftwareP256Identity {
    fn spki_der(&self) -> Result<Vec<u8>, SeatAuthError> {
        self.key
            .verifying_key()
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|e| SeatAuthError::Key {
                detail: format!("encoding SPKI DER: {e}"),
            })
    }

    fn sign_prehash_or_msg(&self, message: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
        let sig: Signature = self
            .key
            .try_sign(message)
            .map_err(|e| SeatAuthError::Signer {
                detail: e.to_string(),
            })?;
        Ok(sig.to_der().as_bytes().to_vec())
    }
}

/// The signing callback an [`ExternalP256Signer`] wraps.
pub type ExternalSignFn = dyn Fn(&[u8]) -> Result<Vec<u8>, SeatAuthError> + Send + Sync;

/// A hardware-held key behind a host callback (Secure Enclave, Android Keystore): its public
/// key is known up front and every signature is produced by the callback.
pub struct ExternalP256Signer {
    spki_der: Vec<u8>,
    sign: Box<ExternalSignFn>,
}

impl std::fmt::Debug for ExternalP256Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalP256Signer")
            .field("key_id", &key_id_from_spki(&self.spki_der))
            .finish_non_exhaustive()
    }
}

impl ExternalP256Signer {
    /// Wraps `sign` for the key whose public half is `public_key` (SPKI DER or SEC1 point).
    pub fn new(public_key: &[u8], sign: Box<ExternalSignFn>) -> Result<Self, SeatAuthError> {
        Ok(Self {
            spki_der: normalize_spki_der(public_key)?,
            sign,
        })
    }
}

impl P256Signer for ExternalP256Signer {
    fn spki_der(&self) -> Result<Vec<u8>, SeatAuthError> {
        Ok(self.spki_der.clone())
    }

    fn sign_prehash_or_msg(&self, message: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
        (self.sign)(message)
    }
}

/// A signer with its normalised SPKI and key ID resolved once. Every signature it returns is
/// DER and checked against the SPKI before it leaves, so a faulty keystore never puts a bad
/// signature on the wire.
#[derive(Clone)]
pub struct ControllerKey {
    signer: Arc<dyn P256Signer>,
    spki_der: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for ControllerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerKey")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ControllerKey {
    /// Resolves `signer`'s public key.
    pub fn new(signer: Arc<dyn P256Signer>) -> Result<Self, SeatAuthError> {
        let spki_der = normalize_spki_der(&signer.spki_der()?)?;
        let key_id = key_id_from_spki(&spki_der);
        Ok(Self {
            signer,
            spki_der,
            key_id,
        })
    }

    /// `p256:<64-hex>`.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The SPKI DER.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki_der
    }

    /// The SPKI DER, base64.
    #[must_use]
    pub fn spki_b64(&self) -> String {
        B64.encode(&self.spki_der)
    }

    /// The underlying signer.
    #[must_use]
    pub fn signer(&self) -> &Arc<dyn P256Signer> {
        &self.signer
    }

    /// Signs `message`, returning a verified DER signature.
    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
        let raw = self.signer.sign_prehash_or_msg(message)?;
        let der = normalize_signature_der(&raw)?;
        verify_signature(&self.spki_der, message, &der).map_err(|e| SeatAuthError::Signer {
            detail: format!("the signer returned a signature its own key rejects: {e}"),
        })?;
        Ok(der)
    }

    /// Signs `message`, returning a verified base64 DER signature.
    pub fn sign_b64(&self, message: &str) -> Result<String, SeatAuthError> {
        Ok(B64.encode(self.sign_der(message.as_bytes())?))
    }
}

fn single_line(field: &str, value: &str) -> Result<(), SeatAuthError> {
    if value.contains(['\n', '\r']) {
        return Err(invalid(format!("{field} must not contain a line break")));
    }
    Ok(())
}

fn required(field: &str, value: &str) -> Result<(), SeatAuthError> {
    single_line(field, value)?;
    if value.trim().is_empty() {
        return Err(invalid(format!("{field} must not be empty")));
    }
    Ok(())
}

/// What a controller asks a host's seat for, before it is signed.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct SeatSessionParams {
    pub target_daemon: String,
    pub target_seat: String,
    pub requested_caps: SeatCapabilities,
    pub viewer_vo_pin: String,
    pub viewer_vi_pin: String,
    pub issued_at_unix_s: i64,
    /// Lifetime in seconds, `1..=60`.
    pub ttl_s: i64,
}

/// The signed, 60-second, single-use request a controller sends to open a seat session.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct SeatSessionRequest {
    pub version: u32,
    pub controller_key_id: String,
    pub controller_spki_b64: String,
    pub target_daemon: String,
    pub target_seat: String,
    pub requested_caps: SeatCapabilities,
    pub viewer_vo_pin: String,
    pub viewer_vi_pin: String,
    pub nonce: String,
    pub issued_at_unix_s: i64,
    pub expires_at_unix_s: i64,
    pub signature_b64: String,
}

impl SeatSessionRequest {
    /// The canonical `sw-seat-session-v1` message.
    #[must_use]
    pub fn signing_message(&self) -> String {
        format!(
            "{SEAT_SESSION_DOMAIN}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            self.controller_key_id,
            self.target_daemon,
            self.target_seat,
            self.requested_caps.caps_csv(),
            self.viewer_vo_pin,
            self.viewer_vi_pin,
            self.nonce,
            self.issued_at_unix_s,
            self.expires_at_unix_s,
        )
    }

    /// Builds and signs a request with a fresh nonce.
    pub fn sign(key: &ControllerKey, params: SeatSessionParams) -> Result<Self, SeatAuthError> {
        if !(1..=SEAT_SESSION_MAX_TTL_S).contains(&params.ttl_s) {
            return Err(invalid(format!(
                "ttl_s must be 1..={SEAT_SESSION_MAX_TTL_S}, got {}",
                params.ttl_s
            )));
        }
        let mut req = Self {
            version: SEAT_SESSION_VERSION,
            controller_key_id: key.key_id().to_owned(),
            controller_spki_b64: key.spki_b64(),
            target_daemon: params.target_daemon,
            target_seat: params.target_seat,
            requested_caps: params.requested_caps,
            viewer_vo_pin: params.viewer_vo_pin,
            viewer_vi_pin: params.viewer_vi_pin,
            nonce: random_nonce_hex()?,
            issued_at_unix_s: params.issued_at_unix_s,
            expires_at_unix_s: params.issued_at_unix_s.saturating_add(params.ttl_s),
            signature_b64: String::new(),
        };
        req.check_fields()?;
        req.signature_b64 = key.sign_b64(&req.signing_message())?;
        Ok(req)
    }

    fn check_fields(&self) -> Result<(), SeatAuthError> {
        required("target_daemon", &self.target_daemon)?;
        required("target_seat", &self.target_seat)?;
        required("nonce", &self.nonce)?;
        single_line("viewer_vo_pin", &self.viewer_vo_pin)?;
        single_line("viewer_vi_pin", &self.viewer_vi_pin)?;
        required("controller_key_id", &self.controller_key_id)?;
        if self.requested_caps.caps_csv().is_empty() {
            return Err(invalid("requested_caps must name at least one capability"));
        }
        let ttl = self.expires_at_unix_s.saturating_sub(self.issued_at_unix_s);
        if !(1..=SEAT_SESSION_MAX_TTL_S).contains(&ttl) {
            return Err(invalid(format!(
                "a seat session request lives 1..={SEAT_SESSION_MAX_TTL_S} s, this one {ttl} s"
            )));
        }
        Ok(())
    }

    /// Verifies the version, fields, lifetime, key ID and signature; with `now_unix_s`, also
    /// that the request is live within [`SEAT_CLOCK_SKEW_S`].
    pub fn verify(&self, now_unix_s: Option<i64>) -> Result<(), SeatAuthError> {
        if self.version != SEAT_SESSION_VERSION {
            return Err(invalid(format!("unsupported version {}", self.version)));
        }
        self.check_fields()?;
        if let Some(now) = now_unix_s
            && (now.saturating_add(SEAT_CLOCK_SKEW_S) < self.issued_at_unix_s
                || now.saturating_sub(SEAT_CLOCK_SKEW_S) > self.expires_at_unix_s)
        {
            return Err(SeatAuthError::Verify {
                detail: "the seat session request is not live".into(),
            });
        }
        verify_b64(
            &self.controller_key_id,
            &self.controller_spki_b64,
            &self.signing_message(),
            &self.signature_b64,
        )
    }
}

/// The canonical `sw-seat-pair-v1` redemption message.
#[must_use]
pub fn pair_redeem_message(token: &str, controller_key_id: &str, timestamp_unix_s: i64) -> String {
    format!("{SEAT_PAIR_DOMAIN}\n{token}\n{controller_key_id}\n{timestamp_unix_s}")
}

/// The signed body of `POST /v1/devices/seat/redeem`.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct SeatPairRedeemRequest {
    pub token: String,
    pub controller_key_id: String,
    pub controller_spki_b64: String,
    pub label: String,
    pub timestamp_unix_s: i64,
    pub signature_b64: String,
}

impl SeatPairRedeemRequest {
    /// Signs a redemption of `token` under `label` at `timestamp_unix_s`.
    pub fn sign(
        key: &ControllerKey,
        token: &str,
        label: &str,
        timestamp_unix_s: i64,
    ) -> Result<Self, SeatAuthError> {
        required("token", token)?;
        single_line("label", label)?;
        let message = pair_redeem_message(token, key.key_id(), timestamp_unix_s);
        Ok(Self {
            token: token.to_owned(),
            controller_key_id: key.key_id().to_owned(),
            controller_spki_b64: key.spki_b64(),
            label: label.to_owned(),
            timestamp_unix_s,
            signature_b64: key.sign_b64(&message)?,
        })
    }

    /// Verifies the key ID and signature.
    pub fn verify(&self) -> Result<(), SeatAuthError> {
        required("token", &self.token)?;
        verify_b64(
            &self.controller_key_id,
            &self.controller_spki_b64,
            &pair_redeem_message(&self.token, &self.controller_key_id, self.timestamp_unix_s),
            &self.signature_b64,
        )
    }
}

/// The canonical `sw-seat-lockdown-v1` engage message.
#[must_use]
pub fn seat_lockdown_message(controller_key_id: &str, timestamp_unix_s: i64) -> String {
    format!("{SEAT_LOCKDOWN_DOMAIN}\n{controller_key_id}\n{timestamp_unix_s}")
}

/// The canonical `sw-seat-access-request-v1` message.
#[must_use]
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

/// The signed body of a remote controller's `POST /v1/devices/seat/lockdown`. A remote
/// controller may only engage a lockdown; only the host's local socket clears one.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct SeatLockdownRequest {
    pub locked: bool,
    pub controller_spki_b64: String,
    pub timestamp_unix_s: i64,
    pub signature_b64: String,
}

impl SeatLockdownRequest {
    /// Signs an engage (`locked: true`) by `key` at `timestamp_unix_s`.
    pub fn sign(key: &ControllerKey, timestamp_unix_s: i64) -> Result<Self, SeatAuthError> {
        let message = seat_lockdown_message(key.key_id(), timestamp_unix_s);
        Ok(Self {
            locked: true,
            controller_spki_b64: key.spki_b64(),
            timestamp_unix_s,
            signature_b64: key.sign_b64(&message)?,
        })
    }

    /// Verifies the signature against the SPKI's own key ID.
    pub fn verify(&self) -> Result<(), SeatAuthError> {
        if !self.locked {
            return Err(invalid("a signed lockdown only engages (locked: true)"));
        }
        let key_id = key_id_from_spki(&decode_b64(&self.controller_spki_b64, "controller SPKI")?);
        verify_b64(
            &key_id,
            &self.controller_spki_b64,
            &seat_lockdown_message(&key_id, self.timestamp_unix_s),
            &self.signature_b64,
        )
    }
}

/// The canonical `sw-tailnet-bind-v1` message. `method` is upper-cased.
#[must_use]
pub fn tailnet_bind_message(
    method: &str,
    path_and_query: &str,
    timestamp_unix_s: i64,
    exporter: &[u8],
) -> String {
    format!(
        "{TAILNET_BIND_DOMAIN}\n{}\n{path_and_query}\n{timestamp_unix_s}\n{}",
        method.to_ascii_uppercase(),
        lowercase_hex(exporter)
    )
}

/// The four Tailnet dual-evidence headers for one request.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, uniffi::Record)]
pub struct TailnetBindHeaders {
    pub key_id: String,
    pub spki_b64: String,
    pub timestamp_unix_s: i64,
    pub signature_b64: String,
}

impl TailnetBindHeaders {
    /// Signs one request's binding to the TLS exporter.
    pub fn sign(
        key: &ControllerKey,
        method: &str,
        path_and_query: &str,
        timestamp_unix_s: i64,
        exporter: &[u8],
    ) -> Result<Self, SeatAuthError> {
        required("method", method)?;
        required("path_and_query", path_and_query)?;
        let message = tailnet_bind_message(method, path_and_query, timestamp_unix_s, exporter);
        Ok(Self {
            key_id: key.key_id().to_owned(),
            spki_b64: key.spki_b64(),
            timestamp_unix_s,
            signature_b64: key.sign_b64(&message)?,
        })
    }

    /// The headers as `(name, value)` pairs, in a fixed order.
    #[must_use]
    pub fn to_headers(&self) -> Vec<(&'static str, String)> {
        vec![
            (HEADER_CLIENT_KEY_ID, self.key_id.clone()),
            (HEADER_CLIENT_SPKI, self.spki_b64.clone()),
            (HEADER_CLIENT_TIMESTAMP, self.timestamp_unix_s.to_string()),
            (HEADER_CLIENT_BIND_SIG, self.signature_b64.clone()),
        ]
    }

    /// Verifies the binding against the server's own view of the exporter.
    pub fn verify(
        &self,
        method: &str,
        path_and_query: &str,
        exporter: &[u8],
    ) -> Result<(), SeatAuthError> {
        verify_b64(
            &self.key_id,
            &self.spki_b64,
            &tailnet_bind_message(method, path_and_query, self.timestamp_unix_s, exporter),
            &self.signature_b64,
        )
    }
}

/// The controller key ID of an SPKI DER (or SEC1 point).
#[uniffi::export]
pub fn seat_key_id_from_public_key(public_key: Vec<u8>) -> Result<String, SeatAuthError> {
    Ok(key_id_from_spki(&normalize_spki_der(&public_key)?))
}

/// Parses an `sw://pair?...` URI.
#[uniffi::export]
pub fn parse_seat_pair_uri(uri: String) -> Result<SeatPairUri, SeatAuthError> {
    SeatPairUri::parse(&uri)
}

/// Formats an `sw://pair?...` URI.
#[uniffi::export]
pub fn format_seat_pair_uri(uri: SeatPairUri) -> String {
    uri.format()
}

/// The sorted, comma-joined enabled capability names.
#[uniffi::export]
pub fn seat_caps_csv(caps: SeatCapabilities) -> String {
    caps.caps_csv()
}

/// The sovereignty check of a relay descriptor (no public n0 relays, https only).
#[uniffi::export]
pub fn validate_relay_descriptor(relay: RelayDescriptor) -> Result<(), SeatAuthError> {
    relay.validate(false)
}

#[cfg(test)]
mod tests;
