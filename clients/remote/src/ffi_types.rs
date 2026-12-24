//! Error types, hardware signer trait, and relay descriptor records for [`crate::ffi`].

use sw_client_core::CoreError;
use sw_client_core::seat_auth::{P256Signer, RelayDescriptor, SeatAuthError};

use crate::config::RemoteError;

/// Why a controller call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum RemoteFfiError {
    #[error("invalid input: {detail}")]
    Invalid { detail: String },
    #[error("controller key or signer failed: {detail}")]
    Signer { detail: String },
    #[error("could not connect: {detail}")]
    Connect { detail: String },
    #[error("transport error: {detail}")]
    Transport { detail: String },
    #[error("authentication refused ({reason}): {detail}")]
    AuthRefused { reason: String, detail: String },
    #[error("not connected: call connect_direct_https or connect_iroh first")]
    NotConnected,
    #[error("the daemon refused or failed: {detail}")]
    Daemon { detail: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for RemoteFfiError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Signer { detail: e.reason }
    }
}

impl From<SeatAuthError> for RemoteFfiError {
    fn from(e: SeatAuthError) -> Self {
        match e {
            SeatAuthError::Signer { .. } | SeatAuthError::Key { .. } => Self::Signer {
                detail: e.to_string(),
            },
            other => Self::Invalid {
                detail: other.to_string(),
            },
        }
    }
}

impl From<RemoteError> for RemoteFfiError {
    fn from(e: RemoteError) -> Self {
        match e {
            RemoteError::Revoked(detail) => Self::AuthRefused {
                reason: "SW_CLIENT_DEVICE_REVOKED".into(),
                detail,
            },
            RemoteError::TimedOut(d) => Self::Transport {
                detail: format!("timed out after {d:?}"),
            },
            RemoteError::Connect(detail) | RemoteError::StreamOpen(detail) => {
                Self::Transport { detail }
            }
            RemoteError::Core(core_err) => Self::from(*core_err),
            other => Self::Connect {
                detail: other.to_string(),
            },
        }
    }
}

fn is_auth_refusal_reason(reason: &str) -> bool {
    matches!(
        reason,
        "SW_CLIENT_DEVICE_REVOKED"
            | "SW_CLIENT_DEVICE_UNKNOWN"
            | "SW_CLIENT_DEVICE_FORBIDDEN"
            | "SW_SEAT_GRANT_REQUIRED"
            | "SW_SEAT_LOCKDOWN_ACTIVE"
            | "SW_SEAT_REQUEST_SIGNATURE"
    )
}

impl From<CoreError> for RemoteFfiError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::Invalid { detail } => Self::Invalid { detail },
            CoreError::Unreachable { detail, .. } => Self::Transport { detail },
            CoreError::Refused {
                status,
                reason,
                message,
                ..
            } if status == 401
                || status == 403
                || reason.as_deref().is_some_and(is_auth_refusal_reason) =>
            {
                Self::AuthRefused {
                    reason: reason.unwrap_or_else(|| format!("HTTP_{status}")),
                    detail: message,
                }
            }
            other => Self::Daemon {
                detail: other.to_string(),
            },
        }
    }
}

/// A hardware-held `P-256` key: Apple `SecureEnclave.P256.Signing.PrivateKey` or an Android
/// Keystore `secp256r1` key with `PURPOSE_SIGN` and `DIGEST_SHA256`.
#[uniffi::export(callback_interface)]
pub trait HardwareP256SignerFfi: Send + Sync {
    /// The public key as SPKI DER (or a 65-byte X9.63 / SEC1 uncompressed point).
    fn spki_der(&self) -> Result<Vec<u8>, RemoteFfiError>;
    /// ECDSA-P256-SHA256 over `message` (the keystore hashes): DER or raw 64-byte `r || s`.
    fn sign_message(&self, message: Vec<u8>) -> Result<Vec<u8>, RemoteFfiError>;
}

pub(crate) struct HardwareSigner(pub(crate) Box<dyn HardwareP256SignerFfi>);

impl P256Signer for HardwareSigner {
    fn spki_der(&self) -> Result<Vec<u8>, SeatAuthError> {
        self.0.spki_der().map_err(|e| SeatAuthError::Signer {
            detail: e.to_string(),
        })
    }

    fn sign_prehash_or_msg(&self, message: &[u8]) -> Result<Vec<u8>, SeatAuthError> {
        self.0
            .sign_message(message.to_vec())
            .map_err(|e| SeatAuthError::Signer {
                detail: e.to_string(),
            })
    }
}

/// A sovereign relay set for [`crate::ffi::RemoteSomewhereController::connect_iroh`].
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct RelayDescriptorFfi {
    pub urls: Vec<String>,
    pub admission_token: Option<String>,
    pub region: Option<String>,
}

impl From<RelayDescriptorFfi> for RelayDescriptor {
    fn from(r: RelayDescriptorFfi) -> Self {
        Self {
            urls: r.urls,
            admission_token: r.admission_token,
            region: r.region,
        }
    }
}
