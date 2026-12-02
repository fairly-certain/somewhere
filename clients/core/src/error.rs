//! The errors the core reports across the FFI.

/// Everything a core call can refuse with. A daemon refusal keeps the contract's
/// `ErrorResponse` body so the host decodes its actions with the generated types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum CoreError {
    /// Nothing answered on the socket, or the answer was lost.
    #[error("swd is not answering on {socket}: {detail}")]
    Unreachable { socket: String, detail: String },
    /// The daemon speaks a contract version this core cannot decode.
    #[error("the daemon speaks contract {offered}; this core speaks {supported}")]
    ContractUnsupported { offered: String, supported: u32 },
    /// The daemon answered with an `ErrorResponse`.
    #[error("{code}: {message}")]
    Refused {
        status: u16,
        code: String,
        reason: Option<String>,
        message: String,
        hint: Option<String>,
        body: String,
    },
    /// The registry View lists no such capability for this principal.
    #[error("unknown-capability: the daemon's registry lists no {capability}")]
    UnknownCapability { capability: String },
    /// The capability's schema document disagrees with the arguments or its digest.
    #[error("{capability}: {detail}")]
    SchemaMismatch { capability: String, detail: String },
    /// The key already names a persisted Intent for another capability or payload.
    #[error("the key {key} already names a {capability} Intent with other arguments")]
    KeyReused { key: String, capability: String },
    /// The store holds no Intent under the key.
    #[error("no Intent {key} is persisted")]
    UnknownIntent { key: String },
    /// An argument the host passed is not what the call takes.
    #[error("{detail}")]
    Invalid { detail: String },
    /// The daemon answered with something the contract does not describe.
    #[error("protocol: {detail}")]
    Protocol { detail: String },
    /// The local store failed.
    #[error("store: {detail}")]
    Store { detail: String },
}

impl CoreError {
    pub(crate) fn into_refusal(self) -> Option<crate::core::Refusal> {
        match self {
            CoreError::Refused {
                status,
                code,
                reason,
                message,
                hint,
                body,
            } => Some(crate::core::Refusal {
                status,
                code,
                reason,
                message,
                hint,
                body,
            }),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for CoreError {
    fn from(e: rusqlite::Error) -> Self {
        CoreError::Store {
            detail: e.to_string(),
        }
    }
}

impl From<sw_store::StoreError> for CoreError {
    fn from(e: sw_store::StoreError) -> Self {
        CoreError::Store {
            detail: format!("{} ({})", e, e.reason()),
        }
    }
}

impl From<sw_digest::CanonicalError> for CoreError {
    fn from(e: sw_digest::CanonicalError) -> Self {
        CoreError::Invalid {
            detail: e.to_string(),
        }
    }
}

pub type Result<T, E = CoreError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreachable_error_uses_swd_branding() {
        let err = CoreError::Unreachable {
            socket: "/tmp/sw-api.sock".into(),
            detail: "connection refused".into(),
        };
        let rendered = err.to_string();
        assert_eq!(
            rendered,
            "swd is not answering on /tmp/sw-api.sock: connection refused"
        );
        assert!(!rendered.contains("forged"));
    }

    #[test]
    fn refused_error_exposes_hint_directly() {
        let err = CoreError::Refused {
            status: 409,
            code: "busy".into(),
            reason: Some("SW_DAEMON_BUSY".into()),
            message: "machine is busy".into(),
            hint: Some("Wait for the active operation to settle.".into()),
            body: "{}".into(),
        };
        assert_eq!(err.to_string(), "busy: machine is busy");
        match err {
            CoreError::Refused { hint, .. } => {
                assert_eq!(
                    hint.as_deref(),
                    Some("Wait for the active operation to settle.")
                );
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }
}
