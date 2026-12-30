//! Reasons, persistence classes, and next-action hints for `forge-family-claims`.

use sw_claims::ClaimError;
use sw_kernel_types::EffectError;
use sw_verb::Unreadable;

pub mod reason {
    sw_verb::reasons! {
        SW_CLAIM_TYPE_UNKNOWN: permanent => "Read the claims View or the modules View for registered claim types, then call claims.assert.v1 again.",
        SW_CLAIM_INVALID: permanent => "Check the subject, type, and object against sw://views/registry?capability=claims.assert.v1 and call again.",
        SW_CLAIM_WALK_UNKNOWN: permanent => "Read the claims View, machine-summary View, or work View, or pass a registered walk name to claims-walk.",
        SW_CLAIM_WALK_ARGUMENT: permanent => "Pass valid walk query arguments such as root, depth, or types when reading the claims-walk or work View.",
    }
}

#[derive(Debug)]
pub(crate) enum Failure {
    UnknownType(String),
    Invalid(String),
}

impl From<Unreadable> for Failure {
    fn from(error: Unreadable) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl From<ClaimError> for Failure {
    fn from(error: ClaimError) -> Self {
        match error {
            ClaimError::UnknownType { name } => {
                Self::UnknownType(format!("claim type {name:?} is not registered"))
            }
            other => Self::Invalid(other.to_string()),
        }
    }
}

impl From<Failure> for EffectError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::UnknownType(message) => {
                EffectError::failed(reason::SW_CLAIM_TYPE_UNKNOWN, message, false)
            }
            Failure::Invalid(message) => {
                EffectError::failed(reason::SW_CLAIM_INVALID, message, false)
            }
        }
    }
}
