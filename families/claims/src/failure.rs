//! Reasons, persistence classes, and next-action hints for `forge-family-claims`.

use sw_claims::ClaimError;
use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

pub mod reason {
    use sw_kernel_types::next::{Hint, hint};
    use sw_kernel_types::reason::{Class, Reason, permanent};

    pub const SW_CLAIM_TYPE_UNKNOWN: Reason = Reason::new("SW_CLAIM_TYPE_UNKNOWN");
    pub const SW_CLAIM_INVALID: Reason = Reason::new("SW_CLAIM_INVALID");
    pub const SW_CLAIM_WALK_UNKNOWN: Reason = Reason::new("SW_CLAIM_WALK_UNKNOWN");
    pub const SW_CLAIM_WALK_ARGUMENT: Reason = Reason::new("SW_CLAIM_WALK_ARGUMENT");

    pub const CLASSES: &[Class] = &[
        permanent(SW_CLAIM_TYPE_UNKNOWN),
        permanent(SW_CLAIM_INVALID),
        permanent(SW_CLAIM_WALK_UNKNOWN),
        permanent(SW_CLAIM_WALK_ARGUMENT),
    ];

    pub const HINTS: &[Hint] = &[
        hint(
            "SW_CLAIM_TYPE_UNKNOWN",
            "Read the claims View or the modules View for registered claim types, then call claims.assert.v1 again.",
        ),
        hint(
            "SW_CLAIM_INVALID",
            "Check the subject, type, and object against sw://views/registry?capability=claims.assert.v1 and call again.",
        ),
        hint(
            "SW_CLAIM_WALK_UNKNOWN",
            "Read the claims View, machine-summary View, or work View, or pass a registered walk name to claims-walk.",
        ),
        hint(
            "SW_CLAIM_WALK_ARGUMENT",
            "Pass valid walk query arguments such as root, depth, or types when reading the claims-walk or work View.",
        ),
    ];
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
                EffectError::new(Code::Failed, reason::SW_CLAIM_TYPE_UNKNOWN, message)
            }
            Failure::Invalid(message) => {
                EffectError::new(Code::Failed, reason::SW_CLAIM_INVALID, message)
            }
        }
    }
}
