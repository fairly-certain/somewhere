//! What a provider answers when it does not perform a call: a typed refusal before any
//! effect, an outcome the provider cannot state after it may have had its effect, or its
//! own failure. Each becomes the kernel's [`EffectError`] with the contract's code.

use serde::Serialize;
use sw_kernel_types::{Code, EffectError, OperationId, Reason};

use crate::identity::Action;

/// The reasons every provider refuses with, in the same words.
pub mod reason {
    use sw_kernel_types::Reason;

    /// An action the instance does not serve, naming the action and the constraint.
    pub const SW_PROVIDER_ACTION_UNSUPPORTED: Reason =
        Reason::new("SW_PROVIDER_ACTION_UNSUPPORTED");
    /// A delete or transition of a resource whose Generation is no longer the one read.
    pub const SW_PROVIDER_TARGET_CHANGED: Reason = Reason::new("SW_PROVIDER_TARGET_CHANGED");
    /// A delete or transition of a resource the inventory does not list.
    pub const SW_PROVIDER_TARGET_ABSENT: Reason = Reason::new("SW_PROVIDER_TARGET_ABSENT");
    /// An attempt already used for a different request.
    pub const SW_PROVIDER_KEY_CONFLICT: Reason = Reason::new("SW_PROVIDER_KEY_CONFLICT");
    /// A create of a name another attempt's resource holds.
    pub const SW_PROVIDER_RESOURCE_EXISTS: Reason = Reason::new("SW_PROVIDER_RESOURCE_EXISTS");
    /// An action whose deadline passed before it began.
    pub const SW_PROVIDER_TIMEOUT: Reason = Reason::new("SW_PROVIDER_TIMEOUT");
    /// A call the instance refused at its rate or concurrency limit: an upstream HTTP 429, or
    /// more guest commands in flight than the instance or one machine admits. Nothing ran,
    /// and the same call may pass once the limit refills.
    pub const SW_PROVIDER_RATE_LIMITED: Reason = Reason::new("SW_PROVIDER_RATE_LIMITED");
    /// An instance's configuration its kind refuses.
    pub const SW_PROVIDER_CONFIGURATION: Reason = Reason::new("SW_PROVIDER_CONFIGURATION");
    /// The instance's credentials expired; nothing ran.
    pub const SW_PROVIDER_CREDENTIALS_EXPIRED: Reason =
        Reason::new("SW_PROVIDER_CREDENTIALS_EXPIRED");
    /// The instance failed to answer a read.
    pub const SW_PROVIDER_READ_FAILED: Reason = Reason::new("SW_PROVIDER_READ_FAILED");
    /// A provider's own failure.
    pub const SW_PROVIDER_FAILED: Reason = Reason::new("SW_PROVIDER_FAILED");
    /// A write to a resource another daemon owns, by a daemon that did not adopt it (F58).
    pub const SW_PROVIDER_OWNER_CONFLICT: Reason = Reason::new("SW_PROVIDER_OWNER_CONFLICT");
    /// A write by a daemon whose ownership a restored successor established (F58).
    pub const SW_PROVIDER_OWNER_REVOKED: Reason = Reason::new("SW_PROVIDER_OWNER_REVOKED");

    /// The next action of every provider reason (sw_kernel_types::next).
    pub const HINTS: &[sw_kernel_types::next::Hint] = &[
        sw_kernel_types::next::hint(
            "SW_PROVIDER_ACTION_UNSUPPORTED",
            "Read the providers View for what each instance serves, and the machines View for the instance the machine is on.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_TARGET_CHANGED",
            "Read the machines View for the machine's Generation now, then send the call again under a new key.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_TARGET_ABSENT",
            "Read the machines View for the machines each instance lists, and name one as provider/name as it shows.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_KEY_CONFLICT",
            "Send the different request under a new key, or retry the same call with the same key to read the Operation it named first.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_RESOURCE_EXISTS",
            "Read the machines View for the machine that holds the name, and choose another name or act on that one.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_TIMEOUT",
            "Read the machines View for the state it reached, then retry the same call with the same key.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_RATE_LIMITED",
            "Nothing ran. Read the providers View for the instance's quota, wait for its calls in flight to finish, then retry the same call with the same key.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_CONFIGURATION",
            "Read the providers View for the instance's configuration; the person fixes config.toml and checks it with sw config validate.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_CREDENTIALS_EXPIRED",
            "Read the accounts View for the credentials the instance needs; the person renews them, then retry the same call with the same key.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_READ_FAILED",
            "Retry the same call with the same key; the machines View keeps the last whole read.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_FAILED",
            "Read sw://views/operation?operation=<op_ID> for its journal, and note what you conclude on it with kernel.operation.note.v1.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_OWNER_CONFLICT",
            "Read the ownership View for the daemon that owns the machine, and act through that daemon; the person adopts it with machine.adopt.v1 if this daemon should own it.",
        ),
        sw_kernel_types::next::hint(
            "SW_PROVIDER_OWNER_REVOKED",
            "Read the ownership View on the restored daemon that took this daemon's ownership, and act through it; stop this daemon.",
        ),
    ];

    /// Every provider reason, for the test that lists them.
    pub const ALL: &[Reason] = &[
        SW_PROVIDER_ACTION_UNSUPPORTED,
        SW_PROVIDER_TARGET_CHANGED,
        SW_PROVIDER_TARGET_ABSENT,
        SW_PROVIDER_KEY_CONFLICT,
        SW_PROVIDER_RESOURCE_EXISTS,
        SW_PROVIDER_TIMEOUT,
        SW_PROVIDER_RATE_LIMITED,
        SW_PROVIDER_CONFIGURATION,
        SW_PROVIDER_CREDENTIALS_EXPIRED,
        SW_PROVIDER_READ_FAILED,
        SW_PROVIDER_FAILED,
        SW_PROVIDER_OWNER_CONFLICT,
        SW_PROVIDER_OWNER_REVOKED,
    ];
}

/// A refusal before any effect: the reason, the action and resource it concerns, and the
/// constraint that rules it out where one does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderRefusal {
    pub reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
    pub message: String,
}

impl ProviderRefusal {
    pub fn new(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            action: None,
            resource: None,
            constraint: None,
            message: message.into(),
        }
    }

    pub fn action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    pub fn resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    pub fn constraint(mut self, constraint: impl Into<String>) -> Self {
        self.constraint = Some(constraint.into());
        self
    }
}

/// Why a provider call did not answer with its result.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    /// Nothing ran.
    #[error("{} ({}): {}", .0.reason, .0.action.as_ref().map_or("", |a| a.as_str()), .0.message)]
    Refused(Box<ProviderRefusal>),
    /// The call may have had its effect and its answer was lost: a lost response, a
    /// deadline or a cancellation mid-action. The reconcile read of the same attempt
    /// resolves it.
    #[error(
        "{action} under {operation}: outcome unknown ({cause}); its reconcile read resolves it"
    )]
    OutcomeUnknown {
        action: Action,
        operation: OperationId,
        cause: String,
    },
    /// The provider's own failure, silent about any effect only for a read.
    #[error("{reason}: {message}")]
    Failed { reason: Reason, message: String },
}

impl ProviderError {
    /// A refusal of `action` for `reason`.
    pub fn refused(reason: Reason, action: Action, message: impl Into<String>) -> Self {
        ProviderError::from(ProviderRefusal::new(reason, message).action(action))
    }

    /// The refusal, when this is one.
    pub fn refusal(&self) -> Option<&ProviderRefusal> {
        match self {
            ProviderError::Refused(refusal) => Some(refusal.as_ref()),
            _ => None,
        }
    }

    /// The Forge reason.
    pub fn reason(&self) -> Reason {
        match self {
            ProviderError::Refused(refusal) => refusal.reason.clone(),
            ProviderError::OutcomeUnknown { .. } => sw_kernel_types::reason::SW_OUTCOME_UNKNOWN,
            ProviderError::Failed { reason, .. } => reason.clone(),
        }
    }

    /// The contract's code for it.
    pub fn code(&self) -> Code {
        match self {
            ProviderError::Refused(refusal) => match refusal.reason.as_str() {
                r if r == reason::SW_PROVIDER_ACTION_UNSUPPORTED.as_str() => {
                    Code::CapabilityUnsupported
                }
                r if r == reason::SW_PROVIDER_TIMEOUT.as_str() => Code::Timeout,
                r if r == reason::SW_PROVIDER_TARGET_CHANGED.as_str() => Code::StaleGeneration,
                r if r == reason::SW_PROVIDER_CREDENTIALS_EXPIRED.as_str() => {
                    Code::AuthenticationFailed
                }
                _ => Code::Failed,
            },
            ProviderError::OutcomeUnknown { .. } => Code::OutcomeUnknown,
            ProviderError::Failed { .. } => Code::Failed,
        }
    }

    /// Whether the same call may pass on its own later: the instance refused it at a limit
    /// that refills, so nothing ran and nothing about the call need change. An outcome
    /// unknown is never retryable here: its reconcile read resolves it.
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            ProviderError::Refused(refusal) if refusal.reason == reason::SW_PROVIDER_RATE_LIMITED
        )
    }
}

impl From<ProviderRefusal> for ProviderError {
    fn from(refusal: ProviderRefusal) -> Self {
        ProviderError::Refused(Box::new(refusal))
    }
}

impl From<ProviderError> for EffectError {
    fn from(error: ProviderError) -> Self {
        EffectError {
            code: error.code(),
            reason: error.reason(),
            message: error.to_string(),
            chain: Vec::new(),
            retryable: error.retryable(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_provider_reason_is_named_once() {
        let mut seen = std::collections::BTreeSet::new();
        for r in reason::ALL {
            assert!(r.as_str().starts_with("SW_PROVIDER_"), "{r}");
            assert!(seen.insert(r.as_str()), "{r} twice");
        }
    }

    #[test]
    fn a_provider_error_becomes_the_kernels_with_the_contracts_code() {
        let unsupported: EffectError = ProviderError::refused(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            Action::named("snapshot.memory"),
            "no memory snapshots",
        )
        .into();
        assert_eq!(unsupported.code, Code::CapabilityUnsupported);
        assert_eq!(unsupported.reason, reason::SW_PROVIDER_ACTION_UNSUPPORTED);
        let unknown: EffectError = ProviderError::OutcomeUnknown {
            action: Action::CREATE,
            operation: OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
            cause: "the answer was lost".into(),
        }
        .into();
        assert_eq!(unknown.code, Code::OutcomeUnknown);
        assert_eq!(unknown.reason, sw_kernel_types::reason::SW_OUTCOME_UNKNOWN);
        assert!(!unsupported.retryable && !unknown.retryable);
    }

    /// A rate-limited call ran nothing and may pass later: it is the one provider refusal
    /// marked retryable, it keeps its own reason under the code `failed`, and no crate
    /// classes it permanent, so a recurring read it refuses reads again.
    #[test]
    fn a_rate_limited_refusal_is_retryable_transient_and_keeps_its_reason() {
        let limited = ProviderError::from(
            ProviderRefusal::new(
                reason::SW_PROVIDER_RATE_LIMITED,
                "boat is at its limit of 8 commands in flight",
            )
            .action(Action::named("exec"))
            .resource("boat/int-9"),
        );
        assert!(limited.retryable());
        let error: EffectError = limited.into();
        assert_eq!(error.code, Code::Failed);
        assert_eq!(error.reason, reason::SW_PROVIDER_RATE_LIMITED);
        assert!(error.retryable);
        assert!(
            error
                .message
                .starts_with("SW_PROVIDER_RATE_LIMITED (exec): "),
            "{}",
            error.message
        );
        assert!(
            sw_kernel_types::reason::Classes::default()
                .of(&reason::SW_PROVIDER_RATE_LIMITED)
                .is_transient()
        );
        for other in reason::ALL {
            if *other == reason::SW_PROVIDER_RATE_LIMITED {
                continue;
            }
            let refused = ProviderError::refused(other.clone(), Action::CREATE, "refused");
            assert!(!refused.retryable(), "{other}");
        }
        let failed = ProviderError::Failed {
            reason: reason::SW_PROVIDER_RATE_LIMITED,
            message: "the provider's own failure".into(),
        };
        assert!(
            !failed.retryable(),
            "only a refusal states that nothing ran"
        );
    }

    #[test]
    fn every_provider_reason_has_one_hint() {
        let hinted: Vec<&str> = reason::HINTS.iter().map(|h| h.reason).collect();
        let listed: Vec<&str> = reason::ALL.iter().map(Reason::as_str).collect();
        assert_eq!(
            hinted, listed,
            "HINTS and ALL list the same reasons in order"
        );
    }
}
