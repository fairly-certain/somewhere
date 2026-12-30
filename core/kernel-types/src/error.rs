//! The kernel's errors (rust-workspace.md, "Errors"). A [`Refusal`] is an answer: nothing
//! ran. An [`EffectError`] is what a provider's failure becomes at the kernel boundary.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::generation::GenerationMismatch;
use crate::reason::Reason;

/// The contract's `ErrorCode`, one variant per value. A new contract code fails to compile
/// the transport's mapping until the kernel has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Code {
    GatewayUnreachable,
    GatewayIncompatible,
    CodeRequired,
    AttemptSuperseded,
    AuthenticationFailed,
    Timeout,
    Failed,
    IntentConflict,
    StaleGeneration,
    LeaseHeld,
    DecisionDenied,
    DecisionPending,
    BudgetExceeded,
    OutcomeUnknown,
    AuthorityUnavailable,
    RestartLimit,
    WhenBusyRejected,
    NoCompensation,
    DelegationExpired,
    UnknownCapability,
    CapabilityUnsupported,
    DuplicateIdentity,
}

impl Code {
    /// Every code, in the contract's order.
    pub const ALL: [Code; 22] = [
        Code::GatewayUnreachable,
        Code::GatewayIncompatible,
        Code::CodeRequired,
        Code::AttemptSuperseded,
        Code::AuthenticationFailed,
        Code::Timeout,
        Code::Failed,
        Code::IntentConflict,
        Code::StaleGeneration,
        Code::LeaseHeld,
        Code::DecisionDenied,
        Code::DecisionPending,
        Code::BudgetExceeded,
        Code::OutcomeUnknown,
        Code::AuthorityUnavailable,
        Code::RestartLimit,
        Code::WhenBusyRejected,
        Code::NoCompensation,
        Code::DelegationExpired,
        Code::UnknownCapability,
        Code::CapabilityUnsupported,
        Code::DuplicateIdentity,
    ];

    /// The position in [`Code::ALL`]: an exhaustive match, so a new code fails to compile
    /// until `ALL` has it.
    pub const fn index(self) -> usize {
        match self {
            Code::GatewayUnreachable => 0,
            Code::GatewayIncompatible => 1,
            Code::CodeRequired => 2,
            Code::AttemptSuperseded => 3,
            Code::AuthenticationFailed => 4,
            Code::Timeout => 5,
            Code::Failed => 6,
            Code::IntentConflict => 7,
            Code::StaleGeneration => 8,
            Code::LeaseHeld => 9,
            Code::DecisionDenied => 10,
            Code::DecisionPending => 11,
            Code::BudgetExceeded => 12,
            Code::OutcomeUnknown => 13,
            Code::AuthorityUnavailable => 14,
            Code::RestartLimit => 15,
            Code::WhenBusyRejected => 16,
            Code::NoCompensation => 17,
            Code::DelegationExpired => 18,
            Code::UnknownCapability => 19,
            Code::CapabilityUnsupported => 20,
            Code::DuplicateIdentity => 21,
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        f.write_str(&text)
    }
}

/// A button that fixes or looks into a refusal, in the contract's `ErrorAction` shape:
/// `operation` opens an Operation, `view` opens a View with its arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Action {
    pub kind: String,
    /// The button's label.
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<crate::id::OperationId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

impl Action {
    /// A button that opens `view` with `arguments`.
    pub fn view(title: impl Into<String>, view: &str, arguments: serde_json::Value) -> Self {
        Self {
            kind: "view".into(),
            title: title.into(),
            operation: None,
            view: Some(view.to_owned()),
            arguments: Some(arguments),
        }
    }

    /// A button that opens `operation`.
    pub fn operation(title: impl Into<String>, operation: crate::id::OperationId) -> Self {
        Self {
            kind: "operation".into(),
            title: title.into(),
            operation: Some(operation),
            view: None,
            arguments: None,
        }
    }
}

/// `no-compensation`: the Operation an undo was asked of, its capability and the effect
/// that remains, which a client shows instead of claiming the effect was undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UndoRefused {
    pub operation: crate::id::OperationId,
    pub capability: crate::principal::CapabilityName,
    pub remaining_effect: String,
}

/// An answer that ran nothing, with the contract's code and the Forge reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[error("{code} ({reason}): {message}")]
pub struct Refusal {
    pub code: Code,
    pub reason: Reason,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a property of the refusal, alone
    pub retryable: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<Box<GenerationMismatch>>,
    /// The detail one kind of refusal carries beside its message.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub detail: Option<Box<RefusalDetail>>,
}

/// The detail a refusal of one kind carries, which the contract's `ErrorDetail` writes
/// under the member it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalDetail {
    /// `when-busy-rejected`: what was refused and why.
    WhenBusy(WhenBusyRefused),
    /// `no-compensation`: what an undo could not reverse.
    Undo(UndoRefused),
}

impl Refusal {
    /// What a `when-busy-rejected` refusal refused.
    pub fn when_busy(&self) -> Option<&WhenBusyRefused> {
        match self.detail.as_deref() {
            Some(RefusalDetail::WhenBusy(busy)) => Some(busy),
            _ => None,
        }
    }

    /// What a `no-compensation` refusal could not reverse.
    pub fn undo(&self) -> Option<&UndoRefused> {
        match self.detail.as_deref() {
            Some(RefusalDetail::Undo(undo)) => Some(undo),
            _ => None,
        }
    }
}

/// A steer or queue a running Operation's `when_busy` refuses: the Operation, its
/// capability, the `when_busy` it declares, and the Intent refused, `steer` or `queue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhenBusyRefused {
    pub operation: crate::id::OperationId,
    pub capability: crate::principal::CapabilityName,
    pub declared: crate::state::WhenBusy,
    pub refused: &'static str,
}

impl Refusal {
    /// A refusal with no hint, no actions and not retryable.
    pub fn new(code: Code, reason: Reason, message: impl Into<String>) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
            hint: None,
            retryable: false,
            actions: Vec::new(),
            generation: None,
            detail: None,
        }
    }

    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// `stale-generation` for a precondition that no longer holds.
    pub fn stale(mismatch: GenerationMismatch) -> Self {
        // A client holding another input schema is told so in words (S6).
        use crate::generation::Subject;
        let message = match mismatch.subject {
            Subject::SchemaIn => format!(
                "the capability's input schema is no longer {}",
                mismatch.expected
            ),
            Subject::Registry
            | Subject::RunRegistry
            | Subject::Bundle
            | Subject::SchemaOut
            | Subject::Recovery
            | Subject::Configuration
            | Subject::Resource
            | Subject::DaemonEpoch
            | Subject::Contract
            | Subject::Projection
            | Subject::Build
            | Subject::Policy
            | Subject::Prompt
            | Subject::Model => format!(
                "the {} Generation is no longer {}",
                mismatch.subject, mismatch.expected
            ),
        };
        Self {
            generation: Some(Box::new(mismatch)),
            ..Self::new(
                Code::StaleGeneration,
                crate::reason::SW_PRECONDITION_GENERATION,
                message,
            )
        }
    }
}

/// A provider's failure as the kernel records it. `chain` keeps the whole `source()` chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code} ({reason}): {message}")]
pub struct EffectError {
    pub code: Code,
    pub reason: Reason,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<String>,
    #[serde(default)]
    // ast-grep-ignore: no-new-state-flag -- ok(flag): a property of the error, alone
    pub retryable: bool,
}

impl EffectError {
    /// An error with no chain, not retryable.
    pub fn new(code: Code, reason: Reason, message: impl Into<String>) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
            chain: Vec::new(),
            retryable: false,
        }
    }

    /// A [`Code::Failed`] error with no chain and explicit `retryable`.
    pub fn failed(reason: Reason, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: Code::Failed,
            reason,
            message: message.into(),
            chain: Vec::new(),
            retryable,
        }
    }

    /// An error from `source`, with its whole chain.
    pub fn from_source(
        code: Code,
        reason: Reason,
        message: impl Into<String>,
        source: &dyn std::error::Error,
    ) -> Self {
        let mut chain = vec![source.to_string()];
        let mut next = source.source();
        while let Some(cause) = next {
            chain.push(cause.to_string());
            next = cause.source();
        }
        Self {
            code,
            reason,
            message: message.into(),
            chain,
            retryable: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_listed_once_at_its_index() {
        for (i, code) in Code::ALL.iter().enumerate() {
            assert_eq!(code.index(), i, "{code}");
        }
    }

    #[test]
    fn codes_are_the_contract_spelling() {
        assert_eq!(Code::IntentConflict.to_string(), "intent-conflict");
        assert_eq!(Code::NoCompensation.to_string(), "no-compensation");
        assert_eq!(
            serde_json::from_str::<Code>("\"outcome-unknown\"").unwrap(),
            Code::OutcomeUnknown
        );
    }

    #[test]
    fn an_effect_error_keeps_the_whole_chain() {
        #[derive(Debug, thiserror::Error)]
        #[error("container failed")]
        struct Outer(#[source] std::io::Error);
        let source = Outer(std::io::Error::other("socket closed"));
        let error = EffectError::from_source(
            Code::Failed,
            crate::reason::SW_EFFECT_FAILED,
            "start failed",
            &source,
        );
        assert_eq!(error.chain, ["container failed", "socket closed"]);
    }

    #[test]
    fn failed_sets_code_chain_and_retryable() {
        let error = EffectError::failed(crate::reason::SW_EFFECT_FAILED, "boom", true);
        assert_eq!(error.code, Code::Failed);
        assert_eq!(error.reason, crate::reason::SW_EFFECT_FAILED);
        assert_eq!(error.message, "boom");
        assert!(error.chain.is_empty());
        assert!(error.retryable);
    }
}
