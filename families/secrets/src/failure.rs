//! Typed errors and `SW_SECRET_*` wire reason codes for `sw-family-secrets`.
//!
//! No error message ever includes resolved secret bytes: refusals name only provider IDs,
//! binding names, kinds, or the first sanitized stderr line of a provider CLI.

use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

/// Wire reason codes and actionable hints for the secrets family.
pub mod reason {
    mod table {
        sw_verb::reasons! {
            /// A configured secret provider CLI is missing, unreachable, or misconfigured.
            SW_SECRET_PROVIDER_UNAVAILABLE: transient => "Read the secrets_providers View (`sw secrets providers`) to inspect provider health and install or sign in to the configured password manager.",
            /// A configured secret provider is currently locked and needs biometric or master unlock.
            SW_SECRET_PROVIDER_LOCKED: transient => "Unlock the password manager (for example 1Password desktop or `bw unlock`), then retry the same call with the same key.",
            /// The named secret binding does not exist in the caller's Context.
            SW_SECRET_BINDING_NOT_FOUND: permanent => "Read the secrets_bindings View (`sw secrets bindings`) for available binding names, or create one with `secrets.bind.v1`.",
            /// A binding resolved to a different secret kind than the caller requested.
            SW_SECRET_KIND_MISMATCH: permanent => "Check the binding's `kind` in `sw secrets bindings` and reference a binding matching the required kind (for example `otp` or `secret`).",
            /// The binding's policy is set to `deny`.
            SW_SECRET_DENIED: permanent => "The binding policy is `deny`; update its policy with `secrets.bind.v1` or in config.toml if access should be permitted.",
            /// Could not persist a secret binding change to host configuration.
            SW_SECRET_CONFIG_FAILED: transient => "Check permissions on ~/.config/somewhere/secrets.toml, then retry the same call with the same key.",
            /// A command executed via `secrets.run.v1` failed to spawn or could not run.
            SW_SECRET_RUN_FAILED: transient => "Check that the requested command exists on the host PATH, then retry the same call with the same key.",
            /// Storing a secret value requires a direct interactive person session (never a delegated agent run).
            SW_INTERACTIVE_ONLY: permanent => "Run `sw secrets store` interactively as the local user or paste the credential in Somewhere Desktop.",
        }
    }

    pub use table::{
        HINTS, SW_INTERACTIVE_ONLY, SW_SECRET_BINDING_NOT_FOUND, SW_SECRET_CONFIG_FAILED,
        SW_SECRET_DENIED, SW_SECRET_KIND_MISMATCH, SW_SECRET_PROVIDER_LOCKED,
        SW_SECRET_PROVIDER_UNAVAILABLE, SW_SECRET_RUN_FAILED,
    };

    /// Context isolation refusal reason shared with `families/access` and `daemon/swd/src/hints.rs`.
    pub const SW_CONTEXT_BOUNDARY_VIOLATION: sw_kernel_types::Reason =
        sw_kernel_types::Reason::new("SW_CONTEXT_BOUNDARY_VIOLATION");

    /// Persistence classes for every secrets reason.
    pub const CLASSES: &[sw_kernel_types::reason::Class] = {
        use sw_kernel_types::reason::{permanent, transient};
        &[
            transient(SW_SECRET_PROVIDER_UNAVAILABLE),
            transient(SW_SECRET_PROVIDER_LOCKED),
            permanent(SW_SECRET_BINDING_NOT_FOUND),
            permanent(SW_SECRET_KIND_MISMATCH),
            permanent(SW_SECRET_DENIED),
            transient(SW_SECRET_CONFIG_FAILED),
            transient(SW_SECRET_RUN_FAILED),
            permanent(SW_INTERACTIVE_ONLY),
            permanent(SW_CONTEXT_BOUNDARY_VIOLATION),
        ]
    };

    const _: () = assert!(CLASSES.len() == table::CLASSES.len() + 1);
}

/// Errors returned by a [`crate::provider::SecretProvider`] or [`crate::resolver::SecretsRegistry`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("secret provider {provider:?} is unavailable: {message}")]
    ProviderUnavailable { provider: String, message: String },
    #[error("secret provider {provider:?} is locked: {message}")]
    ProviderLocked { provider: String, message: String },
    #[error("no secret binding named {binding:?} in context {context:?}")]
    BindingNotFound { context: String, binding: String },
    #[error("secret binding {binding:?} is kind {actual}, expected {expected}")]
    KindMismatch {
        binding: String,
        expected: &'static str,
        actual: &'static str,
    },
    #[error("secret binding {binding:?} is denied by policy")]
    Denied { binding: String },
    #[error("secret binding {binding:?} cannot cross context boundary {context:?}")]
    ContextViolation { context: String, binding: String },
}

/// Verb-level failures for `sw-family-secrets`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SecretsFailure {
    #[error("the arguments do not read: {}", .0.redacted())]
    Unreadable(#[from] Unreadable),
    #[error("{0}")]
    InvalidArguments(String),
    #[error("{0}")]
    Secret(#[from] SecretError),
    #[error("cannot update secret binding configuration: {0}")]
    Config(String),
    #[error("cannot execute command with secret bindings: {0}")]
    Run(String),
    #[error(
        "secrets.store.v1 requires a direct interactive person session (delegated runs are not permitted)"
    )]
    InteractiveOnly,
}

impl From<SecretsFailure> for EffectError {
    fn from(failure: SecretsFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let (reason, retryable) = match &failure {
            SecretsFailure::Unreadable(_) | SecretsFailure::InvalidArguments(_) => {
                (kernel::SW_INTENT_ARGUMENTS, false)
            }
            SecretsFailure::Secret(SecretError::ProviderUnavailable { .. }) => {
                (reason::SW_SECRET_PROVIDER_UNAVAILABLE, true)
            }
            SecretsFailure::Secret(SecretError::ProviderLocked { .. }) => {
                (reason::SW_SECRET_PROVIDER_LOCKED, true)
            }
            SecretsFailure::Secret(SecretError::BindingNotFound { .. }) => {
                (reason::SW_SECRET_BINDING_NOT_FOUND, false)
            }
            SecretsFailure::Secret(SecretError::KindMismatch { .. }) => {
                (reason::SW_SECRET_KIND_MISMATCH, false)
            }
            SecretsFailure::Secret(SecretError::Denied { .. }) => (reason::SW_SECRET_DENIED, false),
            SecretsFailure::Secret(SecretError::ContextViolation { .. }) => {
                (reason::SW_CONTEXT_BOUNDARY_VIOLATION, false)
            }
            SecretsFailure::Config(_) => (reason::SW_SECRET_CONFIG_FAILED, true),
            SecretsFailure::Run(_) => (reason::SW_SECRET_RUN_FAILED, true),
            SecretsFailure::InteractiveOnly => (reason::SW_INTERACTIVE_ONLY, false),
        };
        EffectError {
            code: Code::Failed,
            reason,
            message: failure.to_string(),
            retryable,
            chain: Vec::new(),
        }
    }
}
