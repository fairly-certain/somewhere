//! Everything the family refuses with, and its reasons: one table gives each reason its
//! constant, whether it can pass with nothing changed by the caller, and the next action it
//! names (sw_kernel_types::next), and one enum gives each failure its reason, message and retry
//! flag.
//!
//! No message carries a value of an account, a session or a secret: a refusal of the
//! arguments names an account or a field by name only, a store's refusal is the store's own
//! first line, and a sync's failure is the guest merge's own words.

use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

use crate::store::StoreError;

/// The family's own reasons, with no class: swd registers no classes for this family, so
/// the kernel answers each as it answers any unclassified reason, transient
/// (tests/reasons.json reads "unregistered"). A real classification changes what the kernel
/// answers, a behaviour change that is the owner's to make, in swd.
pub mod reason {
    sw_verb::reasons! {
        /// `accounts.set.v1` whose store refused the values.
        SW_ACCOUNT_STORE => "Unlock the store the message names, then the person sets the account again with accounts.set.v1.",
        /// `aws.login.v1` with no `aws.profile`: nothing can sign in.
        SW_AWS_PROFILE_NOT_CONFIGURED => "The person sets aws.profile and aws.login_command in config.toml, checks it with sw config validate, and logs in with aws.login.v1.",
        /// `aws.sync.v1` with a session STS did not accept.
        SW_AWS_SESSION_INVALID => "Read the aws View for the session; the person logs in again with aws.login.v1, as sw aws login does.",
        /// `aws.sync.v1` could not reach the guests.
        SW_AWS_SYNC_FAILED => "Read the aws View for the session and the machines View for the machines it reached; retry the same call with the same key once the session is valid.",
        /// `aws.sync.v1` on a daemon started without `--forge`.
        SW_AWS_SYNC_UNAVAILABLE => "The person copies the session with sw aws sync, which reaches the guests itself.",
        /// `gcloud.login.v1` on a host without gcloud.
        SW_GCLOUD_NOT_INSTALLED => "The person installs gcloud on the daemon's host, then logs in with gcloud.login.v1.",
        /// `secrets.sync.v1` found conflicting exported values for one variable across zsh startup files.
        SW_SECRETS_CONFLICT => "Keep one value for each secret name across .zshenv, .zprofile, and .zshrc, then run secrets.sync.v1 again.",
        /// `secrets.sync.v1` or `secrets.check.v1` could not read or write the shared secrets file.
        SW_SECRETS_SYNC_FAILED => "Check filesystem permissions on ~/.config/somewhere/secrets.env, then retry the same call with the same key.",
    }
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AccountsFailure {
    /// Arguments that do not read, for a verb that never decoded them: the reads and the
    /// logins accept anything, so nothing raises it.
    #[error("the arguments do not read: {}", .0.redacted())]
    Unreadable(#[from] Unreadable),
    #[error(r#"the arguments are {{"account": ID, "values": {{name: value}}, "secret": field}}"#)]
    SetArguments,
    #[error("no account {account:?} is known to Somewhere")]
    UnknownAccount { account: String },
    #[error("{}", no_field_message(account, allowed))]
    NoField {
        account: String,
        allowed: Vec<&'static str>,
    },
    #[error(
        "{field} is secret, and an Intent's arguments are kept in the log; name it as secret and answer the request for it"
    )]
    SecretInArguments { field: String },
    #[error("{}", no_secret_field_message(account, allowed))]
    NoSecretField {
        account: String,
        allowed: Vec<&'static str>,
    },
    #[error("no values given")]
    NoValues,
    /// `accounts.set.v1` with a secret, run outside the kernel's driver.
    #[error("a secret is asked for only as an interaction")]
    SecretOnlyAsked,
    #[error("{error}. Check that the {store} store is unlocked, then set the account again.")]
    Store {
        error: StoreError,
        store: &'static str,
    },
    /// A login, run outside the kernel's driver.
    #[error("a login runs only as an interaction")]
    LoginOnlyAsked,
    #[error("Set aws.profile and aws.login_command in config.toml.")]
    ProfileNotConfigured,
    #[error("gcloud is not installed, so nothing can sign in to Google Cloud.")]
    GcloudNotInstalled,
    #[error(
        r#"the arguments are {{"machine": name}} or {{"all": true}}, with an optional "dry_run""#
    )]
    SyncArguments,
    #[error("name one machine or all")]
    OneMachineOrAll,
    /// The session's own message.
    #[error("{0}")]
    SessionInvalid(String),
    #[error("no provider instance with guest execution is configured to copy the AWS session into")]
    SyncUnavailable,
    /// What stopped the guest merge, in its own words.
    #[error("{0}")]
    SyncFailed(String),
    #[error("conflicting exported assignments for {name}")]
    SecretsConflict { name: String },
    #[error("cannot access the shared secrets file: {0}")]
    SecretsSyncFailed(String),
}

fn no_field_message(account: &str, allowed: &[&'static str]) -> String {
    if allowed.is_empty() {
        format!("{account} has no field that can be set in values")
    } else {
        format!(
            "{account} has no field with that name; allowed fields are: {}",
            allowed.join(", ")
        )
    }
}

fn no_secret_field_message(account: &str, allowed: &[&'static str]) -> String {
    if allowed.is_empty() {
        format!("{account} has no secret field")
    } else {
        format!(
            "{account} has no secret field with that name (pass the field name, never the secret value); allowed secret fields are: {}",
            allowed.join(", ")
        )
    }
}

impl From<AccountsFailure> for EffectError {
    fn from(failure: AccountsFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let reason = match &failure {
            AccountsFailure::Unreadable(_)
            | AccountsFailure::SetArguments
            | AccountsFailure::UnknownAccount { .. }
            | AccountsFailure::NoField { .. }
            | AccountsFailure::SecretInArguments { .. }
            | AccountsFailure::NoSecretField { .. }
            | AccountsFailure::NoValues
            | AccountsFailure::SecretOnlyAsked
            | AccountsFailure::SyncArguments
            | AccountsFailure::OneMachineOrAll => kernel::SW_INTENT_ARGUMENTS,
            AccountsFailure::Store { .. } => reason::SW_ACCOUNT_STORE,
            AccountsFailure::LoginOnlyAsked => kernel::SW_EFFECT_FAILED,
            AccountsFailure::ProfileNotConfigured => reason::SW_AWS_PROFILE_NOT_CONFIGURED,
            AccountsFailure::GcloudNotInstalled => reason::SW_GCLOUD_NOT_INSTALLED,
            AccountsFailure::SessionInvalid(_) => reason::SW_AWS_SESSION_INVALID,
            AccountsFailure::SyncUnavailable => reason::SW_AWS_SYNC_UNAVAILABLE,
            AccountsFailure::SyncFailed(_) => reason::SW_AWS_SYNC_FAILED,
            AccountsFailure::SecretsConflict { .. } => reason::SW_SECRETS_CONFLICT,
            AccountsFailure::SecretsSyncFailed(_) => reason::SW_SECRETS_SYNC_FAILED,
        };
        EffectError {
            code: Code::Failed,
            reason,
            message: failure.to_string(),
            chain: Vec::new(),
            retryable: false,
        }
    }
}
