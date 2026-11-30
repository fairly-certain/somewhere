//! Everything the family refuses with, and its reasons: one table gives each reason its
//! constant, whether it can pass with nothing changed by the caller, and the next action it
//! names (sw_kernel_types::next), and one enum gives each failure of the family's effects its
//! reason, message and retry flag. The broker's answers ([`crate::Access::decide`]) read the
//! same reasons.
//!
//! A message names what the call named, a machine, a principal, a destination, a method or a
//! path, and never a secret: the secret's failures name its account, where it is kept.

use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

use crate::destination::Invalid;
use crate::principal::NotAPrincipal;

/// The family's own reasons.
pub mod reason {
    mod table {
        sw_verb::reasons! {
            /// A grant, a revoke or a request names a destination `access.yaml` does not configure.
            SW_ACCESS_DESTINATION_UNKNOWN: permanent => "Read the access View for the destinations granted, or the person adds the destination to access.yaml beside config.toml and restarts swd, then grant it with access.grant.v1.",
            /// A grant asks for a method or a path its destination does not allow.
            SW_ACCESS_WIDENED: permanent => "Grant only the methods and paths the destination allows: leave methods and paths out of access.grant.v1 to take all of the destination's.",
            /// A grant names a machine that has no broker channel.
            SW_ACCESS_NO_CHANNEL: permanent => "Read the machines View for a machine whose row names a channel; a machine made before brokered access was configured, or on an instance whose kind takes none, is made again with machine.create.v1.",
            /// The destination's secret could not be read from where the person keeps it.
            SW_ACCESS_SECRET: transient => "Read the accounts View for the destination's account; the person stores its secret with accounts.set.v1 or sets its environment variable for swd, then retry the same call with the same key.",
            /// A request from a principal that holds no grant of its destination.
            SW_ACCESS_NOT_GRANTED: permanent => "Grant the machine the destination with access.grant.v1, then send the request again.",
            /// A request on a socket that is no longer its machine's, or under a grant made for an
            /// earlier machine of the same name.
            SW_ACCESS_EPOCH: permanent => "Read the access View: a machine made again or made from a capture holds no grant of the one before it; grant it with access.grant.v1, and send requests only on the socket open for the machine now.",
            /// A request whose method the grant does not allow.
            SW_ACCESS_METHOD: permanent => "Read the access View for the methods the grant allows; grant the method with access.grant.v1 if the destination allows it.",
            /// A request whose path the grant does not allow.
            SW_ACCESS_PATH: permanent => "Read the access View for the paths the grant allows; grant the path with access.grant.v1 if the destination allows it.",
            /// A request that carries its own credential header, which the broker never forwards.
            SW_ACCESS_CREDENTIAL_SENT: permanent => "Send the request again without an Authorization, PRIVATE-TOKEN, X-ApiKey or x-api-key header: the broker adds the credential itself; read the access View for the machine's refusals.",
            /// The broker could not answer: `sw-broker` is down or `swd` did not answer it.
            SW_ACCESS_BROKER: transient => "Read the readiness View for the broker step; swd starts sw-broker again, so send the request again once the step passes.",
            /// The destination did not answer the broker.
            SW_ACCESS_UPSTREAM: transient => "The destination did not answer the broker: read the access View for the destination's last use, then send the request again.",
        }
    }

    pub use table::{
        HINTS, SW_ACCESS_BROKER, SW_ACCESS_CREDENTIAL_SENT, SW_ACCESS_DESTINATION_UNKNOWN,
        SW_ACCESS_EPOCH, SW_ACCESS_METHOD, SW_ACCESS_NO_CHANNEL, SW_ACCESS_NOT_GRANTED,
        SW_ACCESS_PATH, SW_ACCESS_SECRET, SW_ACCESS_UPSTREAM, SW_ACCESS_WIDENED,
    };

    /// A machine or principal bound to a context requested a destination outside that context's
    /// allowlist or owned by another isolated context.
    ///
    /// Its `Hint` is registered by `daemon/swd/src/hints.rs` so `swd`'s hint uniqueness
    /// check (`hints.twice().is_empty()`) does not reject a duplicate entry.
    pub const SW_CONTEXT_BOUNDARY_VIOLATION: sw_kernel_types::Reason =
        sw_kernel_types::Reason::new("SW_CONTEXT_BOUNDARY_VIOLATION");

    /// Persistence classes for every access reason, including [`SW_CONTEXT_BOUNDARY_VIOLATION`].
    pub const CLASSES: &[sw_kernel_types::reason::Class] = {
        use sw_kernel_types::reason::{Class, permanent, transient};
        const LIST: &[Class] = &[
            permanent(SW_ACCESS_DESTINATION_UNKNOWN),
            permanent(SW_ACCESS_WIDENED),
            permanent(SW_ACCESS_NO_CHANNEL),
            transient(SW_ACCESS_SECRET),
            permanent(SW_ACCESS_NOT_GRANTED),
            permanent(SW_ACCESS_EPOCH),
            permanent(SW_ACCESS_METHOD),
            permanent(SW_ACCESS_PATH),
            permanent(SW_ACCESS_CREDENTIAL_SENT),
            transient(SW_ACCESS_BROKER),
            transient(SW_ACCESS_UPSTREAM),
            permanent(SW_CONTEXT_BOUNDARY_VIOLATION),
        ];
        LIST
    };

    const _: () = assert!(CLASSES.len() == table::CLASSES.len() + 1);
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AccessFailure {
    #[error("the arguments do not read: {0}")]
    Unreadable(#[from] Unreadable),
    /// A grant or a revoke, `what`, that names both a machine and a principal, or neither.
    #[error("a {what} names a machine or a principal, and not both")]
    NotOnePrincipal { what: &'static str },
    #[error(
        "no destination is named {name}; access.yaml beside config.toml configures {configured}"
    )]
    UnknownDestination { name: String, configured: String },
    #[error(
        "{machine} is not a machine with a broker channel: only a machine made on an instance whose kind takes one, after brokered access was configured, has one"
    )]
    NoChannel { machine: String },
    #[error("{0}")]
    NotAPrincipal(NotAPrincipal),
    #[error("{principal} is a machine: a machine's grant names it as machine")]
    AMachine { principal: String },
    #[error("{principal} declares no destination {name}, or its process is not starting")]
    Undeclared { principal: String, name: String },
    /// The grant asks for more than its destination allows.
    #[error("{0}")]
    Widened(Invalid),
    /// The destination's secret could not be read: the message names its account.
    #[error("{0}")]
    Secret(String),
    /// A context isolation boundary refused the grant.
    #[error("{0}")]
    ContextBoundary(String),
}

impl From<AccessFailure> for EffectError {
    fn from(failure: AccessFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let (reason, retryable) = match &failure {
            AccessFailure::Unreadable(_)
            | AccessFailure::NotOnePrincipal { .. }
            | AccessFailure::NotAPrincipal(_)
            | AccessFailure::AMachine { .. } => (kernel::SW_INTENT_ARGUMENTS, false),
            AccessFailure::UnknownDestination { .. } | AccessFailure::Undeclared { .. } => {
                (reason::SW_ACCESS_DESTINATION_UNKNOWN, false)
            }
            AccessFailure::NoChannel { .. } => (reason::SW_ACCESS_NO_CHANNEL, false),
            AccessFailure::Widened(_) => (reason::SW_ACCESS_WIDENED, false),
            AccessFailure::Secret(_) => (reason::SW_ACCESS_SECRET, true),
            AccessFailure::ContextBoundary(_) => (reason::SW_CONTEXT_BOUNDARY_VIOLATION, false),
        };
        EffectError {
            code: Code::Failed,
            reason,
            message: failure.to_string(),
            chain: Vec::new(),
            retryable,
        }
    }
}
