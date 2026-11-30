//! Everything the family refuses with, and its reasons: one table gives each reason its
//! constant, whether it can pass with nothing changed by the caller, and the next action it
//! names (sw_kernel_types::next), and one enum gives each failure its reason, message and retry
//! flag.

use sw_kernel_types::{Code, EffectError};
use sw_verb::Unreadable;

/// The family's own reasons.
pub mod reason {
    sw_verb::reasons! {
        /// A call names a pool `pools.yaml` does not configure.
        SW_POOL_UNKNOWN: permanent => "Read sw://views/pool for the pools configured; the person adds the pool to pools.yaml beside config.toml and restarts swd.",
        /// A borrow names a machine no fill of the pool made.
        SW_POOL_MEMBER_UNKNOWN: permanent => "Read sw://views/pool for the pool's members; when it has none, pool.fill.v1 makes them.",
        /// A borrow names a member another run holds.
        SW_POOL_MEMBER_LEASED: transient => "Read sw://views/pool and borrow a member whose state is free.",
        /// A borrow names a member whose last borrow has not been reset yet.
        SW_POOL_MEMBER_RESETTING: transient => "Read sw://views/pool and borrow a member whose state is free, or this one once its reset settles.",
        /// A borrow names a member whose reset failed.
        SW_POOL_MEMBER_BROKEN: permanent => "Read the member's reset Operation for why it failed; a person deletes the member with machine.delete.v1, then pool.fill.v1 makes a new one.",
        /// A return names an Operation that is not a borrow.
        SW_POOL_NOT_BORROWED: permanent => "Name the pool.borrow.v1 Operation that lent the member: sw://views/pool shows it in the member's borrow.",
        /// A run returns a member another run borrowed.
        SW_POOL_NOT_BORROWER: permanent => "Read sw://views/pool for the run that borrowed the member: only that run, or a person, returns it with pool.return.v1, and the run's delegation that ends returns it too.",
        /// The daemon is not open yet, or did not answer the family.
        SW_POOL_DAEMON: transient => "Retry the same call with the same key once the daemon answers.",
    }
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PoolFailure {
    #[error("the arguments do not read: {0}")]
    Unreadable(#[from] Unreadable),
    #[error("the daemon is not open yet, so no pool can be read")]
    DaemonNotOpen,
    /// The daemon did not answer a read of the pools' Operations.
    #[error("{0}")]
    Operations(String),
    #[error("the {view} View: {error}")]
    View { view: String, error: String },
    #[error("a borrow waits while it lends its member, which only the kernel's driver runs")]
    OnlyTheDriver,
    #[error("no pool is named {name}; pools.yaml beside config.toml configures {configured}")]
    UnknownPool { name: String, configured: String },
    #[error("the fill of {pool} read no pool")]
    FillReadNoPool { pool: String },
    #[error("{member} is not a member of {pool}; its members are {members}")]
    NotAMember {
        member: String,
        pool: String,
        members: String,
    },
    #[error("{machine} is lent to {run} under {borrow}")]
    Leased {
        machine: String,
        run: String,
        borrow: String,
    },
    #[error(
        "{machine} is being reset after {borrow}; borrow another member, or this one once the pool View shows it free"
    )]
    Resetting { machine: String, borrow: String },
    #[error("{machine} is broken: its reset {reset} failed, {why}; it stays out of {pool}")]
    Broken {
        machine: String,
        reset: String,
        why: String,
        pool: String,
    },
    /// The borrowing run's delegation was revoked, or it expired.
    #[error("{borrower}'s delegation ended, so {machine} goes back to {pool} to be reset")]
    DelegationEnded {
        revoked: bool,
        borrower: String,
        machine: String,
        pool: String,
    },
    #[error("{borrow} is not a borrow of a pool member")]
    NotBorrowed { borrow: String },
    #[error("{returning} cannot return {borrow}: {borrower} borrowed it")]
    NotBorrower {
        returning: String,
        borrow: String,
        borrower: String,
    },
}

impl From<PoolFailure> for EffectError {
    fn from(failure: PoolFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let (reason, retryable) = match &failure {
            PoolFailure::Unreadable(_) => (kernel::SW_INTENT_ARGUMENTS, false),
            PoolFailure::DaemonNotOpen
            | PoolFailure::Operations(_)
            | PoolFailure::View { .. }
            | PoolFailure::OnlyTheDriver => (reason::SW_POOL_DAEMON, true),
            PoolFailure::UnknownPool { .. } | PoolFailure::FillReadNoPool { .. } => {
                (reason::SW_POOL_UNKNOWN, false)
            }
            PoolFailure::NotAMember { .. } => (reason::SW_POOL_MEMBER_UNKNOWN, false),
            PoolFailure::Leased { .. } => (reason::SW_POOL_MEMBER_LEASED, true),
            PoolFailure::Resetting { .. } => (reason::SW_POOL_MEMBER_RESETTING, true),
            PoolFailure::Broken { .. } => (reason::SW_POOL_MEMBER_BROKEN, false),
            PoolFailure::DelegationEnded { revoked: true, .. } => {
                (kernel::SW_DELEGATION_REVOKED, false)
            }
            PoolFailure::DelegationEnded { revoked: false, .. } => {
                (kernel::SW_DELEGATION_EXPIRED, false)
            }
            PoolFailure::NotBorrowed { .. } => (reason::SW_POOL_NOT_BORROWED, false),
            PoolFailure::NotBorrower { .. } => (reason::SW_POOL_NOT_BORROWER, false),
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
