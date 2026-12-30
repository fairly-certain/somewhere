//! In-process host crate for updates and fleet convergence (extracted from `swd` in A4).
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod convergence;
mod error;
pub mod updates;

pub use self::convergence::{
    CONVERGE_EVIDENCE_KIND, ConvergenceExecutor, ConvergenceState, DefaultConvergenceExecutor,
    DeferredTarget, HALTED_RULE, StepContext, TargetOutcome, Woke, halted_notification_rule,
};
pub use self::error::{HostRuntime, UpdatesError};
pub use self::updates::{
    CHECK, ClientPresence, ClientPresenceStore, ClientRelease, ClientReleaseTarget,
    ComponentReceipt, ComponentRow, ComponentState, ConvergenceHooks, DevOverride, Fetch,
    HttpFetch, LocalSource, Observed, PermittedNextAction, QuarantineEntry, QuarantineStore,
    REGISTER, RELOAD, RELOAD_RULE, RepairMetadata, Settings, UpdateSource, VIEW,
    convergence_halted_metadata,
};
