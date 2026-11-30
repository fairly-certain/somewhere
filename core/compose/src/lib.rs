//! The family compose seam and read-only daemon handle: runtime-free and kernel-free.
//! Families register capabilities, Views, schedules, packets, notifications, output readers
//! and planners through [`FamilyRegistrar`] and read Views/Operations through
//! [`FamilyDaemon`] without depending on `forge-kernel` or `forge-core`'s driver loop.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod activity;
mod compose;
mod daemon;
mod error;
mod output;
mod plan;

pub use activity::{ActivityPhase, ActivitySink, OperationActivity};

pub use compose::{
    ComposeError, DAEMON_PROVIDER, FamilyRegistrar, ReadinessStep, Registered, StartRead,
};
pub use daemon::{
    CheckpointSummary, ComposeFuture, DaemonHandle, DaemonInfo, FamilyDaemon, FamilyDaemonSlot,
    OperationSummary,
};
pub use error::{CoreError, reason};
pub use output::{
    OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader, OutputRequest, OutputSource,
};
pub use plan::{PlanFuture, Planner};
