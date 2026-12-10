//! Forge core (rust-r2.md, "forge-core"): the typed entry points every client reaches the
//! kernel through, target resolution, the compose seam families register through, and the
//! driver loop that owns the kernel. It holds no capability family.
//!
//! - [`Daemon`] is a cloneable handle with one method per thing a client asks. Each sends
//!   one input to the driver and awaits its answer. A full queue is a typed refusal,
//!   `SW_DAEMON_BUSY`, never a wait without end.
//! - [`Composer`] takes a family's capabilities (declaration and handler as one value),
//!   folds, readiness steps and the provider instances its handlers need. Every family crate
//!   exposes one `register(&mut Composer)`.
//! - [`driver::start`] runs the loop on its own thread. It takes inputs, or sleeps until the
//!   kernel's next wake, and spawns each effect on the runtime under a bulkhead per effect
//!   class and provider instance, with the capability's timeout. It never awaits a provider.
//! - [`resolve`] turns a machine name into its owner, provider instance and resource.
//! - [`Feed`] holds the entries each step committed, for the event streams, and
//!   [`OutputReader`] is the seam a family reads a machine's raw output through.
//!
//! The clock is [`sw_compute::Clock`]: the system clock in `forged`, a manual clock in the
//! harness and in tests.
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
mod carry;
mod catalogue;
mod compose;
mod daemon;
pub mod driver;
mod error;
mod feed;
mod held;
mod host_api;
mod observability;
mod output;
mod plan;
mod records;
mod refresh;
mod revocation;
mod schedules;
mod singleflight;
mod steps;
mod target;

pub use catalogue::{
    Carried, CarryFuture, Catalogue, KeyedFuture, Part, PartFuture, Remote, RemoteFuture,
    SizedPart, SizedPartFuture,
};
pub use compose::{
    ActivityPhase, ActivitySink, ComposeError, Composer, Composition, DAEMON_PROVIDER, DaemonSlot,
    FamilyDaemonSlot, FamilyRegistrar, OperationActivity, ReadinessStep, StartRead,
};
pub use daemon::{Answered, Daemon, DaemonInfo, Load, OperationRead, SchemaRead};
pub use driver::{DriverConfig, Exit, Open, Started};
pub use error::{CoreError, reason};
pub use feed::{Committed, Feed, Follow};
pub use output::{
    OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader, OutputRequest, OutputSource,
};
pub use plan::{PlanFuture, Planner};
pub use steps::{StepTimes, Steps};
pub use sw_compute::Clock;
pub use target::{Target, resolve};
