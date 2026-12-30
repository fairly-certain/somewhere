//! The scenario runner (rust-workspace.md, "The scenario runner and the crash sweep";
//! kernel.md, "Scenarios as data"): the strict loader of the `scenario-*.yaml` files, the
//! world that drives one kernel per daemon on a manual clock, the capabilities it registers
//! over the fake provider's consumer traits (`forge-provider-fake`, with its truth ledger),
//! the thirteen invariants and the five statechart models' 46 rules ([`statechart`]) checked
//! after every step, and the crash sweep. Every file runs or is blocked as a whole, and a
//! run reports each step as passed, failed, not executed (live) or blocked, with its reason.
//!
//! The runner keeps the Go runner's readings of what the files leave open:
//!
//! - The clock starts at 2026-11-03T15:00:00Z, and each daemon's IDs are drawn from a
//!   source seeded from the scenario's name, the daemon and how often it was opened, so a
//!   run is the same every time.
//! - A provider named `fake-remote` is the fake's remote profile, whose allocations, builds
//!   and workload writes take time on the clock; any other is instant.
//! - Policy is the shipped default layer, the setup's file as the user layer and the saved
//!   approvals the setup lists; nothing else is granted (fixtures decision 20).
//! - A client persists a root Intent with its authority and an expiry seven days on, the
//!   receipt period `intent-start-machine.json` shows. Its authority is the daemon its
//!   arguments name as owner, which must advertise unattended, else the daemon whose
//!   provider holds the machine it names, else the only daemon.
//! - A client that cannot reach the authority when it submits never sent anything: what it
//!   wrote stays an unsent draft.
//! - A client reports `unknown_acceptance` while it has not heard the Operation or cannot
//!   reach the authority, `reconciliation_required` after a retry was answered so, and
//!   `accepted` otherwise. A retry refused because the receipt expired
//!   (`SW_INTENT_EXPIRED`) is `reconciliation_required`.
//! - Daemons run, until nothing is left at the current time, after every client action and
//!   at each stored wake instant while the clock advances. A fault and its `then` do not
//!   run them, except that a kill armed at a later boundary drives the world, moving the
//!   clock to the next stored instant when nothing is ready, until it fires.
//! - Within a step: the fault, the clock, the client's action and the expectations about
//!   the client, the `then`, then the remaining expectations.
//! - A child submitted with `submit_child` comes from the parent's principal to the
//!   parent's authority. The Rust kernel admits it under the parent, and does not add it to
//!   the parent's composite children, which are the ones its plan dispatched: its failure
//!   does not fail the composite. The Go runner records it on the parent.
//! - `kill_worker_before_next_entry` kills the effect's worker as the kernel hands it out,
//!   before it does anything. A killed worker cannot be told from a hung one, so the world
//!   keeps it as running until its daemon's process ends.
//! - `delay_read` makes the provider of the daemon holding the Operation unavailable for a
//!   while from that Operation's next journal boundary, whichever it is.
//! - A scenario file's daemons run no heartbeat and no compaction, the kernel's own
//!   recurring Operations, as the Go world runs no heartbeat: the files drive the clock
//!   through days and none of them reads the daemon View. The property world runs the
//!   compaction, which its `compact` move advances to. A recurring read a file submits runs
//!   on its schedule (S11, [`views`]).
//! - A daemon's lifetime waits on its own give-way subject for the epoch's life; S10's
//!   `lifetimes` reads that as `running`, as the Go lifetime is (rust-r2.md, commit 4).
//! - `give_way` sends the installer's give-way as the setup's first principal, or the
//!   probe's, at the boundary it names, after the step's effects are handed out and before
//!   they are polled, so the daemon is mid-effect; the daemon reopens at the next epoch as
//!   the build named once it exits.
//! - An `arm` fault fires at the armed Operation's next boundary after an entry of its kind,
//!   or at that entry's own boundary when it admitted a steer or a queue, whose next entry is
//!   its application in a later step. `kill_worker` loses the Operation's worker and the
//!   daemon goes on: an effect in flight is lost, and a waiting composite's scheduling is
//!   lost until it next has work and resumes (S12).
//! - A cancel that stops an interruptible effect drops its worker's future and tells the
//!   kernel it was lost.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod agents;
pub mod bundles;
pub mod capabilities;
pub mod documents;
pub mod exports;
pub mod fleet;
pub mod generations;
pub mod history;
pub mod install;
pub mod interaction;
pub mod invariants;
pub mod load;
pub mod lookups;
pub mod names;
pub mod namespace;
pub mod ownership;
pub mod pass;
pub mod property;
pub mod restore;
pub mod results;
pub mod run;
pub mod runs;
pub mod sleep;
pub mod statechart;
pub mod steer;
#[cfg(feature = "faults")]
pub mod sweep;
pub mod views;
pub mod workspace;
pub mod world;

pub use invariants::{Invariant, Problem};
pub use load::{Lack, LoadError, Runnable, Scenario};
pub use run::{BlockedFile, Report, RunError, StepError, StepReport, StepStatus};
pub use world::{World, WorldError};
