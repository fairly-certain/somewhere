//! The capability names of forged's built-in registry, one constant each
//! (development-loop-plan.md, "Phase 5: the verb standard", the Names bullet):
//! `machine.start.v1` is [`MACHINE_START_V1`]. The constants are generated from
//! `forged --print-registry` by `make names`, and `make names-check` fails when
//! they differ from the registry, so a renamed verb changes its constant's name and every
//! crate that names the old one fails to build.
//!
//! A family names its own verb by its `Verb::NAME`, the one literal it may hold. It names
//! ANOTHER family's verb, to dispatch it or to wait on it, through this crate: rule 5 of
//! `boundary.toml` gives a family no edge to another family, so before this crate such a name
//! was a string literal that nothing checked. The crate has no dependencies, so the edge to
//! it adds nothing else.
//!
//! The naming rule: a name splits into words at its dots and hyphens; the words are joined in
//! upper case with underscores, and digits stay where they are, so `machine.idle-sweep.v1` is
//! [`MACHINE_IDLE_SWEEP_V1`]. The kernel's Operation Intents, such as
//! `kernel.operation.cancel.v1`, have constants too. A capability a provider bundle registers
//! at run time has a name known only at run time, and no constant here.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod generated;

pub use generated::*;
