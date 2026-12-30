//! The cut gates suite against the Rust `swd` daemon (`testing/gates`).
//!
//! Starts `swd-harness` over a short temporary home, drives it through the contract socket,
//! the Rust `somewhere` CLI, and the private control socket, and provides fake tailnet
//! (`Pair`, `Fleet`), fake Firecracker runtime (`FakeRuntime`), scorecard recording, and
//! deterministic live-kill planners/judges.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

pub mod cli;
pub mod fleet;
pub mod harness;
pub mod live;
pub mod pair;
pub mod runtime;
pub mod scorecard;
pub mod wait;
