//! Consolidated integration test binary for this crate so Cargo compiles and links one
//! test executable instead of one per file.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod cases;
mod laws;
mod reconcile;
mod snapshot;
mod unreadable;
mod variants;
