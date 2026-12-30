//! Consolidated integration test binary for this crate so Cargo compiles and links one
//! test executable instead of one per file.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

#[path = "../world/mod.rs"]
mod world;

mod cases;
mod classes;
mod declarations;
mod failures;
mod netd_contract;
mod profile_bindings;
mod reasons;
mod recovery;
mod schemas;
