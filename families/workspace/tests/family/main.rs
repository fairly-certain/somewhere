//! Consolidated integration test binary for this crate so Cargo compiles and links one
//! test executable instead of one per file.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

#[path = "../common/mod.rs"]
mod common;

mod cases;
mod classes;
mod declarations;
mod durability;
mod failures;
mod fs;
mod fs_properties;
mod git_observer;
mod reasons;
mod schemas;
mod targets;
