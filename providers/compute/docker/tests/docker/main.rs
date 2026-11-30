//! Consolidated non-live integration tests for `forge-provider-docker` (`live.rs` stays
//! separate for `live.mk`'s `--test live`).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

#[path = "../common/mod.rs"]
mod common;
mod kind;
mod process;
mod workspace_fs;
