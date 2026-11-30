//! Consolidated integration tests for `forge-store` (`commit_latency.rs` stays separate for
//! `--test commit_latency`, and `power_loss.rs` stays separate because it installs a
//! process-global SQLite VFS).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod headroom;
mod history;
mod store;
