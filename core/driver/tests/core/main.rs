//! Consolidated integration tests for `forge-core` (`step.rs` stays separate for
//! `scorecard.mk`'s `--test step` P7 measurement).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod awake;
mod bulkhead;
mod bundle_resilience_p0;
mod driver;
mod foundation;
mod full;
