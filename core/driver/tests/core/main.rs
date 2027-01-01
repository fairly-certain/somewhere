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

/// Bound a hang while each driver test waits for its own event.
async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): an event on the driver or simulated clock
    tokio::time::timeout(std::time::Duration::from_secs(60), future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}
