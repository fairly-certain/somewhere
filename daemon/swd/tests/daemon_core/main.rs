//! Consolidated core `swd` integration tests (provider bundles, context guards, resilience,
//! work/registry journeys, Apple tools, and wire schema roundtrip).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: integration tests share daemon_core binary"
)]

#[path = "../support/mod.rs"]
mod support;

mod apple_tools;
mod boat_hillclimb_phase1;
mod bundle_role_resilience_p0;
mod context_guard_exhaustiveness;
mod f3_three_paths;
mod f6_work_journey;
mod f7_registry_fetch;
mod per_context_provider_bundles;
mod ticket_resilience_p5;
// The fake kind is a `harness`-feature dependency, so these rows compile only for the run
// that enables it (`make test` builds `swd` with `--features swd/harness`).
#[cfg(feature = "harness")]
mod wave_a_golden_paths;
mod wire_schema_roundtrip;
