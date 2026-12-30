//! Consolidated integration test binary for this crate so Cargo compiles and links one
//! test executable instead of one per file.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

#[path = "../world/mod.rs"]
mod world;

mod allowance_and_offload;
mod cases;
mod classes;
mod declarations;
mod failures;
mod offload;
mod offload_and_placement_properties;
mod offload_durable_artifacts;
mod plan_digest;
mod quota_freshness;
mod reasons;
mod replan;
mod schemas;
mod w1_r6_offload;
