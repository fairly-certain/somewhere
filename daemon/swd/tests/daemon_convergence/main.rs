//! Consolidated convergence `swd` integration tests (multi-context isolation, fleet/guest/live
//! convergence, durability/spend/SIGKILL/GWR gates, project manifests, and external org packs).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: integration tests share daemon_convergence binary"
)]

#[path = "../support/mod.rs"]
mod support;

mod s4_multi_context;
mod s6_guest_and_gateway_convergence;
mod s7_fleet_convergence;
mod s7_live_convergence;
mod w1_durability_activity;
mod w1_multi_context_sigkill_and_gwr_gate;
mod w1_r5_unified_spend_and_eviction;
mod w2_project_manifest_service_ready;
mod w4_external_org_pack;
