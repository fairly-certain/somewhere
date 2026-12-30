//! Consolidated integration test binary for this crate so Cargo compiles and links one
//! test executable instead of one per file.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod plan_apply;
mod plan_apply_r6;
mod project_manifest_plan;
mod schemas;
mod work_plan;
