//! Consolidated integration test binary for this crate so Cargo compiles and links one
//! test executable instead of one per file.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

#[path = "../golden/mod.rs"]
mod golden;
mod harness;

mod allowance;
mod cases;
mod checkpoint_composite;
mod classes;
mod declarations;
mod durability;
mod evidence;
mod f4_recipe;
mod failures;
mod forced_delete;
mod freshness;
mod phase2_review_fixes;
mod reap;
mod reasons;
mod recovery;
mod schemas;
mod service_verbs;
mod service_verbs_process;
mod service_verbs_r6;
mod upgrade;
mod w1_r10_closures;
mod w1_r11_closures;
mod w1_r12_closures;
mod w1_r13_closures;
mod w1_r15_closures;
mod w1_r5_closures;
mod w1_r6_allowance;
mod w1_r6_closures;
