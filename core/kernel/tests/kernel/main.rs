//! The kernel's driver interface end to end, on real store files: the invocation
//! pipeline, Intents delivered to Operations, composites, and recovery by effect class
//! across a crash and a restart.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod adaptive_reads;
mod asks;
mod borrowed_leases;
mod checkpoint;
mod contexts;
mod delegation;
mod driver;
mod f206_claims_and_vacuum;
mod generations;
#[cfg(feature = "faults")]
mod invariant;
mod lent_approval;
mod machine_upgrade;
mod model;
mod operations_view;
mod operations_view_newest;
#[cfg(feature = "faults")]
mod owed;
mod ownership;
mod pipeline;
#[cfg(feature = "faults")]
mod planted;
mod recovery;
mod replica;
mod restore;
mod restored_wait;
mod review_f192;
mod schedule;
mod steer;
mod submit_batch;
mod support;
mod unknown_lease;
mod wait_for_composite;
mod wait_for_stage1_refusal;
