//! Consolidated integration tests for `forge-transport`.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod acp;
mod client_devices;
mod context;
mod enums;
mod fast;
mod hydrate;
mod mcp_fixes;
mod preview;
mod readiness_context;
mod socket;
mod streams;
