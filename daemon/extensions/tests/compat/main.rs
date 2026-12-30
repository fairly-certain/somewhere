//! Consolidated integration tests for bundle manifest compatibility, installed bundle loading,
//! and dynamic bundle capability timeouts.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

mod dynamic_timeout;
mod installed;
mod manifest_compat;
