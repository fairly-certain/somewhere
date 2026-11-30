//! Shared claim and condition type registry, canonical row envelope, and named-walk data
//! (edges.md, decisions 1, 3, 4, 11, 12, 14, 16, 17).
//!
//! `forge-claims` sits below the domain families and stays runtime-free: domain families,
//! `forge-extensions`, `forge-family-claims`, and track F's condition checker share one
//! type registry, one row envelope and one digest.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]
// The core crates' extra lints in code that is not a test (boundary.toml, [extra_lints]).
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]

mod model;
mod registry;
mod row;
#[cfg(test)]
mod tests;

pub use model::{
    Cardinality, ClaimError, ClaimObject, ClaimType, DisplayHint, NamedWalk, ObjectKind, Reference,
    Role, StaleRule, Subject, Writer,
};
pub use registry::ClaimTypeRegistry;
pub use row::{ClaimInput, ClaimRow, compute_claim_key, object_key};
