//! Closed condition types, checked condition View fold, offer/recipe models, and the pure
//! bounded deterministic planner (docs/proposals/forge/core-platform/facts-and-offers.md, F1).
//!
//! This crate stays runtime-free and names no compute, network, code-host, ticket or registry
//! kind: offers declare typed conditions and capability tags as data, and the planner operates
//! strictly on those declarations.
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

mod catalog;
mod model;
mod planner;
mod recipe;
mod view;

pub use catalog::{
    ACCESS_V1, CAPACITY_V1, CONDITION_TYPES, EXEC_V1, GATEWAY_REACH_V1, HOST_REACH_V1, IDENTITY_V1,
    REACH_V1, READY_V1, RECIPE_V1, REPOSITORY_V1, condition_digest, condition_types,
    is_condition_type, register_condition_types,
};
pub use model::{
    Carries, ComputeNeed, Condition, ConditionAccess, ConditionClause, ConditionError,
    ConditionEvidence, ConditionObserver, ConditionRow, DEFAULT_SCOPE, Holds, Offer, Recipe,
    RecipeCommand, RecipeNeeds, RecipeReadyCheck, RecipeStep, ServiceNeed,
};
pub use planner::{
    AccessChecker, AccessDecision, CandidateState, FnAccessChecker, MAX_CANDIDATES, MAX_DEPTH,
    MAX_VERIFY_READS, PlanAction, PlanCandidate, PlanInput, PlanRequest, PlanResult, PlanStatus,
    PlanStep, plan,
};
pub use recipe::parse_recipe_timeout;
pub use view::{CONDITIONS_VIEW, conditions_view, project_condition_rows};
