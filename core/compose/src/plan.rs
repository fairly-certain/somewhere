//! The placement planner seam (rust-r2.md, commit 20): `POST /v1/placements/plan` answers a
//! plan computed now from the daemon's Views, which reserves nothing and records nothing.

use std::future::Future;
use std::pin::Pin;

use serde_json::Value;
use sw_kernel_types::Refusal;

use crate::daemon::FamilyDaemon;

/// A plan as the planner answers it: the contract's `PlacementPlan`, or why the
/// requirements cannot be evaluated.
pub type PlanFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, Refusal>> + Send + 'a>>;

/// Plans where compute goes from requirements, reading the daemon's own Views.
pub trait Planner: Send + Sync + std::fmt::Debug {
    fn plan<'a>(&'a self, daemon: &'a FamilyDaemon, requirements: Value) -> PlanFuture<'a>;
}
