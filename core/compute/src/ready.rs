//! An instance's readiness checklist (capabilities.md, "Readiness checklists"; rust-r2.md,
//! commit 9): the host checks its kind needs before it makes or runs machines, in order, each
//! read without changing anything. A report beside the verbs, not a verb.

use serde::{Deserialize, Serialize};
use sw_kernel_types::EffectFuture;

use crate::error::ProviderError;

/// One step of an instance's readiness checklist as its check read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessReading {
    pub holds: bool,
    pub detail: String,
    /// A command the person can copy to make the step hold, when the instance cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

/// An instance's readiness checklist.
pub trait Ready: Send + Sync {
    /// The steps, by name, in the order the checklist lists them.
    fn steps(&self) -> Vec<String>;

    /// Reads one step.
    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>>;
}
