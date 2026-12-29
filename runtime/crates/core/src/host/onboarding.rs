//! Host onboarding checklist and setup plan types (`runtime/internal/onboarding`).

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::host::backend::FIRECRACKER_BACKEND;

/// Readiness state for one setup step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepStatus {
    Ready,
    Missing,
    Blocked,
    Skipped,
}

/// One step in a host onboarding plan (`backend.SetupStep`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupStep {
    pub id: String,
    pub title: String,
    pub status: StepStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
}

/// Aggregated host onboarding plan (`backend.SetupPlan`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupPlan {
    pub backend: String,
    pub ready: bool,
    pub steps: Vec<SetupStep>,
}

impl SetupPlan {
    /// Builds a plan and computes `ready` (true when no step is `Missing` or `Blocked`).
    pub fn new(backend: impl Into<String>, steps: Vec<SetupStep>) -> Self {
        let ready = steps
            .iter()
            .all(|s| matches!(s.status, StepStatus::Ready | StepStatus::Skipped));
        Self {
            backend: backend.into(),
            ready,
            steps,
        }
    }

    /// Returns steps that are not yet ready or skipped.
    pub fn pending(&self) -> Vec<&SetupStep> {
        self.steps
            .iter()
            .filter(|s| matches!(s.status, StepStatus::Missing | StepStatus::Blocked))
            .collect()
    }
}

/// Validates requested onboarding backend (currently Firecracker only).
pub fn validate_backend(name: &str) -> CoreResult<&'static str> {
    if name.is_empty() || name == FIRECRACKER_BACKEND {
        Ok(FIRECRACKER_BACKEND)
    } else {
        Err(CoreError::invalid(
            "SW_BACKEND_UNSUPPORTED",
            format!("backend {name:?} is not supported for native Linux onboarding"),
        ))
    }
}
