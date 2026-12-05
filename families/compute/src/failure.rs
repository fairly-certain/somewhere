//! Everything the family refuses with, and its reasons: one table gives each reason its
//! constant, whether it can pass with nothing changed by the caller, and the next action it
//! names (sw_kernel::next), and one enum gives each failure its code, reason, message and
//! retry flag.

use sw_kernel_types::{Code, EffectError, Refusal};
use sw_verb::Unreadable;

use crate::placement::Refused;

/// The family's own reasons. `swd` composes their hints ([`HINTS`]) and registers no
/// classes for them, so the table names none: the kernel treats each as transient.
pub mod reason {
    sw_verb::reasons! {
        /// A plan expired before its apply was accepted, or expired while the apply waited and
        /// the re-plan on the same instance no longer fits.
        SW_PLACEMENT_EXPIRED => "Plan again with placement.plan.v1 and send its apply member to placement.apply.v1 before the plan expires; an apply accepted in time that waits past the expiry is re-planned on the same instance, and the message names what no longer fits.",
        /// No provider instance of the name is configured at this daemon.
        SW_PLACEMENT_INSTANCE => "Read the providers View for the instances configured here, then plan again with placement.plan.v1.",
        /// Another daemon owns the instance.
        SW_PLACEMENT_OWNER => "Apply the plan at the daemon the providers View names as the instance's owner.",
        /// The instance no longer meets the requirements.
        SW_PLACEMENT_REJECTED => "Read the providers View for the instance's capacity now, then plan again with placement.plan.v1.",
        /// The instance's configuration or placements moved since the plan read them.
        SW_PLACEMENT_STALE => "Plan again with placement.plan.v1: the instance changed since the plan read it.",
        /// The placement violates the delegation's compute_allowance guardrail.
        SW_PLACEMENT_ALLOWANCE => "Plan again with placement.plan.v1 within the delegation's compute_allowance, or ask the person for a grant with sw agent grant.",
        /// The arguments are not a placement, or requirements a plan cannot evaluate.
        SW_REQUEST_PLACEMENT => "Read sw://views/registry?capability=placement.plan.v1 for the requirements a plan takes and an example.",
        /// The arguments to compute.advise.v1 cannot be evaluated.
        SW_REQUEST_ADVISE => "Read sw://views/registry?capability=compute.advise.v1 for the arguments it takes and an example.",
    }
}

/// Why one of the family's effects failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ComputeFailure {
    /// An apply's arguments do not read as a placement; only the apply decodes strictly.
    #[error("the arguments are not a placement: {0}")]
    Unreadable(#[from] Unreadable),
    #[error("the daemon is not open yet")]
    DaemonNotOpen,
    /// A View the family reads did not answer, or a value did not serialise.
    #[error("{0}")]
    Effect(String),
    /// What the plan route refuses a plan with: requirements a plan cannot evaluate, or a View
    /// it could not read. The plan's Operation never retries it.
    #[error("{}", .0.message)]
    Plan(Refusal),
    /// An apply or a release refused under its Lease.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// A placement or advice call exceeded the delegation's `compute_allowance`.
    #[error("{0}")]
    Allowance(String),
    #[error("a release names its instance and the placement's apply Operation")]
    ReleaseUnnamed,
}

impl From<ComputeFailure> for EffectError {
    fn from(failure: ComputeFailure) -> Self {
        use sw_kernel_types::reason as kernel;
        let (code, reason, retryable) = match &failure {
            ComputeFailure::Unreadable(_) | ComputeFailure::ReleaseUnnamed => {
                (Code::Failed, reason::SW_REQUEST_PLACEMENT, false)
            }
            ComputeFailure::DaemonNotOpen | ComputeFailure::Effect(_) => {
                (Code::Failed, kernel::SW_EFFECT_FAILED, true)
            }
            ComputeFailure::Plan(refusal) => (refusal.code, refusal.reason.clone(), false),
            ComputeFailure::Allowance(_) => (Code::Failed, reason::SW_PLACEMENT_ALLOWANCE, false),
            ComputeFailure::Refused(refused) => {
                let (code, reason) = match refused {
                    Refused::Expired { .. } | Refused::Replan { .. } => {
                        (Code::Failed, reason::SW_PLACEMENT_EXPIRED)
                    }
                    Refused::NotOwner { .. } => (Code::Failed, reason::SW_PLACEMENT_OWNER),
                    Refused::NoInstance { .. } => (Code::Failed, reason::SW_PLACEMENT_INSTANCE),
                    Refused::Configuration { .. } | Refused::Generation { .. } => {
                        (Code::StaleGeneration, reason::SW_PLACEMENT_STALE)
                    }
                    Refused::Rejected { .. } => (Code::Failed, reason::SW_PLACEMENT_REJECTED),
                };
                (code, reason, false)
            }
        };
        EffectError {
            code,
            reason,
            message: failure.to_string(),
            chain: Vec::new(),
            retryable,
        }
    }
}

/// A failure as the plan route refuses it: its code, reason and message, with no hint, as
/// the route refused a View that did not answer.
impl From<ComputeFailure> for Refusal {
    fn from(failure: ComputeFailure) -> Self {
        let error = EffectError::from(failure);
        Refusal::new(error.code, error.reason, error.message)
    }
}
