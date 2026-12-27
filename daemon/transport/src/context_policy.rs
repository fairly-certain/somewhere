//! Pre-submit capability context-boundary policy and `Transport` policy wiring.

use std::sync::Arc;

use serde_json::Value;
use sw_kernel::{ContextId, Intent, Refusal};

use crate::server::Transport;
use crate::views::ContextViewPolicy;

/// Pre-submit capability context-boundary guard invoked by HTTP `/v1/intents` and MCP
/// `tools/call` before admitting composite operations (such as `machine.create.v1`) or
/// acquiring workflow leases.
pub trait ContextBoundaryPolicy: Send + Sync + std::fmt::Debug {
    /// Checks whether `(context, delegated)` may invoke `capability` with `arguments`.
    fn check_intent(
        &self,
        capability: &str,
        context: &ContextId,
        delegated: bool,
        arguments: &Value,
    ) -> Result<(), sw_kernel::EffectError>;
}

impl Transport {
    /// The routes filtering `machines`/`machine-summary`/`endpoints` Views and enriching
    /// `compute-brief` with provider context ownership via `policy`.
    #[must_use]
    pub fn with_context_view_policy(mut self, policy: Arc<dyn ContextViewPolicy>) -> Self {
        self.context_view_policy = Some(policy);
        self
    }

    /// The routes enforcing pre-submit context-boundary checks (including composite capabilities
    /// such as `machine.create.v1`) via `policy`.
    #[must_use]
    pub fn with_context_boundary_policy(mut self, policy: Arc<dyn ContextBoundaryPolicy>) -> Self {
        self.context_boundary_policy = Some(policy);
        self
    }

    /// Provider-ownership View filter/enrichment policy, if supplied by the composition root.
    pub(crate) fn context_view_policy(&self) -> Option<&dyn ContextViewPolicy> {
        self.context_view_policy.as_deref()
    }

    /// Pre-submit context-boundary guard, if supplied by the composition root.
    pub(crate) fn context_boundary_policy(&self) -> Option<&dyn ContextBoundaryPolicy> {
        self.context_boundary_policy.as_deref()
    }

    /// Enforces the configured [`ContextBoundaryPolicy`] before submitting `intent`.
    pub(crate) fn check_context_boundary(&self, intent: &Intent) -> Result<(), Refusal> {
        if let Some(guard) = self.context_boundary_policy()
            && let Err(err) = guard.check_intent(
                intent.capability.as_str(),
                &intent.context,
                intent.delegation.is_some(),
                &intent.arguments,
            )
        {
            return Err(Refusal::new(err.code, err.reason, err.message));
        }
        Ok(())
    }
}
