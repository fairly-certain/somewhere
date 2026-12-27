//! Transport and machines-family policy trait implementations and pre-submit
//! [`CapabilityContextGuard`].

use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;
use sw_kernel::{ContextId, EffectError, QualifiedBulkhead};

use super::{ProviderBoundaryPolicy, check_grant_principal, check_hostdir_enroll, placement};

impl sw_family_machines::ProviderAccessPolicy for ProviderBoundaryPolicy {
    fn allows_instance(&self, context: &ContextId, delegated: bool, instance: &str) -> bool {
        ProviderBoundaryPolicy::allows_instance(self, context, delegated, instance)
    }

    fn provider_owner(&self, instance: &str) -> Option<ContextId> {
        ProviderBoundaryPolicy::provider_owner(self, instance)
    }
}

impl sw_transport::ContextViewPolicy for ProviderBoundaryPolicy {
    fn has_provider_bindings(&self) -> bool {
        ProviderBoundaryPolicy::has_provider_bindings(self)
    }

    fn contains_instance(&self, instance_id: &str) -> bool {
        ProviderBoundaryPolicy::contains_instance(self, instance_id)
    }

    fn allows_instance(&self, context: &ContextId, delegated: bool, instance_id: &str) -> bool {
        ProviderBoundaryPolicy::allows_instance(self, context, delegated, instance_id)
    }

    fn provider_owner(&self, instance_id: &str) -> Option<ContextId> {
        ProviderBoundaryPolicy::provider_owner(self, instance_id)
    }

    fn kind_instances(&self, kind: &str) -> Vec<String> {
        ProviderBoundaryPolicy::kind_instances(self, kind)
            .map(<[String]>::to_vec)
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone)]
pub(super) enum CapabilityGuardKind {
    ProvidersObserve,
    PlacementPlan,
    ComputeAdvise,
    HostdirEnroll {
        provider: String,
    },
    Provider {
        provider: String,
        instance_pointer: Option<String>,
        has_instance_arg: bool,
        has_machine_arg: bool,
        has_pool_arg: bool,
        bulkhead: Option<QualifiedBulkhead>,
    },
}

/// Pre-submit capability context-boundary guard shared by HTTP `/v1/intents` and MCP
/// `tools/call` so composite capabilities (such as `machine.create.v1`) are refused BEFORE
/// acquiring workflow leases or dispatching child stages.
#[derive(Debug, Clone)]
pub(crate) struct CapabilityContextGuard {
    pub(super) policy: ProviderBoundaryPolicy,
    pub(super) capabilities: Arc<BTreeMap<String, CapabilityGuardKind>>,
}

impl CapabilityContextGuard {
    pub(crate) fn policy(&self) -> &ProviderBoundaryPolicy {
        &self.policy
    }
}

impl sw_transport::ContextBoundaryPolicy for CapabilityContextGuard {
    fn check_intent(
        &self,
        capability: &str,
        context: &ContextId,
        delegated: bool,
        arguments: &Value,
    ) -> Result<(), EffectError> {
        if matches!(
            capability,
            sw_names::ACCESS_GRANT_V1 | sw_names::ACCESS_REVOKE_V1
        ) {
            check_grant_principal(context, delegated, arguments)?;
        }
        if !self.policy.has_provider_bindings() {
            return Ok(());
        }
        let Some(kind) = self.capabilities.get(capability) else {
            return Ok(());
        };
        match kind {
            CapabilityGuardKind::ProvidersObserve => Ok(()),
            CapabilityGuardKind::PlacementPlan => {
                placement::check_placement_plan_args(&self.policy, context, delegated, arguments)
            }
            CapabilityGuardKind::ComputeAdvise => self.policy.check_call_arguments(
                context, delegated, arguments, None, true, false, false, None, None,
            ),
            CapabilityGuardKind::HostdirEnroll { provider } => {
                check_hostdir_enroll(&self.policy, capability, provider, context, delegated)
            }
            CapabilityGuardKind::Provider {
                provider,
                instance_pointer,
                has_instance_arg,
                has_machine_arg,
                has_pool_arg,
                bulkhead,
            } => self.policy.check_call_arguments(
                context,
                delegated,
                arguments,
                instance_pointer.as_deref(),
                *has_instance_arg,
                *has_machine_arg,
                *has_pool_arg,
                bulkhead.as_ref(),
                Some(provider.as_str()),
            ),
        }
    }
}
