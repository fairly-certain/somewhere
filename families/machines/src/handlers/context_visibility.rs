//! Cross-context & orphan-reclaim visibility checks matching the `machines` View.

use std::sync::PoisonError;

use sw_compute::InstanceId;
use sw_kernel_types::{ContextId, EffectError};

use crate::handlers::contexts::instance_context_key;
use crate::handlers::instances::{Instances, refused};

impl Instances {
    /// Returns the persisted non-default context bound to `(instance, bare_name, qualified)`,
    /// matching [`Self::enrich_machine_context`]'s exact lookup order.
    pub(crate) fn bound_machine_context(
        &self,
        instance: &InstanceId,
        bare_name: &str,
        qualified: &str,
    ) -> Option<ContextId> {
        let inst_key = instance_context_key(instance, bare_name);
        let raw = {
            let mut guard = self
                .machine_contexts
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _ = self.ensure_loaded_locked(&mut guard);
            if let Some(ctx) = guard.persisted.bindings.get(&inst_key) {
                Some(ctx.clone())
            } else {
                let other_owns = self.by_id.iter().any(|(other_id, served)| {
                    other_id != instance
                        && qualified.starts_with(&format!("{}/", served.kind))
                        && guard
                            .persisted
                            .bindings
                            .contains_key(&instance_context_key(other_id, bare_name))
                });
                if other_owns {
                    None
                } else {
                    guard.persisted.bindings.get(qualified).cloned()
                }
            }
        }?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        trimmed.parse::<ContextId>().ok()
    }

    /// Enforces the exact same cross-context & orphan-reclaim visibility rule as `machines` View:
    /// - Unbound (`None`) or matching `caller` context: allow.
    /// - Bound to `other_ctx != caller`:
    ///   - Allow ONLY if `!delegated` and `self.provider_access` confirms this is a stranded
    ///     orphan reclaimable by `caller` (`!allows_instance(other_ctx, false, instance)` AND
    ///     `(provider_owner(instance) == Some(caller) || caller.is_default())`).
    ///   - Otherwise return `SW_MACHINE_NOT_FOUND` (matching `views/machines`, `fleet`, etc.).
    pub(crate) fn check_machine_context_visibility(
        &self,
        instance: &InstanceId,
        bare_name: &str,
        qualified: &str,
        caller: &ContextId,
        delegated: bool,
    ) -> Result<(), EffectError> {
        let Some(other_ctx) = self.bound_machine_context(instance, bare_name, qualified) else {
            return Ok(());
        };
        if &other_ctx == caller {
            return Ok(());
        }
        if !delegated
            && let Some(policy) = &self.provider_access
            && !policy.allows_instance(&other_ctx, false, instance.as_str())
            && (policy.provider_owner(instance.as_str()).as_ref() == Some(caller)
                || caller.is_default())
        {
            return Ok(());
        }
        Err(refused(
            crate::reason::SW_MACHINE_NOT_FOUND,
            format!("no machine {qualified} in context {}", caller.as_str()),
        ))
    }
}
