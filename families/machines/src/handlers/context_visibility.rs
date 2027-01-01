//! Cross-context & orphan-reclaim visibility checks matching the `machines` View.

use crate::handlers::contexts::instance_context_key;
use std::collections::BTreeMap;
use std::sync::PoisonError;
use sw_compute::InstanceId;
use sw_kernel_types::{ContextId, EffectError};

use crate::handlers::instances::{Instances, refused};

impl Instances {
    pub(super) fn sibling_binding_context(
        &self,
        bindings: &BTreeMap<String, String>,
        instance: &InstanceId,
        bare_name: &str,
        qualified: &str,
    ) -> Option<String> {
        let target_kind = self
            .by_id
            .get(instance)
            .map(|s| s.kind.as_str())
            .or_else(|| qualified.split('/').next());
        for (other_id, served) in &self.by_id {
            if other_id == instance {
                continue;
            }
            if target_kind.is_some_and(|k| served.kind.as_str() != k) {
                continue;
            }
            if let Some(ctx) = bindings.get(&instance_context_key(other_id, bare_name)) {
                return Some(ctx.clone());
            }
        }
        None
    }

    /// Reads and writes must agree on the owner. A legacy kind alias is usable only
    /// when no sibling has an instance binding for this name.
    pub(super) fn bound_machine_context(
        &self,
        instance: &InstanceId,
        name: &str,
        qualified: &str,
    ) -> Result<Option<ContextId>, EffectError> {
        let mut guard = self
            .machine_contexts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.ensure_loaded_locked(&mut guard)?;
        let bindings = &guard.persisted.bindings;
        let found = bindings
            .get(&instance_context_key(instance, name))
            .or_else(|| {
                let alias = self.storage_alias(instance, qualified);
                let legacy = bindings.get(&alias)?;
                if self
                    .sibling_binding_context(bindings, instance, name, &alias)
                    .is_some()
                {
                    return None;
                }
                Some(legacy)
            });
        found
            .map(|ctx| {
                ctx.trim().parse::<ContextId>().map_err(|_| {
                    refused(
                        sw_compute::reason::SW_PROVIDER_FAILED,
                        format!("invalid context binding for {instance}/{name}"),
                    )
                })
            })
            .transpose()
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
        let Some(other_ctx) = self.bound_machine_context(instance, bare_name, qualified)? else {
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
