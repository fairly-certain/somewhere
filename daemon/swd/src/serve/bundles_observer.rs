//! Invalidates cached inventory and triggers a fresh observation when a provider bundle exits or restarts.

use std::collections::BTreeMap;
use std::sync::Arc;

use sw_kernel::ContextId;

use crate::config::Config;

/// Installs [`ProviderExitObserver`] on `extensions`.
pub(super) fn attach_exit_observer(
    extensions: &sw_extensions::Extensions,
    config: &Config,
    freshness: sw_family_machines::InventoryFreshnessSlot,
    daemon: sw_core::DaemonSlot,
) {
    extensions
        .modules()
        .set_lifecycle_hook(Arc::new(ProviderExitObserver::from_config(
            extensions, config, freshness, daemon,
        )));
}

/// Immediately invalidates cached inventory ETags/hashes and submits a fresh
/// `inventory.observe.v1` whenever a provider bundle process exits unexpectedly or restarts.
#[derive(Debug)]
pub(super) struct ProviderExitObserver {
    bundle_kinds: BTreeMap<String, String>,
    instances_by_kind: BTreeMap<String, Vec<(String, ContextId)>>,
    freshness: sw_family_machines::InventoryFreshnessSlot,
    daemon: sw_core::DaemonSlot,
    tasks: std::sync::Mutex<tokio::task::JoinSet<()>>,
}

impl Drop for ProviderExitObserver {
    fn drop(&mut self) {
        self.tasks
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_all();
    }
}

impl ProviderExitObserver {
    pub(super) fn from_config(
        extensions: &sw_extensions::Extensions,
        config: &Config,
        freshness: sw_family_machines::InventoryFreshnessSlot,
        daemon: sw_core::DaemonSlot,
    ) -> Self {
        let bundle_kinds = extensions.modules().provider_bundle_kinds();
        let mut instances_by_kind: BTreeMap<String, Vec<(String, ContextId)>> = BTreeMap::new();
        for spec in &config.instances {
            let owner_ctx = crate::contexts::context_for_provider(&config.contexts, &spec.id)
                .unwrap_or_default();
            instances_by_kind
                .entry(spec.kind.clone())
                .or_default()
                .push((spec.id.clone(), owner_ctx));
        }
        Self {
            bundle_kinds,
            instances_by_kind,
            freshness,
            daemon,
            tasks: std::sync::Mutex::new(tokio::task::JoinSet::new()),
        }
    }

    fn for_context_instances(
        &self,
        bundle: &str,
        context: &ContextId,
        op: fn(&sw_family_machines::InventoryFreshness, &str),
    ) {
        let Some(kind) = self.bundle_kinds.get(bundle) else {
            return;
        };
        let Some(instances) = self.instances_by_kind.get(kind) else {
            return;
        };
        let Some(freshness) = self.freshness.get() else {
            return;
        };
        for (inst, owner) in instances {
            if owner == context {
                op(freshness, inst);
            }
        }
    }

    fn invalidate_and_observe(
        &self,
        tag: &'static str,
        bundle: &str,
        context: &ContextId,
        start: sw_kernel::OperationId,
    ) {
        let Some(kind) = self.bundle_kinds.get(bundle) else {
            return;
        };
        let Some(instances) = self.instances_by_kind.get(kind) else {
            return;
        };
        let matching: Vec<String> = instances
            .iter()
            .filter(|(_, owner)| owner == context)
            .map(|(id, _)| id.clone())
            .collect();
        if matching.is_empty() {
            return;
        }
        if let Some(freshness) = self.freshness.get() {
            for inst in &matching {
                freshness.end_recovery(inst);
                freshness.invalidate_instance(inst);
            }
        }
        let Some(daemon) = self.daemon.get().cloned() else {
            return;
        };
        let ctx = context.clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        drop(tasks.spawn_on(
            async move {
                let principal = sw_kernel::Principal::Daemon(daemon.info().id);
                let Ok(capability) = sw_kernel::CapabilityName::new(sw_names::INVENTORY_OBSERVE_V1)
                else {
                    return;
                };
                for inst in matching {
                    let raw_key = format!("{tag}-invalidate-{start}-{inst}");
                    let key = match sw_kernel::IntentKey::new(raw_key) {
                        Ok(k) => k,
                        Err(_) => continue,
                    };
                    let intent = sw_kernel::Intent {
                        principal: principal.clone(),
                        delegation: None,
                        parent: None,
                        key,
                        capability: capability.clone(),
                        arguments: serde_json::json!({"instance": inst}),
                        expires: None,
                        preconditions: Vec::new(),
                        context: ctx.clone(),
                    };
                    if let Err(err) = daemon.submit(intent).await {
                        let msg = err.to_string();
                        if msg.contains("SW_DAEMON_GIVING_WAY") || msg.contains("SW_DAEMON_STOPPED")
                        {
                            return;
                        }
                        tracing::warn!(
                            instance = %inst,
                            %err,
                            "provider {tag}: fresh inventory.observe.v1 was refused"
                        );
                    }
                }
            },
            &handle,
        ));
    }
}

impl sw_extensions::ModuleLifecycleHook for ProviderExitObserver {
    fn on_module_exit_invalidate(&self, bundle: &str, context: &ContextId) {
        self.for_context_instances(
            bundle,
            context,
            sw_family_machines::InventoryFreshness::begin_recovery,
        );
    }

    fn on_module_recovery_settled(&self, bundle: &str, context: &ContextId) {
        self.for_context_instances(
            bundle,
            context,
            sw_family_machines::InventoryFreshness::end_recovery,
        );
    }

    fn on_module_given_up(&self, bundle: &str, context: &ContextId, start: sw_kernel::OperationId) {
        self.invalidate_and_observe("given-up", bundle, context, start);
    }

    fn on_module_restarted(
        &self,
        bundle: &str,
        context: &ContextId,
        start: sw_kernel::OperationId,
    ) {
        self.invalidate_and_observe("restart", bundle, context, start);
    }
}
