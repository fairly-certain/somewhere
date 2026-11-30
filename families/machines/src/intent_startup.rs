//! Startup reconciliation handle and execution for unsettled write-ahead allocation and restore
//! intents.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use jiff::Timestamp;
use serde_json::Value;
use sw_compute::{
    AllocationRequest, AttemptKey, CaptureRequest, IdleAction, InstanceId, InventoryQuery,
    LookupContext, OperationContext, ReapAction, Resource, RestoreInto, Spec, resource_of,
};
use sw_kernel_types::{
    Attempt, CapabilityName, DaemonIdentity, Disposition, OperationId, RestartCount,
};

use crate::handlers::Instances;
use crate::intent::{
    ATTEMPT_METADATA_KEY, AllocationIntent, IntentError, IntentProvider, IntentResolution,
    IntentStore, PersistedIntentRequest, find_by_attempt_metadata, stamp_create_request,
};
use crate::provisioning::Provisioning;

/// Slot populated when the machines family registers, handing `forged` a startup reconciler
/// bound to the registered instances and durable `IntentStore`.
pub type StartupIntentReconcilerSlot = Arc<OnceLock<StartupIntentReconciler>>;

/// Reconciles unsettled write-ahead allocation and restore intents at daemon startup.
#[derive(Clone, Debug)]
pub struct StartupIntentReconciler {
    store: Arc<IntentStore>,
    providers: BTreeMap<InstanceId, IntentProvider>,
}

impl StartupIntentReconciler {
    /// Creates a startup reconciler over `store` and `providers`.
    pub fn new(store: Arc<IntentStore>, providers: BTreeMap<InstanceId, IntentProvider>) -> Self {
        Self { store, providers }
    }

    /// Takes a point-in-time snapshot of unsettled intents currently on disk (captured BEFORE
    /// `driver::open` spawns background work so newly queued operations are never scanned).
    pub fn snapshot_unsettled(&self) -> Result<Vec<AllocationIntent>, IntentError> {
        self.store.list_unsettled()
    }

    /// Reconciles `candidates` captured prior to driver startup, skipping any `operation_id` in
    /// `skip_operations` and skipping any candidate already settled/removed on disk.
    pub async fn reconcile_candidates(
        &self,
        candidates: Vec<AllocationIntent>,
        daemon: &DaemonIdentity,
        skip_operations: &BTreeSet<OperationId>,
    ) -> Result<Vec<IntentResolution>, IntentError> {
        let mut resolutions = Vec::with_capacity(candidates.len());
        for intent in candidates {
            if skip_operations.contains(&intent.operation_id) {
                resolutions.push(IntentResolution::StillPending {
                    intent,
                    reason: "operation is actively recovering or live in kernel".into(),
                });
                continue;
            }
            if self.store.get(&intent.attempt_key)?.is_none() {
                continue;
            }
            resolutions.push(reconcile_one(&self.store, &self.providers, daemon, intent).await?);
        }
        Ok(resolutions)
    }

    /// Reconciles every unsettled intent in `store`, skipping any `operation_id` in
    /// `skip_operations` (actively recovering through kernel stage lookup).
    pub async fn reconcile_startup(
        &self,
        daemon: &DaemonIdentity,
        skip_operations: &BTreeSet<OperationId>,
    ) -> Result<Vec<IntentResolution>, IntentError> {
        let candidates = self.snapshot_unsettled()?;
        self.reconcile_candidates(candidates, daemon, skip_operations)
            .await
    }
}

pub(crate) fn wire_durability(
    durability: &crate::DurabilityOptions,
    instances: &Arc<Instances>,
    idle_actions: &BTreeMap<InstanceId, IdleAction>,
    clock: crate::idle::Now,
) -> crate::lifecycle::LifecycleDurability {
    if let (Some(slot), Some(store)) = (&durability.startup_reconciler, &durability.intents) {
        let _ = slot.set(build_startup_reconciler(store.clone(), instances));
    }
    crate::lifecycle::LifecycleDurability {
        idle_actions: Arc::new(idle_actions.clone()),
        intents: durability.intents.clone(),
        alerts: durability.alerts.clone(),
        now: Some(durability.now.clone().unwrap_or(clock)),
        allowance: durability.allowance.clone(),
        daily_spend: durability.resolve_daily_spend(),
    }
}

pub(crate) fn build_startup_reconciler(
    store: Arc<IntentStore>,
    instances: &Arc<Instances>,
) -> StartupIntentReconciler {
    let mut providers = BTreeMap::new();
    for (id, served) in &instances.by_id {
        let Some(inventory) = served.inventory.clone() else {
            continue;
        };
        let allocator = match &served.provisioning {
            Provisioning::Verbs(verbs) => verbs.allocator.clone(),
            Provisioning::Program(_) | Provisioning::None => None,
        };
        let captures = served
            .captures
            .clone()
            .or_else(|| served.restores.as_ref().and_then(|v| v.captures.clone()));
        let lifecycle = served.lifecycle.clone();
        let inst_ref = instances.clone();
        let inst_id = id.clone();
        let kind = served.kind.clone();
        let record_context = Arc::new(move |bare_name: &str, ctx: &str| {
            let qualified = format!("{kind}/{bare_name}");
            inst_ref
                .record_machine_context_for_instance(&inst_id, bare_name, &qualified, ctx)
                .map_err(|err| err.message)
        });
        providers.insert(
            id.clone(),
            IntentProvider {
                inventory,
                allocator,
                captures,
                lifecycle,
                record_context: Some(record_context),
            },
        );
    }
    StartupIntentReconciler::new(store, providers)
}

fn attempt_context(
    intent: &AllocationIntent,
    daemon: &DaemonIdentity,
) -> (OperationContext, LookupContext) {
    let fence = serde_json::from_value(Value::from(intent.fence))
        .unwrap_or_else(|_| serde_json::from_value(Value::from(0_u64)).expect("zero fence"));
    let attempt = Attempt {
        operation: intent.operation_id,
        restart: RestartCount::new(intent.restart),
        fence,
    };
    let capability = CapabilityName::new(sw_names::MACHINE_STAGE_MACHINE_V1)
        .expect("machine stage capability name is valid");
    let mut op = OperationContext::new(attempt, daemon.clone(), capability, None);
    if let Ok(key) = serde_json::from_value::<AttemptKey>(Value::String(intent.attempt_key.clone()))
    {
        op.key = key;
    }
    let lookup = op.lookup();
    (op, lookup)
}

async fn adopt_found(
    store: &IntentStore,
    provider: &IntentProvider,
    op: &OperationContext,
    intent: AllocationIntent,
    resource: Resource,
) -> Result<IntentResolution, IntentError> {
    let adopted_via_lifecycle = if let Some(lifecycle) = &provider.lifecycle {
        match lifecycle.adopt(op, &resource.name).await {
            Ok(()) => true,
            Err(err) => {
                return Ok(IntentResolution::StillPending {
                    intent,
                    reason: format!("lifecycle adopt failed for {}: {err}", resource.name),
                });
            }
        }
    } else {
        false
    };
    if let Some(ctx) = intent
        .effective_metadata
        .get("sw.context")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "default")
        && let Some(record_context) = &provider.record_context
        && let Err(err) = record_context(&resource.name, ctx)
    {
        let reason = format!(
            "context persistence failed for {} ({ctx}): {err}",
            resource.name
        );
        return Ok(IntentResolution::StillPending { intent, reason });
    }
    store.mark_settled(&intent.attempt_key)?;
    Ok(IntentResolution::Adopted {
        intent,
        resource: Box::new(resource),
        adopted_via_lifecycle,
    })
}

fn apply_recorded_snapshot(
    intent: &AllocationIntent,
    metadata: &mut BTreeMap<String, String>,
    lease_until: &mut Option<Timestamp>,
    reap_action: &mut Option<ReapAction>,
) {
    if intent.snapshot_recorded {
        *metadata = intent.effective_metadata.clone();
        *lease_until = intent.effective_lease_until;
        match intent.effective_lease_until {
            Some(until) => {
                metadata.insert(crate::reap::META_LEASE_UNTIL.to_owned(), until.to_string());
            }
            None => {
                metadata.remove(crate::reap::META_LEASE_UNTIL);
            }
        }
        *reap_action = intent.effective_reap_action;
    }
}

async fn reconcile_create_native(
    store: &IntentStore,
    provider: &IntentProvider,
    op: &OperationContext,
    lookup: &LookupContext,
    intent: &AllocationIntent,
    spec: Spec,
    ttl_seconds: Option<u64>,
) -> Result<Result<IntentResolution, bool>, IntentError> {
    let Some(allocator) = &provider.allocator else {
        return Ok(Err(false));
    };
    let mut req = AllocationRequest::create(Some(intent.target_name.clone()), spec, None);
    stamp_create_request(
        &mut req,
        &intent.attempt_key,
        IdleAction::Stop,
        ttl_seconds,
        None,
    );
    if let AllocationRequest::Create {
        metadata,
        reap_action,
        lease_until,
        ..
    } = &mut req
    {
        apply_recorded_snapshot(intent, metadata, lease_until, reap_action);
    }
    match allocator.reconcile(lookup, &req).await {
        Ok(Disposition::Completed { outcome, .. }) => {
            if let Some(resource) = resource_of(&outcome) {
                return Ok(Ok(adopt_found(
                    store,
                    provider,
                    op,
                    intent.clone(),
                    resource,
                )
                .await?));
            }
            Ok(Err(false))
        }
        Ok(Disposition::Pending { .. }) => Ok(Ok(IntentResolution::StillPending {
            intent: intent.clone(),
            reason: "provider reports allocation still pending".into(),
        })),
        Ok(Disposition::Absent { .. }) => Ok(Err(true)),
        Ok(Disposition::Unknown { .. }) | Err(_) => Ok(Err(false)),
    }
}

async fn reconcile_one(
    store: &IntentStore,
    providers: &BTreeMap<InstanceId, IntentProvider>,
    daemon: &DaemonIdentity,
    intent: AllocationIntent,
) -> Result<IntentResolution, IntentError> {
    let Some(provider) = providers.get(&intent.provider_instance) else {
        return Ok(IntentResolution::StillPending {
            reason: format!(
                "provider instance {} is not registered on this daemon",
                intent.provider_instance
            ),
            intent,
        });
    };
    let (op, lookup) = attempt_context(&intent, daemon);

    match &intent.request {
        Some(PersistedIntentRequest::RestoreNew { capture, spec }) => {
            let mut metadata = BTreeMap::new();
            let mut lease_until = None;
            let mut reap_action = None;
            apply_recorded_snapshot(&intent, &mut metadata, &mut lease_until, &mut reap_action);
            let restore_req = CaptureRequest::Restore {
                capture: capture.clone(),
                into: RestoreInto::New {
                    name: intent.target_name.clone(),
                    spec: spec.clone(),
                    metadata,
                    reap_action,
                    lease_until,
                },
            };
            if let Some(captures) = &provider.captures {
                match captures.reconcile(&lookup, &restore_req).await {
                    Ok(Disposition::Completed { outcome, .. }) => {
                        if let Some(resource) = resource_of(&outcome) {
                            return adopt_found(store, provider, &op, intent, resource).await;
                        }
                    }
                    Ok(Disposition::Pending { .. }) => {
                        return Ok(IntentResolution::StillPending {
                            intent,
                            reason: "provider reports capture restore still pending".into(),
                        });
                    }
                    Ok(Disposition::Absent { .. } | Disposition::Unknown { .. }) | Err(_) => {}
                }
            }
        }
        Some(PersistedIntentRequest::Create { spec, ttl_seconds }) => {
            if let Ok(resolution) = reconcile_create_native(
                store,
                provider,
                &op,
                &lookup,
                &intent,
                spec.clone(),
                *ttl_seconds,
            )
            .await?
            {
                return Ok(resolution);
            }
        }
        None => {
            if let Ok(resolution) = reconcile_create_native(
                store,
                provider,
                &op,
                &lookup,
                &intent,
                Spec::default(),
                None,
            )
            .await?
            {
                return Ok(resolution);
            }
        }
    }

    match provider.inventory.observe(InventoryQuery::default()).await {
        Ok(page) if page.complete() => {
            let untagged_same_name_exists = page.resources.iter().any(|r| {
                r.name == intent.target_name && !r.metadata.contains_key(ATTEMPT_METADATA_KEY)
            });
            if let Some(resource) = find_by_attempt_metadata(&page, &intent.attempt_key) {
                adopt_found(store, provider, &op, intent, resource).await
            } else if untagged_same_name_exists {
                Ok(IntentResolution::StillPending {
                    intent,
                    reason: "target exists in inventory without attempt tag; preserving intent"
                        .into(),
                })
            } else {
                store.mark_abandoned(&intent.attempt_key)?;
                Ok(IntentResolution::Abandoned {
                    intent,
                    reason: "attempt absent from complete provider inventory".into(),
                })
            }
        }
        Ok(_) => Ok(IntentResolution::StillPending {
            intent,
            reason: "provider inventory read was incomplete".into(),
        }),
        Err(err) => Ok(IntentResolution::StillPending {
            intent,
            reason: format!("provider inventory read failed: {err}"),
        }),
    }
}

/// Reconciles unsettled write-ahead allocation and restore intents in `store`, skipping any
/// `operation_id` in `skip_operations` (actively recovering through kernel stage lookup).
pub async fn reconcile_unsettled_intents_excluding(
    store: &IntentStore,
    providers: &BTreeMap<InstanceId, IntentProvider>,
    daemon: &DaemonIdentity,
    skip_operations: &BTreeSet<OperationId>,
) -> Result<Vec<IntentResolution>, IntentError> {
    let unsettled = store.list_unsettled()?;
    let mut resolutions = Vec::with_capacity(unsettled.len());
    for intent in unsettled {
        if skip_operations.contains(&intent.operation_id) {
            resolutions.push(IntentResolution::StillPending {
                intent,
                reason: "operation is actively recovering through kernel stage lookup".into(),
            });
            continue;
        }
        resolutions.push(reconcile_one(store, providers, daemon, intent).await?);
    }
    Ok(resolutions)
}

/// Reconciles every unsettled write-ahead allocation intent in `store` on startup or resume.
pub async fn reconcile_unsettled_intents(
    store: &IntentStore,
    providers: &BTreeMap<InstanceId, IntentProvider>,
    daemon: &DaemonIdentity,
) -> Result<Vec<IntentResolution>, IntentError> {
    reconcile_unsettled_intents_excluding(store, providers, daemon, &BTreeSet::new()).await
}
