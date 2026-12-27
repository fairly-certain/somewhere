//! Pre-flight write-ahead intent and metadata-fallback helpers for `lifecycle/staging.rs`.

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{InventoryQuery, LookupContext, OperationContext, Resource, resource_of};
use sw_kernel_types::{
    ContextId, Delegation, Disposition, EffectError, Observation, OperationId, OperationState,
    Terminal,
};

use super::{LifecycleDurability, Resolved};
use crate::handlers::{Instances, refused};
use crate::intent::{
    ATTEMPT_METADATA_KEY, AllocationIntent, MANAGED_METADATA_KEY, MANAGED_METADATA_VALUE,
    PersistedIntentRequest, find_by_attempt_metadata, is_refused, stamp_create_request,
};
use crate::provisioning::{Making, Verbs, resource_made};
use crate::stages::{LifecycleKind, LifecycleRequest, Stage};

/// Stamps the canonical `forge.context` / `context` metadata entries onto a create request.
pub(super) fn stamp_context_metadata(
    stage: Stage,
    request: &mut LifecycleRequest,
    context: &ContextId,
) {
    if stage != Stage::Machine || request.operation != LifecycleKind::Create {
        return;
    }
    request.metadata.remove("sw.context");
    request.metadata.remove("context");
    if !context.is_default() {
        let ctx = context.as_str().to_owned();
        request
            .metadata
            .insert("sw.context".to_owned(), ctx.clone());
        request.metadata.insert("context".to_owned(), ctx);
    }
}

/// Persists a non-default context binding for a newly created (or reconciled-created) machine.
pub(super) fn record_created_context(
    instances: &Instances,
    stage: Stage,
    resolved: &Resolved,
    context: &ContextId,
) -> Result<(), EffectError> {
    if stage == Stage::Machine
        && resolved.request.operation == LifecycleKind::Create
        && !context.is_default()
        && let Some(served) = instances.by_id.get(&resolved.instance)
    {
        let qualified = format!("{}/{}", served.kind, resolved.request.machine);
        instances.record_machine_context_for_instance(
            &resolved.instance,
            &resolved.request.machine,
            &qualified,
            context.as_str(),
        )?;
    }
    Ok(())
}

/// Resolves a sealed `machine.checkpoint.v1` Operation ID (`op_...`) in `request.from` to the
/// provider capture ID that `Captures::restore` expects. Non-`op_` values pass through unchanged.
/// Fails closed if the operation is missing, belongs to another context or provider instance,
/// did not succeed, carries no seal, or yields no readable capture ID.
pub(super) async fn resolve_from_checkpoint(
    instances: &Instances,
    stage: Stage,
    resolved: &mut Resolved,
    context: &ContextId,
) -> Result<(), EffectError> {
    if stage != Stage::Machine || resolved.request.operation != LifecycleKind::Create {
        return Ok(());
    }
    let Some(from_id) = resolved.request.from.clone() else {
        return Ok(());
    };
    if !from_id.starts_with("op_") {
        return Ok(());
    }
    let unsealed = |why: String| {
        refused(
            crate::reason::SW_CHECKPOINT_UNSEALED,
            format!("{from_id} is not a sealed {}: {why}", crate::CHECKPOINT),
        )
    };
    let op_id: OperationId = from_id
        .parse()
        .map_err(|_| unsealed("not a valid Operation ID".into()))?;
    let daemon = instances.daemon.get().ok_or_else(|| EffectError {
        retryable: true,
        ..unsealed("the daemon is not open yet".into())
    })?;
    let read = daemon
        .operation(op_id)
        .await
        .map_err(|e| unsealed(e.to_string()))?
        .ok_or_else(|| {
            refused(
                sw_kernel_types::reason::SW_OPERATION_UNKNOWN,
                format!("{from_id} is not a known Operation on this daemon"),
            )
        })?;
    if read.context != *context {
        return Err(refused(
            sw_kernel_types::reason::SW_OPERATION_UNKNOWN,
            format!(
                "{from_id} is not a known Operation in context {}",
                context.as_str()
            ),
        ));
    }
    if read.capability.as_str() != crate::CHECKPOINT {
        return Err(unsealed(format!("it is a {}", read.capability)));
    }
    if read.state != OperationState::Settled(Terminal::Succeeded) {
        return Err(unsealed(format!(
            "its state is {:?}, not succeeded",
            read.state
        )));
    }
    let seal = read
        .sealed
        .ok_or_else(|| unsealed("its result records no seal".into()))?;
    let member = |n: &str| read.arguments.get(n).and_then(Value::as_str);
    let cp_machine = member("machine").unwrap_or_default();
    let cp_instance = member("instance");
    let (cp_id, cp_served, cp_name) = instances
        .target(cp_machine, cp_instance)
        .map_err(|_| unsealed("its machine or provider instance is unknown".into()))?;
    if cp_id != resolved.instance {
        return Err(unsealed(format!(
            "it belongs to provider instance {cp_id}, not {}",
            resolved.instance
        )));
    }
    let canonical = format!("{}/{}", cp_served.kind, cp_name.name);
    if seal.resource != canonical {
        return Err(unsealed(format!(
            "it sealed {}, not {canonical}",
            seal.resource
        )));
    }
    let captures = cp_served.captures.as_ref().ok_or_else(|| {
        unsealed(format!(
            "the {} instance {cp_id} serves no captures",
            cp_served.kind
        ))
    })?;
    let capture = captures.sealed(&seal.capture).ok_or_else(|| {
        unsealed(format!(
            "its seal names no capture the {} instance {cp_id} reads",
            cp_served.kind
        ))
    })?;
    super::ttl::assert_checkpoint_not_retired(daemon, &from_id).await?;
    resolved.request.from = Some(capture.0);
    Ok(())
}

/// Whether `making` records a pre-flight [`AllocationIntent`] (`Allocate::Create` or
/// `RestoreInto::New`).
fn has_preflight_intent(making: &Making) -> bool {
    matches!(
        making,
        Making::Allocate {
            request: sw_compute::AllocationRequest::Create { .. },
            ..
        } | Making::Restore {
            request: sw_compute::CaptureRequest::Restore {
                into: sw_compute::RestoreInto::New { .. },
                ..
            },
            ..
        }
    )
}

/// Reconciles `Stage::Machine` on `Provisioning::Verbs`, anchoring default leases on the original
/// recorded intent (or `accepted`) and restoring recorded effective metadata/lease fields.
pub(super) async fn reconcile_machine_stage_verbs(
    verbs: &Verbs,
    resolved: &Resolved,
    at: &LookupContext,
    provider: &str,
    durability: &LifecycleDurability,
    delegation: Option<&Delegation>,
    accepted: Timestamp,
) -> Result<Result<(Resource, Observation), Disposition>, EffectError> {
    let recorded_intent = match &durability.intents {
        Some(store) => match store.get(at.key.as_str()) {
            Ok(intent) => intent,
            Err(err) => {
                return Ok(Err(Disposition::Unknown {
                    observation: Observation {
                        provider: provider.to_owned(),
                        native: json!({
                            "stage": Stage::Machine,
                            "intent_store_error": err.to_string(),
                        }),
                    },
                }));
            }
        },
        None => None,
    };
    let anchor_now = recorded_intent
        .as_ref()
        .map(|i| i.created_at)
        .unwrap_or(accepted);
    let mut making = verbs.making(
        &resolved.instance,
        &resolved.request,
        Some(at.attempt.operation),
    )?;
    let _ = prepare_making(
        &mut making,
        resolved,
        at.key.as_str(),
        durability,
        delegation,
        Some(anchor_now),
    );
    restore_intent_effective_fields(&mut making, recorded_intent.as_ref());
    reconcile_with_metadata_fallback(verbs, &making, at, provider, durability).await
}

/// Stamps `forge.attempt`, `forge.managed`, `forge.lease_until` (falling back to
/// `delegation.compute_allowance.default_lease_minutes` anchored on `anchor_now`), and
/// `reap_action` onto `making`, returning `true` when `making` is `Making::Allocate`.
pub(super) fn prepare_making(
    making: &mut Making,
    resolved: &Resolved,
    attempt_key: &str,
    durability: &LifecycleDurability,
    delegation: Option<&Delegation>,
    anchor_now: Option<Timestamp>,
) -> bool {
    let idle_action = durability
        .idle_actions
        .get(&resolved.instance)
        .copied()
        .unwrap_or_default();
    let del_secs = delegation
        .and_then(|d| d.compute_allowance.as_ref())
        .and_then(|a| a.default_lease_minutes)
        .map(|m| u64::from(m).saturating_mul(60));
    let pol_secs = durability
        .allowance
        .as_ref()
        .and_then(|a| a.max_lease_seconds);
    let default_secs = match (pol_secs, del_secs) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let default_lease = default_secs.and_then(|secs| {
        let anchor = anchor_now.or_else(|| durability.now.as_ref().and_then(|f| f()))?;
        let secs_i64 = i64::try_from(secs).ok()?;
        anchor.checked_add(SignedDuration::from_secs(secs_i64)).ok()
    });
    let has_ttl = resolved.request.ttl_seconds.is_some();
    let is_allocate = match making {
        Making::Allocate { request, .. } => {
            stamp_create_request(request, attempt_key, idle_action, None, default_lease);
            true
        }
        Making::Restore {
            request:
                sw_compute::CaptureRequest::Restore {
                    into:
                        sw_compute::RestoreInto::New {
                            metadata,
                            reap_action,
                            lease_until,
                            ..
                        },
                    ..
                },
            ..
        } => {
            metadata.insert(ATTEMPT_METADATA_KEY.to_owned(), attempt_key.to_owned());
            metadata.insert(
                MANAGED_METADATA_KEY.to_owned(),
                MANAGED_METADATA_VALUE.to_owned(),
            );
            if reap_action.is_none() {
                *reap_action = Some(crate::intent::reap_action_for(idle_action));
            }
            if lease_until.is_none()
                && !has_ttl
                && let Some(until) = default_lease
            {
                *lease_until = Some(until);
                metadata
                    .entry(crate::reap::META_LEASE_UNTIL.to_owned())
                    .or_insert_with(|| until.to_string());
            }
            false
        }
        Making::Restore { .. } => false,
    };
    if has_ttl {
        super::ttl::apply_canonical_ttl(making, &resolved.request, anchor_now);
    }
    is_allocate
}

/// Restores the original attempt's `effective_metadata`, `effective_lease_until`, and
/// `effective_reap_action` recorded in a pre-flight [`AllocationIntent`] onto `making` during
/// reconciliation. When `snapshot_recorded` is true, replays the exact snapshot (including
/// `lease_until: None`).
pub(super) fn restore_intent_effective_fields(
    making: &mut Making,
    intent: Option<&AllocationIntent>,
) {
    let Some(intent) = intent else {
        return;
    };
    match making {
        Making::Allocate {
            request:
                sw_compute::AllocationRequest::Create {
                    metadata,
                    reap_action,
                    lease_until,
                    ..
                },
            ..
        }
        | Making::Restore {
            request:
                sw_compute::CaptureRequest::Restore {
                    into:
                        sw_compute::RestoreInto::New {
                            metadata,
                            reap_action,
                            lease_until,
                            ..
                        },
                    ..
                },
            ..
        } => {
            if intent.snapshot_recorded {
                *metadata = intent.effective_metadata.clone();
                *lease_until = intent.effective_lease_until;
                match intent.effective_lease_until {
                    Some(until) => {
                        metadata
                            .insert(crate::reap::META_LEASE_UNTIL.to_owned(), until.to_string());
                    }
                    None => {
                        metadata.remove(crate::reap::META_LEASE_UNTIL);
                    }
                }
                *reap_action = intent.effective_reap_action;
            } else {
                if !intent.effective_metadata.is_empty() {
                    *metadata = intent.effective_metadata.clone();
                }
                if let Some(until) = intent.effective_lease_until {
                    *lease_until = Some(until);
                    metadata.insert(crate::reap::META_LEASE_UNTIL.to_owned(), until.to_string());
                }
                if let Some(ra) = intent.effective_reap_action {
                    *reap_action = Some(ra);
                }
            }
        }
        Making::Allocate { .. } | Making::Restore { .. } => {}
    }
}

/// Persists a write-ahead allocation intent before invoking `making.apply(op)` and settles or
/// abandons it according to the provider's answer (covering both `Allocate::Create` and
/// `RestoreInto::New`).
pub(super) async fn apply_with_intent(
    making: &Making,
    resolved: &Resolved,
    op: &OperationContext,
    durability: &LifecycleDurability,
    _is_allocate: bool,
) -> Result<Resource, EffectError> {
    let track_intent = has_preflight_intent(making);
    if track_intent && let Some(store) = &durability.intents {
        let created_at = durability
            .now
            .as_ref()
            .and_then(|f| f())
            .unwrap_or(Timestamp::UNIX_EPOCH);
        let mut intent = AllocationIntent::from_context(
            op,
            resolved.instance.clone(),
            &resolved.request.machine,
            created_at,
        );
        match making {
            Making::Allocate {
                request:
                    sw_compute::AllocationRequest::Create {
                        spec,
                        metadata,
                        ttl_seconds,
                        reap_action,
                        lease_until,
                        ..
                    },
                ..
            } => {
                intent.request = Some(PersistedIntentRequest::Create {
                    spec: spec.clone(),
                    ttl_seconds: *ttl_seconds,
                });
                intent.snapshot_recorded = true;
                intent.effective_metadata = metadata.clone();
                intent.effective_lease_until = *lease_until;
                intent.effective_reap_action = *reap_action;
            }
            Making::Restore {
                request:
                    sw_compute::CaptureRequest::Restore {
                        capture,
                        into:
                            sw_compute::RestoreInto::New {
                                spec,
                                metadata,
                                reap_action,
                                lease_until,
                                ..
                            },
                    },
                ..
            } => {
                intent.request = Some(PersistedIntentRequest::RestoreNew {
                    capture: capture.clone(),
                    spec: spec.clone(),
                });
                intent.snapshot_recorded = true;
                intent.effective_metadata = metadata.clone();
                intent.effective_lease_until = *lease_until;
                intent.effective_reap_action = *reap_action;
            }
            Making::Allocate { .. } | Making::Restore { .. } => {}
        }
        store
            .record(&intent)
            .map_err(|e| refused(sw_kernel_types::reason::SW_STORE, e.to_string()))?;
    }
    match making.apply(op).await {
        Ok(resource) => {
            if track_intent && let Some(store) = &durability.intents {
                let _ = store.mark_settled(op.key.as_str());
            }
            Ok(resource)
        }
        Err(err) => {
            if track_intent
                && is_refused(&err)
                && let Some(store) = &durability.intents
            {
                let _ = store.mark_abandoned(op.key.as_str());
            }
            Err(err.into())
        }
    }
}

/// Checks whether an already-listed machine belongs to `op` via provider reconcile or
/// `metadata["sw.attempt"]` fallback, adopting it and settling any pending intent.
pub(super) async fn adopt_if_own(
    verbs: &Verbs,
    making: &Making,
    listed: Resource,
    op: &OperationContext,
    durability: &LifecycleDurability,
) -> Result<Option<Resource>, EffectError> {
    let track_intent = has_preflight_intent(making);
    if let Some(own) = resource_made(&making.reconcile(&op.lookup()).await?) {
        if track_intent && let Some(store) = &durability.intents {
            let _ = store.mark_settled(op.key.as_str());
        }
        return Ok(Some(own));
    }
    if track_intent
        && listed
            .metadata
            .get(ATTEMPT_METADATA_KEY)
            .map(String::as_str)
            == Some(op.key.as_str())
    {
        verbs.lifecycle.adopt(op, &listed.name).await?;
        if let Some(store) = &durability.intents {
            let _ = store.mark_settled(op.key.as_str());
        }
        return Ok(Some(listed));
    }
    if track_intent
        && listed
            .metadata
            .get(ATTEMPT_METADATA_KEY)
            .is_some_and(|tag| tag != op.key.as_str())
        && let Some(store) = &durability.intents
    {
        let _ = store.mark_abandoned(op.key.as_str());
    }
    Ok(None)
}

fn making_target_name(making: &Making) -> Option<&str> {
    match making {
        Making::Allocate {
            request: sw_compute::AllocationRequest::Create { name, .. },
            ..
        } => name.as_deref(),
        Making::Restore {
            request:
                sw_compute::CaptureRequest::Restore {
                    into: sw_compute::RestoreInto::New { name, .. },
                    ..
                },
            ..
        } => Some(name.as_str()),
        _ => None,
    }
}

/// Reconciles an interrupted machine-stage allocation, falling back to `inventory.observe`
/// matching `metadata["sw.attempt"] == at.key` when the provider has no `/operations` ledger.
pub(super) async fn reconcile_with_metadata_fallback(
    verbs: &Verbs,
    making: &Making,
    at: &LookupContext,
    provider: &str,
    durability: &LifecycleDurability,
) -> Result<Result<(Resource, Observation), Disposition>, EffectError> {
    let track_intent = has_preflight_intent(making);
    match making.reconcile(at).await? {
        Disposition::Completed {
            outcome,
            observation,
        } => match resource_of(&outcome) {
            Some(resource) => {
                if track_intent && let Some(store) = &durability.intents {
                    let _ = store.mark_settled(at.key.as_str());
                }
                Ok(Ok((resource, observation)))
            }
            None => Ok(Err(Disposition::Unknown { observation })),
        },
        other @ (Disposition::Unknown { .. } | Disposition::Absent { .. }) => {
            if let Ok(page) = verbs.inventory.observe(InventoryQuery::default()).await {
                if track_intent
                    && let Some(resource) = find_by_attempt_metadata(&page, at.key.as_str())
                {
                    let adopt_op = OperationContext::new(
                        at.attempt,
                        at.daemon.clone(),
                        at.capability.clone(),
                        None,
                    );
                    verbs.lifecycle.adopt(&adopt_op, &resource.name).await?;
                    if let Some(store) = &durability.intents {
                        let _ = store.mark_settled(at.key.as_str());
                    }
                    let observation = Observation {
                        provider: provider.to_owned(),
                        native: json!({
                            "stage": Stage::Machine,
                            "found": true,
                            "matched_metadata": ATTEMPT_METADATA_KEY,
                        }),
                    };
                    return Ok(Ok((resource, observation)));
                }
                let untagged_same_name_exists = making_target_name(making).is_some_and(|target| {
                    page.resources
                        .iter()
                        .any(|r| r.name == target && !r.metadata.contains_key(ATTEMPT_METADATA_KEY))
                });
                if matches!(other, Disposition::Absent { .. }) {
                    if untagged_same_name_exists {
                        let observation = Observation {
                            provider: provider.to_owned(),
                            native: json!({
                                "stage": Stage::Machine,
                                "found": true,
                                "untagged_target": making_target_name(making),
                            }),
                        };
                        return Ok(Err(Disposition::Unknown { observation }));
                    }
                    if page.complete()
                        && track_intent
                        && let Some(store) = &durability.intents
                    {
                        let _ = store.mark_abandoned(at.key.as_str());
                    }
                }
            }
            Ok(Err(other))
        }
        other => Ok(Err(other)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::Arc;

    use sw_compose::{
        CheckpointSummary, ComposeFuture, CoreError, DaemonHandle, DaemonInfo, FamilyDaemon,
        FamilyDaemonSlot, OperationSummary,
    };
    use sw_compute::{
        Action, CaptureId, CaptureReceipt, CaptureRequest, Captures, InstanceId, Inventory,
        InventoryPage, InventoryQuery, Isolation, Lifecycle, LifecycleAction, MachineState,
        Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
        RestoreInto, TransitionReceipt, TransitionRequest,
    };
    use sw_kernel_types::checkpoint::Seal;
    use sw_kernel_types::{
        CapabilityName, Cursor, DaemonId, DecisionId, Disposition, Epoch, IntentKey, Observation,
        OperationId, OperationState, Principal, ProviderClass, Scope, ViewPage, ViewRequest,
    };

    use super::*;
    use crate::freshness::{FreshnessHandles, InventoryFreshness};
    use crate::handlers::{Idleness, Served};
    use crate::provisioning::Verbs;

    #[derive(Debug)]
    struct MockCaptures {
        restored: std::sync::Mutex<Vec<(CaptureId, RestoreInto)>>,
    }

    impl Captures for MockCaptures {
        fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
            Ok(())
        }
        fn sealed(&self, capture: &Value) -> Option<CaptureId> {
            capture
                .get("capture")
                .and_then(Value::as_str)
                .map(|c| CaptureId(c.to_owned()))
        }
        fn apply<'a>(
            &'a self,
            _: &'a OperationContext,
            req: CaptureRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
            if let CaptureRequest::Restore { capture, into } = req {
                self.restored
                    .lock()
                    .expect("lock")
                    .push((capture.clone(), into));
                return Box::pin(async move {
                    Ok(CaptureReceipt {
                        action: Action::RESTORE,
                        capture,
                        resource: dummy_resource("new-vm"),
                        repeated: false,
                        native: json!({}),
                    })
                });
            }
            unreachable!("only restore expected")
        }
        fn reconcile<'a>(
            &'a self,
            _: &'a LookupContext,
            _: &'a CaptureRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<Disposition, ProviderError>> {
            Box::pin(async {
                Ok(Disposition::Unknown {
                    observation: Observation {
                        provider: "boat".into(),
                        native: json!({}),
                    },
                })
            })
        }
        fn export<'a>(
            &'a self,
            _: &'a OperationContext,
            _: &'a Value,
            _: &'a Path,
        ) -> sw_kernel_types::EffectFuture<'a, Result<sw_compute::ExportedCapture, ProviderError>>
        {
            unreachable!("not used")
        }
        fn import<'a>(
            &'a self,
            _: &'a OperationContext,
            _: &'a Path,
        ) -> sw_kernel_types::EffectFuture<'a, Result<sw_compute::ImportedCapture, ProviderError>>
        {
            unreachable!("not used")
        }
    }

    #[derive(Debug)]
    struct NoopInv;
    impl Inventory for NoopInv {
        fn observe(
            &self,
            _: InventoryQuery,
        ) -> sw_kernel_types::EffectFuture<'_, Result<InventoryPage, ProviderError>> {
            Box::pin(async {
                Ok(InventoryPage {
                    resources: Vec::new(),
                    coverage: Vec::new(),
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    #[derive(Debug)]
    struct NoopLc;
    impl Lifecycle for NoopLc {
        fn transition<'a>(
            &'a self,
            _: &'a OperationContext,
            req: TransitionRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
            Box::pin(async move {
                Ok(TransitionReceipt {
                    action: req.action,
                    resource: dummy_resource(&req.resource),
                    changed: false,
                    repeated: false,
                    native: json!({}),
                })
            })
        }
        fn reconcile<'a>(
            &'a self,
            _: &'a LookupContext,
            _: &'a TransitionRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<Disposition, ProviderError>> {
            unreachable!()
        }
    }

    #[derive(Debug)]
    struct MockDaemon {
        info: DaemonInfo,
        ops: BTreeMap<OperationId, OperationSummary>,
    }

    impl DaemonHandle for MockDaemon {
        fn info(&self) -> &DaemonInfo {
            &self.info
        }
        fn now(&self) -> Timestamp {
            self.info.started
        }
        fn view<'a>(&'a self, _: ViewRequest) -> ComposeFuture<'a, Result<ViewPage, CoreError>> {
            unreachable!()
        }
        fn by_key<'a>(
            &'a self,
            _: Scope,
            _: IntentKey,
        ) -> ComposeFuture<'a, Result<Option<OperationId>, CoreError>> {
            unreachable!()
        }
        fn operation_summary<'a>(
            &'a self,
            id: OperationId,
        ) -> ComposeFuture<'a, Result<Option<OperationSummary>, CoreError>> {
            let found = self.ops.get(&id).cloned();
            Box::pin(async move { Ok(found) })
        }
        fn operations_of<'a>(
            &'a self,
            caps: Vec<CapabilityName>,
        ) -> ComposeFuture<'a, Result<Vec<OperationSummary>, CoreError>> {
            let found: Vec<OperationSummary> = self
                .ops
                .values()
                .filter(|op| caps.contains(&op.capability))
                .cloned()
                .collect();
            Box::pin(async move { Ok(found) })
        }
        fn grant_holds<'a>(&'a self, _: DecisionId) -> ComposeFuture<'a, Result<bool, CoreError>> {
            unreachable!()
        }
        fn checkpoint<'a>(
            &'a self,
            _: &'a str,
        ) -> ComposeFuture<'a, Result<Option<CheckpointSummary>, CoreError>> {
            unreachable!()
        }
        fn snapshot_store_into<'a>(&'a self, _: &'a Path) -> ComposeFuture<'a, Result<(), String>> {
            unreachable!()
        }
    }

    fn dummy_resource(name: &str) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(1),
            state: MachineState::Stopped,
            platform: Platform::default(),
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_summary(
        id: OperationId,
        context: ContextId,
        cap: &str,
        instance: &str,
        machine: &str,
        state: OperationState,
        sealed: Option<Seal>,
        ts: Timestamp,
    ) -> OperationSummary {
        OperationSummary {
            id,
            parent: None,
            context,
            capability: CapabilityName::new(cap).unwrap(),
            principal: "alice@test".parse::<Principal>().unwrap(),
            delegation: None,
            arguments: json!({"machine": machine, "instance": instance}),
            accepted_at: ts,
            state,
            result_output: Some(Default::default()),
            sealed,
        }
    }

    fn mk_resolved(instance: &str, captures: Arc<MockCaptures>, from: &str) -> Resolved {
        let req = LifecycleRequest {
            operation: LifecycleKind::Create,
            machine: "new-vm".into(),
            branch: None,
            from: Some(from.into()),
            seed: None,
            resource_profile: None,
            memory_mib: None,
            offline: false,
            no_credentials: false,
            no_agent_credentials: false,
            refresh_db: false,
            resume: false,
            repair: false,
            lease_until: None,
            ttl_seconds: None,
            ttl_mode: None,
            reap_action: None,
            metadata: BTreeMap::new(),
        };
        Resolved {
            instance: InstanceId::new(instance).unwrap(),
            provisioning: crate::provisioning::Provisioning::Verbs(Verbs {
                inventory: Arc::new(NoopInv),
                allocator: None,
                lifecycle: Arc::new(NoopLc),
                captures: Some(captures),
                channels: None,
                executor: None,
                profile: None,
            }),
            request: req,
            reverts: true,
        }
    }

    #[tokio::test]
    async fn resolve_from_checkpoint_passes_snapshot_and_resolves_or_refuses_op_ids() {
        let ts: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let op_ok = OperationId::from_parts(ts, 1);
        let op_other_ctx = OperationId::from_parts(ts, 2);
        let op_other_inst = OperationId::from_parts(ts, 3);
        let op_not_cp = OperationId::from_parts(ts, 4);
        let op_unsealed = OperationId::from_parts(ts, 5);
        let op_missing = OperationId::from_parts(ts, 6);

        let work: ContextId = "work".parse().unwrap();
        let ops_ctx: ContextId = "ops".parse().unwrap();

        let seal = |res: &str, cap: &str| {
            Some(Seal {
                resource: res.into(),
                boundary: Cursor {
                    authority: DaemonId::from_parts(ts, 1),
                    epoch: Epoch::FIRST,
                    seq: sw_kernel_types::Seq::new(1),
                },
                capture: json!({"capture": cap}),
            })
        };
        let ok_state = OperationState::Settled(Terminal::Succeeded);
        let failed_state =
            OperationState::Settled(Terminal::Failed(crate::reason::SW_CHECKPOINT_UNSEALED));

        let mut ops = BTreeMap::new();
        ops.insert(
            op_ok,
            mk_summary(
                op_ok,
                work.clone(),
                crate::CHECKPOINT,
                "boat",
                "boat/src",
                ok_state.clone(),
                seal("boat/src", "forge-boat-snap-1"),
                ts,
            ),
        );
        ops.insert(
            op_other_ctx,
            mk_summary(
                op_other_ctx,
                ops_ctx,
                crate::CHECKPOINT,
                "boat",
                "boat/src",
                ok_state.clone(),
                seal("boat/src", "forge-boat-secret"),
                ts,
            ),
        );
        ops.insert(
            op_other_inst,
            mk_summary(
                op_other_inst,
                work.clone(),
                crate::CHECKPOINT,
                "local",
                "local/src",
                ok_state.clone(),
                seal("local/src", "local-cap"),
                ts,
            ),
        );
        ops.insert(
            op_not_cp,
            mk_summary(
                op_not_cp,
                work.clone(),
                crate::START,
                "boat",
                "boat/src",
                ok_state,
                None,
                ts,
            ),
        );
        ops.insert(
            op_unsealed,
            mk_summary(
                op_unsealed,
                work.clone(),
                crate::CHECKPOINT,
                "boat",
                "boat/src",
                failed_state,
                None,
                ts,
            ),
        );

        let slot = FamilyDaemonSlot::default();
        slot.fill(&FamilyDaemon::new(Arc::new(MockDaemon {
            info: DaemonInfo {
                id: DaemonId::from_parts(ts, 1),
                epoch: Epoch::FIRST,
                lifetime: OperationId::from_parts(ts, 99),
                build: "test".into(),
                started: ts,
                protocol: BTreeMap::new(),
            },
            ops,
        })));

        let captures = Arc::new(MockCaptures {
            restored: std::sync::Mutex::new(Vec::new()),
        });
        let served = |kind: &str| Served {
            kind: ProviderKind::new(kind).unwrap(),
            emulator_path: None,
            class: ProviderClass::EvidenceOnly,
            isolation: Isolation::Container,
            inventory: Some(Arc::new(NoopInv)),
            lifecycle: Some(Arc::new(NoopLc)),
            provisioning: crate::provisioning::Provisioning::None,
            ready: None,
            guest: None,
            idleness: Idleness::Reported,
            captures: Some(captures.clone()),
            executor: None,
            file_transfer: None,
            preview: None,
            channel: false,
            restores: None,
            data_locality: None,
            cost: None,
            economics: None,
        };
        let instances = Instances::new(
            InstanceId::new("boat").unwrap(),
            "host".into(),
            BTreeMap::from([
                (InstanceId::new("boat").unwrap(), served("boat")),
                (InstanceId::new("local").unwrap(), served("local")),
            ]),
            slot,
            Arc::new(InventoryFreshness::new(FreshnessHandles::new())),
            &crate::GuestUpgradeOptions::default(),
            None,
        );

        // 1. Direct snapshot name passes through unchanged to Captures::restore.
        let mut direct = mk_resolved("boat", captures.clone(), "blood-0.0.25-wasm");
        resolve_from_checkpoint(&instances, Stage::Machine, &mut direct, &work)
            .await
            .expect("direct snapshot passes through");
        assert_eq!(direct.request.from.as_deref(), Some("blood-0.0.25-wasm"));

        // 2. Sealed checkpoint op_... resolves to provider capture ID and flows to RestoreInto::New.
        let mut from_op = mk_resolved("boat", captures.clone(), &op_ok.to_string());
        resolve_from_checkpoint(&instances, Stage::Machine, &mut from_op, &work)
            .await
            .expect("sealed op resolves");
        assert_eq!(from_op.request.from.as_deref(), Some("forge-boat-snap-1"));
        let crate::provisioning::Provisioning::Verbs(verbs) = &from_op.provisioning else {
            panic!("expected verbs");
        };
        let making = verbs
            .making(&from_op.instance, &from_op.request, Some(op_ok))
            .expect("making");
        let op_ctx = OperationContext::unleased(
            op_ok,
            sw_kernel_types::DaemonIdentity::alone(DaemonId::from_parts(ts, 1)),
            CapabilityName::new(crate::stages::Stage::Machine.capability()).unwrap(),
            None,
        );
        making.apply(&op_ctx).await.expect("restore");
        {
            let restored = captures.restored.lock().expect("lock");
            assert_eq!(restored.len(), 1);
            assert_eq!(restored[0].0.0, "forge-boat-snap-1");
            assert!(matches!(restored[0].1, RestoreInto::New { ref name, .. } if name == "new-vm"));
        }

        // 3. Fail-closed refusals for missing, cross-context, cross-provider, wrong-cap, failed.
        let err_missing = resolve_from_checkpoint(
            &instances,
            Stage::Machine,
            &mut mk_resolved("boat", captures.clone(), &op_missing.to_string()),
            &work,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_missing.reason,
            sw_kernel_types::reason::SW_OPERATION_UNKNOWN
        );

        let err_ctx = resolve_from_checkpoint(
            &instances,
            Stage::Machine,
            &mut mk_resolved("boat", captures.clone(), &op_other_ctx.to_string()),
            &work,
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_ctx.reason,
            sw_kernel_types::reason::SW_OPERATION_UNKNOWN
        );

        for (bad_op, label) in [
            (op_other_inst, "cross-provider"),
            (op_not_cp, "wrong-capability"),
            (op_unsealed, "failed-unsealed"),
        ] {
            let err = resolve_from_checkpoint(
                &instances,
                Stage::Machine,
                &mut mk_resolved("boat", captures.clone(), &bad_op.to_string()),
                &work,
            )
            .await
            .unwrap_err();
            assert_eq!(
                err.reason,
                crate::reason::SW_CHECKPOINT_UNSEALED,
                "{label}: {err:?}"
            );
        }
    }
}
