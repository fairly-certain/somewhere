//! Pre-flight write-ahead intent and metadata-fallback helpers for `lifecycle/staging.rs`.

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use sw_compute::{
    Clock, InventoryQuery, LookupContext, MachineState, OperationContext, Resource, resource_of,
};
use sw_kernel_types::{
    ContextId, Delegation, Disposition, EffectError, Observation, OperationId, OperationState,
    Terminal,
};

use super::{LifecycleDurability, Resolved};
use crate::handlers::{Instances, refused};
use crate::intent::{
    ATTEMPT_METADATA_KEY, AllocationIntent, PersistedIntentRequest, find_by_attempt_metadata,
    is_refused, stamp_create_request,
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
        && instances.by_id.contains_key(&resolved.instance)
    {
        let qualified =
            crate::row::canonical_ref(resolved.instance.as_str(), &resolved.request.machine);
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
    let cp_instance = crate::export::checkpoint_owner(&read)?;
    let seal = read
        .sealed
        .as_ref()
        .ok_or_else(|| unsealed("its result records no seal".into()))?;
    let member = |n: &str| read.arguments.get(n).and_then(Value::as_str);
    let cp_machine = member("machine").unwrap_or_default();
    let (cp_id, cp_served, cp_name) = instances
        .target(cp_machine, cp_instance)
        .map_err(|_| unsealed("its machine or provider instance is unknown".into()))?;
    if cp_id != resolved.instance {
        return Err(unsealed(format!(
            "it belongs to provider instance {cp_id}, not {}",
            resolved.instance
        )));
    }
    if !instances.matches_seal(&cp_id, &cp_name.name, &seal.resource, cp_instance) {
        let canonical = crate::row::canonical_ref(cp_id.as_str(), &cp_name.name);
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
        Making::Restore { .. } => {
            if let Some(mut target) = making.metadata_target_mut() {
                target.stamp_attempt_and_managed(attempt_key);
                target.stamp_default_reap_action(idle_action, false);
                if !has_ttl {
                    target.stamp_default_lease(default_lease, false);
                }
            }
            false
        }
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
    if let Some(mut target) = making.metadata_target_mut() {
        target.apply_intent_snapshot(intent, true);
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
    let track_intent = making.has_preflight_intent();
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
    let track_intent = making.has_preflight_intent();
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

/// Reconciles an interrupted machine-stage allocation, falling back to `inventory.observe`
/// matching `metadata["sw.attempt"] == at.key` when the provider has no `/operations` ledger.
pub(super) async fn reconcile_with_metadata_fallback(
    verbs: &Verbs,
    making: &Making,
    at: &LookupContext,
    provider: &str,
    durability: &LifecycleDurability,
) -> Result<Result<(Resource, Observation), Disposition>, EffectError> {
    let track_intent = making.has_preflight_intent();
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
                let untagged_same_name_exists = making.target_name().is_some_and(|target| {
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
                                "untagged_target": making.target_name(),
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

/// Maximum time to wait for a newly allocated or restored machine in `MachineState::Moving`
/// to reach a settled state before returning the last observed resource.
const SETTLE_MOVING_MAX_WAIT: SignedDuration = SignedDuration::from_secs(60);
/// Initial backoff delay between `verbs.listed` polls while settling a `Moving` machine.
const SETTLE_MOVING_BASE_DELAY: SignedDuration = SignedDuration::from_millis(250);
/// Maximum backoff delay between `verbs.listed` polls while settling a `Moving` machine.
const SETTLE_MOVING_MAX_DELAY: SignedDuration = SignedDuration::from_secs(1);

/// Polls `poll` before `sleep`, returning `Some(value)` if `poll` finishes first or `None`
/// once the injected clock's sleep elapses.
async fn race_with_clock<T>(
    poll: impl std::future::Future<Output = T>,
    sleep: impl std::future::Future<Output = ()>,
) -> Option<T> {
    let mut poll = std::pin::pin!(poll);
    let mut sleep = std::pin::pin!(sleep);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(value) = poll.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(value));
        }
        if sleep.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        std::task::Poll::Pending
    })
    .await
}

/// Waits for a newly allocated or restored resource in [`MachineState::Moving`] to leave
/// `Moving` by polling `verbs.listed(machine)` with bounded backoff using `clock`.
/// Returns immediately with zero extra polls when `resource.state` is not `Moving`.
///
/// Always returns the best observed [`Resource`] rather than failing, so callers never refund
/// spend or skip context registration or tombstone clearing for a machine that already exists
/// on the provider (including when it settles into [`MachineState::Broken`], a poll fails, or
/// the deadline elapses).
pub(super) async fn settle_moving(
    clock: &dyn Clock,
    verbs: &Verbs,
    machine: &str,
    op: &OperationContext,
    mut resource: Resource,
) -> Resource {
    if !matches!(resource.state, MachineState::Moving { .. }) {
        return resource;
    }
    let cap = clock
        .now()
        .checked_add(SETTLE_MOVING_MAX_WAIT)
        .unwrap_or(Timestamp::MAX);
    let limit = match op.deadline {
        Some(deadline) => deadline.min(cap),
        None => cap,
    };
    let mut delay = SETTLE_MOVING_BASE_DELAY;
    loop {
        let remaining = limit.duration_since(clock.now());
        if !remaining.is_positive() {
            return resource;
        }
        clock.sleep(delay.min(remaining)).await;
        let remaining = limit.duration_since(clock.now());
        if !remaining.is_positive() {
            return resource;
        }
        let observed = match race_with_clock(verbs.listed(machine), clock.sleep(remaining)).await {
            Some(Ok(observed)) => observed,
            Some(Err(_)) | None => return resource,
        };
        if let Some(observed) = observed {
            if !matches!(observed.state, MachineState::Moving { .. }) {
                return observed;
            }
            resource = observed;
        }
        delay = delay
            .checked_mul(2)
            .unwrap_or(SETTLE_MOVING_MAX_DELAY)
            .min(SETTLE_MOVING_MAX_DELAY);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use sw_compose::OperationSummary;
    use sw_compute::{InstanceId, OperationContext, RestoreInto};
    use sw_kernel_types::{
        CapabilityName, ContextId, DaemonId, OperationId, OperationState, Terminal,
    };

    use super::*;
    use crate::provisioning::Verbs;

    use crate::checkpoint_test::*;

    fn mk_resolved(instance: &str, captures: Arc<MockCaptures>, from: &str) -> Resolved {
        let options = serde_json::Map::from_iter([("from".into(), json!(from))]);
        let request =
            crate::lifecycle::request_of(LifecycleKind::Create, "new-vm", &options).unwrap();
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
            request,
            reverts: true,
        }
    }

    async fn resolve_capture(
        instances: &crate::handlers::Instances,
        captures: &Arc<MockCaptures>,
        instance: &str,
        from: &str,
        work: &ContextId,
    ) -> Result<String, EffectError> {
        let mut resolved = mk_resolved(instance, captures.clone(), from);
        resolve_from_checkpoint(instances, Stage::Machine, &mut resolved, work).await?;
        Ok(resolved.request.from.expect("resolved capture"))
    }

    async fn resolve_refusal(
        instances: &crate::handlers::Instances,
        captures: &Arc<MockCaptures>,
        instance: &str,
        from: &str,
        work: &ContextId,
    ) -> sw_kernel_types::Reason {
        let mut resolved = mk_resolved(instance, captures.clone(), from);
        resolve_from_checkpoint(instances, Stage::Machine, &mut resolved, work)
            .await
            .expect_err("the checkpoint must be refused")
            .reason
    }

    fn recorded_checkpoint(
        id: OperationId,
        context: ContextId,
        resource: &str,
        capture: &str,
        recorded: Option<&str>,
        ts: Timestamp,
    ) -> OperationSummary {
        let mut op = mk_summary(
            id,
            context,
            crate::CHECKPOINT,
            recorded.unwrap_or(""),
            resource,
            OperationState::Settled(Terminal::Succeeded),
            seal(ts, resource, capture),
            ts,
        );
        op.arguments = json!({"machine": resource});
        op.result_output = recorded.map(|instance| {
            serde_json::Map::from_iter([("machine".into(), json!({"instance": instance}))])
        });
        op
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
        let op_legacy = OperationId::from_parts(ts, 7);
        let op_by_receipt = OperationId::from_parts(ts, 8);
        let work: ContextId = "work".parse().unwrap();
        let ops_ctx: ContextId = "ops".parse().unwrap();
        let ok_state = || OperationState::Settled(Terminal::Succeeded);
        let cp = |id, ctx: &ContextId, instance, machine, sealed| {
            mk_summary(
                id,
                ctx.clone(),
                crate::CHECKPOINT,
                instance,
                machine,
                ok_state(),
                sealed,
                ts,
            )
        };
        let legacy = cp(
            op_legacy,
            &work,
            "boat-android-emu",
            "boat/src",
            seal(ts, "boat/src", "emu-legacy"),
        );
        let mut receipt_only = legacy.clone();
        receipt_only.id = op_by_receipt;
        receipt_only.arguments = json!({"machine":"src"});
        receipt_only.result_output = Some(serde_json::Map::from_iter([(
            "machine".into(),
            json!({"instance":"boat-android-emu"}),
        )]));
        let mut ops = BTreeMap::from([(op_legacy, legacy), (op_by_receipt, receipt_only)]);
        for (id, ctx, instance, resource, capture) in [
            (op_ok, &work, "boat", "boat/src", "forge-boat-snap-1"),
            (
                op_other_ctx,
                &ops_ctx,
                "boat",
                "boat/src",
                "forge-boat-secret",
            ),
            (op_other_inst, &work, "local", "local/src", "local-cap"),
        ] {
            ops.insert(
                id,
                cp(id, ctx, instance, resource, seal(ts, resource, capture)),
            );
        }
        ops.insert(
            op_not_cp,
            mk_summary(
                op_not_cp,
                work.clone(),
                crate::START,
                "boat",
                "boat/src",
                ok_state(),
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
                OperationState::Settled(Terminal::Failed(crate::reason::SW_CHECKPOINT_UNSEALED)),
                None,
                ts,
            ),
        );
        let slot = mk_slot(MockDaemon {
            info: info(ts),
            ops,
            checkpoints: BTreeMap::new(),
        });
        let captures = mock_captures();
        let instances = mk_instances(
            "boat",
            slot,
            captures.clone(),
            &[
                ("boat", "boat"),
                ("boat-android-emu", "boat"),
                ("local", "local"),
            ],
        );

        for saved in [op_legacy, op_by_receipt] {
            assert_eq!(
                resolve_capture(
                    &instances,
                    &captures,
                    "boat-android-emu",
                    &saved.to_string(),
                    &work,
                )
                .await
                .unwrap(),
                "emu-legacy"
            );
            assert_eq!(
                resolve_refusal(&instances, &captures, "boat", &saved.to_string(), &work).await,
                crate::reason::SW_CHECKPOINT_UNSEALED,
                "the shared kind must never transfer ownership"
            );
        }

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
        for op in [op_missing, op_other_ctx] {
            assert_eq!(
                resolve_refusal(&instances, &captures, "boat", &op.to_string(), &work).await,
                sw_kernel_types::reason::SW_OPERATION_UNKNOWN
            );
        }
        for (bad_op, label) in [
            (op_other_inst, "cross-provider"),
            (op_not_cp, "wrong-capability"),
            (op_unsealed, "failed-unsealed"),
        ] {
            assert_eq!(
                resolve_refusal(&instances, &captures, "boat", &bad_op.to_string(), &work).await,
                crate::reason::SW_CHECKPOINT_UNSEALED,
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn resolve_from_checkpoint_fails_closed_for_mixed_id_kind_without_record() {
        let ts: Timestamp = "2026-12-27T12:00:00Z".parse().unwrap();
        let work: ContextId = "work".parse().unwrap();
        let op_unrecorded = OperationId::from_parts(ts, 1);
        let op_canonical = OperationId::from_parts(ts, 2);
        let op_legacy = OperationId::from_parts(ts, 3);
        let op_legacy_boat = OperationId::from_parts(ts, 4);
        let ops = [
            (op_unrecorded, "boat/src", "ambiguous", None),
            (op_canonical, "boat/src", "canonical-boat", Some("boat")),
            (op_legacy, "boat/src", "legacy-emu", Some("emu")),
            (op_legacy_boat, "daytona/src", "legacy-boat", None),
        ]
        .into_iter()
        .map(|(id, resource, capture, recorded)| {
            (
                id,
                recorded_checkpoint(id, work.clone(), resource, capture, recorded, ts),
            )
        })
        .collect();
        let slot = mk_slot(MockDaemon {
            info: info(ts),
            ops,
            checkpoints: BTreeMap::new(),
        });
        let captures = mock_captures();
        let instances = mk_instances(
            "local",
            slot,
            captures.clone(),
            &[("boat", "daytona"), ("emu", "boat"), ("local", "test")],
        );

        for instance in ["boat", "emu"] {
            assert_eq!(
                resolve_refusal(
                    &instances,
                    &captures,
                    instance,
                    &op_unrecorded.to_string(),
                    &work,
                )
                .await,
                crate::reason::SW_CHECKPOINT_UNSEALED,
                "an unrecorded mixed ID/kind key is ambiguous"
            );
        }
        for (instance, op, expected) in [
            ("boat", op_canonical, Ok("canonical-boat")),
            (
                "emu",
                op_canonical,
                Err("a canonical boat checkpoint is not emu's"),
            ),
            ("emu", op_legacy, Ok("legacy-emu")),
            (
                "boat",
                op_legacy,
                Err("emu's legacy boat kind is not boat's"),
            ),
            ("boat", op_legacy_boat, Ok("legacy-boat")),
        ] {
            let from = op.to_string();
            match expected {
                Ok(capture) => {
                    assert_eq!(
                        resolve_capture(&instances, &captures, instance, &from, &work)
                            .await
                            .unwrap(),
                        capture
                    );
                }
                Err(message) => {
                    assert_eq!(
                        resolve_refusal(&instances, &captures, instance, &from, &work).await,
                        crate::reason::SW_CHECKPOINT_UNSEALED,
                        "{message}"
                    );
                }
            }
        }
    }
}
