//! Pre-flight write-ahead intent and metadata-fallback helpers for `lifecycle/staging.rs`.

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::{InventoryQuery, LookupContext, OperationContext, Resource, resource_of};
use sw_kernel_types::{ContextId, Delegation, Disposition, EffectError, Observation};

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
    match making {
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
    }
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
