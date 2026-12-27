//! Explicit `ttl_seconds` / `ttl_mode` validation, canonical daemon lease materialisation,
//! and checkpoint retirement checking for `machine.create.v1` / `Stage::Machine`.

use jiff::{SignedDuration, Timestamp};
use serde_json::Value;
use sw_compose::FamilyDaemon;
use sw_compute::ReapAction;
use sw_kernel_types::{CapabilityName, EffectError, OperationState, Terminal};

use crate::handlers::refused;
use crate::idle::lease::{MAX_TTL_SECONDS, META_TTL_MODE, META_TTL_SECONDS, MIN_TTL_SECONDS};
use crate::provisioning::Making;
use crate::reap::{META_LEASE_UNTIL, META_MANAGED, META_REAP_ACTION};
use crate::stages::{LifecycleKind, LifecycleRequest};
use crate::{reason, retire};

/// Reserved lifecycle metadata keys owned canonically by the daemon when `ttl_seconds` is set.
pub(super) const RESERVED_TTL_META_KEYS: &[&str] = &[
    META_MANAGED,
    META_LEASE_UNTIL,
    META_REAP_ACTION,
    META_TTL_SECONDS,
    META_TTL_MODE,
];

/// Validates `ttl_seconds`, `ttl_mode`, and mutual-exclusion rules on a decoded `LifecycleRequest`.
pub(super) fn validate_request_ttl(request: &LifecycleRequest) -> Result<(), EffectError> {
    let invalid = |msg: String| refused(reason::SW_MACHINE_NAME_INVALID, msg);
    if request.ttl_mode.is_some() && request.ttl_seconds.is_none() {
        return Err(invalid("ttl_mode requires ttl_seconds".into()));
    }
    if let Some(mode) = request.ttl_mode.as_deref()
        && mode != "sliding"
        && mode != "fixed"
    {
        return Err(invalid(format!(
            "ttl_mode {mode:?} must be \"sliding\" or \"fixed\""
        )));
    }
    let Some(secs) = request.ttl_seconds else {
        return Ok(());
    };
    if request.operation != LifecycleKind::Create {
        return Err(invalid(
            "ttl_seconds is only accepted on machine.create.v1".into(),
        ));
    }
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&secs) {
        return Err(invalid(format!(
            "ttl_seconds ({secs}) must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
        )));
    }
    if request.lease_until.is_some() {
        return Err(invalid(
            "ttl_seconds and lease_until are mutually exclusive".into(),
        ));
    }
    for key in RESERVED_TTL_META_KEYS {
        if request.metadata.contains_key(*key) {
            return Err(invalid(format!(
                "metadata key {key:?} cannot be set when ttl_seconds is provided"
            )));
        }
    }
    Ok(())
}

/// Computes the effective lease deadline from either explicit `lease_until` or `anchor_now + ttl_seconds`.
pub(super) fn effective_lease_until(
    request: &LifecycleRequest,
    anchor_now: Timestamp,
) -> Option<Timestamp> {
    request.lease_until.or_else(|| {
        let secs = i64::try_from(request.ttl_seconds?).ok()?;
        anchor_now.checked_add(SignedDuration::from_secs(secs)).ok()
    })
}

/// Materialises canonical lease metadata, `lease_until`, `ttl_seconds`, and `reap_action`
/// onto `making` when `request.ttl_seconds` is present.
pub(super) fn apply_canonical_ttl(
    making: &mut Making,
    request: &LifecycleRequest,
    anchor_now: Option<Timestamp>,
) {
    let Some(ttl_secs) = request.ttl_seconds else {
        return;
    };
    let mode = request.ttl_mode.as_deref().unwrap_or("sliding");
    let canonical_action = request.reap_action.unwrap_or(ReapAction::Delete);
    let canonical_lease = anchor_now.and_then(|a| {
        let s = i64::try_from(ttl_secs).ok()?;
        a.checked_add(SignedDuration::from_secs(s)).ok()
    });
    match making {
        Making::Allocate {
            request:
                sw_compute::AllocationRequest::Create {
                    metadata,
                    ttl_seconds,
                    reap_action,
                    lease_until,
                    ..
                },
            ..
        } => {
            *ttl_seconds = Some(ttl_secs);
            *reap_action = Some(canonical_action);
            metadata.insert(META_MANAGED.to_owned(), "true".to_owned());
            metadata.insert(
                META_REAP_ACTION.to_owned(),
                canonical_action.as_str().to_owned(),
            );
            metadata.insert(META_TTL_SECONDS.to_owned(), ttl_secs.to_string());
            metadata.insert(META_TTL_MODE.to_owned(), mode.to_owned());
            if let Some(until) = canonical_lease {
                *lease_until = Some(until);
                metadata.insert(META_LEASE_UNTIL.to_owned(), until.to_string());
            }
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
            *reap_action = Some(canonical_action);
            metadata.insert(META_MANAGED.to_owned(), "true".to_owned());
            metadata.insert(
                META_REAP_ACTION.to_owned(),
                canonical_action.as_str().to_owned(),
            );
            metadata.insert(META_TTL_SECONDS.to_owned(), ttl_secs.to_string());
            metadata.insert(META_TTL_MODE.to_owned(), mode.to_owned());
            if let Some(until) = canonical_lease {
                *lease_until = Some(until);
                metadata.insert(META_LEASE_UNTIL.to_owned(), until.to_string());
            }
        }
        Making::Allocate { .. } | Making::Restore { .. } => {}
    }
}

/// Fails closed with `SW_CHECKPOINT_UNSEALED` if `from_id` has been retired by a succeeded
/// `machine.stage.retire.v1` Operation.
pub(super) async fn assert_checkpoint_not_retired(
    daemon: &FamilyDaemon,
    from_id: &str,
) -> Result<(), EffectError> {
    let unsealed = |why: String| {
        refused(
            reason::SW_CHECKPOINT_UNSEALED,
            format!("{from_id} is not a sealed {}: {why}", crate::CHECKPOINT),
        )
    };
    let cap = CapabilityName::new(retire::STAGE).map_err(|e| unsealed(e.to_string()))?;
    let retires = daemon
        .operations_of(vec![cap])
        .await
        .map_err(|e| unsealed(format!("could not verify retirement status: {e}")))?;
    let retired = retires.iter().find_map(|op| {
        let is_retired = op.state == OperationState::Settled(Terminal::Succeeded);
        let is_retiring = !matches!(op.state, OperationState::Settled(_));
        if !is_retired && !is_retiring {
            return None;
        }
        let from_output = op
            .result_output
            .as_ref()
            .and_then(|out| out.get("checkpoint_retired"))
            .and_then(|v| v.get("checkpoint"))
            .and_then(Value::as_str);
        let from_args = op.arguments.get("checkpoint").and_then(Value::as_str);
        (from_output == Some(from_id) || from_args == Some(from_id)).then_some(is_retired)
    });
    match retired {
        Some(true) => Err(unsealed("it has been retired".into())),
        Some(false) => Err(unsealed("its retirement is in progress".into())),
        None => Ok(()),
    }
}

/// Checks the durable pre-flight intent store during crash-recovery `lookup` for a recorded
/// `RestoreNew` capture, returning `Ok(true)` when `resolved.request.from` was populated from
/// the durable intent (allowing recovery even if the source checkpoint op is no longer available).
pub(super) fn resolve_lookup_capture(
    stage: crate::stages::Stage,
    resolved: &mut super::Resolved,
    durability: &super::LifecycleDurability,
    attempt_key: &str,
) -> Result<bool, String> {
    if stage != crate::stages::Stage::Machine || resolved.request.operation != LifecycleKind::Create
    {
        return Ok(false);
    }
    let Some(store) = &durability.intents else {
        return Ok(false);
    };
    match store.get(attempt_key) {
        Ok(Some(intent)) => {
            if let Some(crate::intent::PersistedIntentRequest::RestoreNew { capture, .. }) =
                intent.request
            {
                resolved.request.from = Some(capture.0);
                return Ok(true);
            }
            Ok(false)
        }
        Ok(None) => Ok(false),
        Err(err) => Err(err.to_string()),
    }
}

/// Resolves `(person_id, under_offload)` for allowance enforcement on `machine.create.v1`.
pub(super) async fn resolve_caller_and_offload(
    instances: &crate::handlers::Instances,
    call: &sw_kernel_types::EffectCall<'_>,
) -> (String, bool) {
    let mut under_offload = false;
    let op_summary = if let Some(daemon) = instances.daemon.get() {
        let current = daemon
            .operation(call.attempt.operation)
            .await
            .ok()
            .flatten();
        if let Some(ref cur) = current {
            let mut next_parent = cur.parent;
            for _ in 0..4 {
                let Some(pid) = next_parent else { break };
                let Ok(Some(parent)) = daemon.operation(pid).await else {
                    break;
                };
                if parent.capability.as_str() == sw_names::OFFLOAD_RUN_V1 {
                    under_offload = true;
                    break;
                }
                next_parent = parent.parent;
            }
        }
        current
    } else {
        None
    };
    let person_id = if let Some(d) = call.delegation {
        d.for_person.to_string()
    } else if let Some(summary) = op_summary {
        summary.principal.to_string()
    } else {
        call.daemon.id.to_string()
    };
    (person_id, under_offload)
}
