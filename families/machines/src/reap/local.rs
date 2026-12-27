//! Local-owner TTL lease validation for `machine.reap.v1` (`local_ttl: true`).
//!
//! Shares [`crate::idle::lease::resolve_lease_expiry`] with `machine.idle-sweep.v1` so
//! management checks, `sw.ttl_mode` / `sw.ttl_seconds` validation, sliding exec-activity
//! extension, and daemon-restart deferral behave identically at sweep time and reap time.

use jiff::Timestamp;
use sw_compute::{
    AllocationRequest, InstanceId, MachineState, OperationContext, ProviderError, ReapAction,
    Resource, reason as prov,
};
use sw_kernel_types::EffectError;

use super::{
    DEFAULT_LEASE_EXPIRY_GRACE, META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_MANAGED,
    META_OWNER_DAEMON, meta_non_empty, parse_lease_until, parse_reap_action, stop_req,
};
use crate::handlers::{Served, refused};
use crate::idle::ActivitySource;
use crate::idle::lease::resolve_lease_expiry;
use crate::provisioning::Provisioning;
use crate::reason;

/// Live-verified parameters resolved for a local-owner TTL reap.
pub(super) struct LocalTtlVerified {
    pub(super) effective_expiry: Timestamp,
    pub(super) action: ReapAction,
    pub(super) owner_daemon: String,
    pub(super) account_scope: String,
}

/// Inputs for [`verify_local_ttl_guards`].
pub(super) struct LocalTtlCheck<'a> {
    pub(super) resource: &'a Resource,
    pub(super) instance: &'a str,
    pub(super) qualified: &'a str,
    pub(super) reaped_by: &'a str,
    pub(super) requested_action: Option<ReapAction>,
    pub(super) expected_generation: Option<u64>,
    pub(super) now: Timestamp,
    pub(super) activity: &'a dyn ActivitySource,
}

/// Atomically re-validates every local-owner TTL safety guard against fresh live inventory:
/// 1. `metadata["sw.managed"] == "true"` (inside `resolve_lease_expiry`).
/// 2. Live state is strictly `Running` or `Stopped` (never moving/unknown/broken/paused).
/// 3. Recognised `sw.ttl_mode`, valid positive `sw.ttl_seconds` for sliding, valid `sw.lease_until`.
/// 4. If `expected_generation` is set, live generation matches.
/// 5. If `sw.owner_daemon` is set on live metadata, it matches `self_daemon_id`.
/// 6. `now >= effective_expiry` (accounting for sliding exec activity & restart deferral).
pub(super) fn verify_local_ttl_guards(
    check: LocalTtlCheck<'_>,
) -> Result<LocalTtlVerified, EffectError> {
    let LocalTtlCheck {
        resource,
        instance,
        qualified,
        reaped_by,
        requested_action,
        expected_generation,
        now,
        activity,
    } = check;
    let unsupported = |msg| refused(prov::SW_PROVIDER_ACTION_UNSUPPORTED, msg);
    let changed = |msg| refused(prov::SW_PROVIDER_TARGET_CHANGED, msg);

    if let Some(expected) = expected_generation
        && resource.generation.0 != expected
    {
        return Err(changed(format!(
            "refusing local TTL reap of {qualified}: live generation is {}, expected {expected}",
            resource.generation.0
        )));
    }
    if !matches!(
        resource.state,
        MachineState::Running | MachineState::Stopped
    ) {
        return Err(changed(format!(
            "refusing local TTL reap of {qualified}: live state {} is not running or stopped",
            resource.state.word()
        )));
    }
    if let Some(live_owner) = meta_non_empty(&resource.metadata, META_OWNER_DAEMON)
        && live_owner != reaped_by
    {
        return Err(changed(format!(
            "refusing local TTL reap of {qualified}: live {META_OWNER_DAEMON} is {live_owner}, not {reaped_by}"
        )));
    }
    let (effective_expiry, _) =
        resolve_lease_expiry(&resource.metadata, instance, qualified, Some(activity))
            .map_err(|why| unsupported(format!("refusing local TTL reap of {qualified}: {why}")))?;
    if now < effective_expiry {
        return Err(changed(format!(
            "refusing local TTL reap of {qualified}: lease active until {effective_expiry} (now is {now})"
        )));
    }
    let action = parse_reap_action(&resource.metadata);
    if let Some(req) = requested_action
        && req != action
    {
        return Err(changed(format!(
            "refusing local TTL reap of {qualified}: requested action {req} does not match live reap_action {action}"
        )));
    }
    let owner_daemon = meta_non_empty(&resource.metadata, META_OWNER_DAEMON)
        .unwrap_or(reaped_by)
        .to_owned();
    let account_scope = meta_non_empty(&resource.metadata, META_ACCOUNT_SCOPE)
        .unwrap_or("local")
        .to_owned();
    Ok(LocalTtlVerified {
        effective_expiry,
        action,
        owner_daemon,
        account_scope,
    })
}

/// Live guard validation for cross-daemon expired-lease orphan reaping.
pub(super) fn verify_cross_daemon_live_guards(
    has_daemon: bool,
    resource: &Resource,
    qualified: &str,
    owner_daemon: &str,
    account_scope: &str,
    now: Timestamp,
) -> Result<Timestamp, EffectError> {
    let unsupported = |msg| refused(prov::SW_PROVIDER_ACTION_UNSUPPORTED, msg);
    let changed = |msg| refused(prov::SW_PROVIDER_TARGET_CHANGED, msg);
    if meta_non_empty(&resource.metadata, META_MANAGED) != Some("true") {
        return Err(unsupported(format!(
            "refusing to reap unmanaged machine {qualified}: {META_MANAGED} must be \"true\""
        )));
    }
    let Some(live_lease) = resource
        .metadata
        .get(META_LEASE_UNTIL)
        .and_then(|v| parse_lease_until(v))
    else {
        return Err(unsupported(format!(
            "refusing to reap {qualified}: missing or invalid {META_LEASE_UNTIL} metadata"
        )));
    };
    let reap_after = live_lease
        .checked_add(DEFAULT_LEASE_EXPIRY_GRACE)
        .unwrap_or(Timestamp::MAX);
    if has_daemon && now <= reap_after {
        return Err(changed(format!(
            "refusing to reap {qualified}: live lease_until ({live_lease}) plus {}s grace has not expired at {now}",
            DEFAULT_LEASE_EXPIRY_GRACE.as_secs()
        )));
    }
    if let Some(live_owner) = meta_non_empty(&resource.metadata, META_OWNER_DAEMON)
        && live_owner != owner_daemon
    {
        return Err(changed(format!(
            "refusing to reap {qualified}: live owner_daemon is {live_owner}, not {owner_daemon}"
        )));
    }
    if let Some(live_scope) = meta_non_empty(&resource.metadata, META_ACCOUNT_SCOPE)
        && live_scope != account_scope
    {
        return Err(changed(format!(
            "refusing to reap {qualified}: live account_scope is {live_scope}, not {account_scope}"
        )));
    }
    Ok(live_lease)
}

/// Re-check context run after stopping a running machine on a `local_ttl` delete.
pub(super) struct PostStopTtlGuard<'a> {
    pub(super) instance: &'a str,
    pub(super) qualified: &'a str,
    pub(super) reaped_by: &'a str,
    pub(super) now: Timestamp,
    pub(super) activity: &'a dyn ActivitySource,
}

fn same_resource_identity(expected: &Resource, actual: &Resource) -> bool {
    actual.id == expected.id
        && expected
            .external_id
            .as_deref()
            .is_none_or(|e| actual.external_id.as_deref() == Some(e))
}

/// Stops (if running) and deletes `resource` via the instance's allocator or lifecycle program.
pub(super) async fn delete_resource(
    op: &OperationContext,
    id: &InstanceId,
    served: &Served,
    machine: &str,
    resource: Resource,
    post_stop_ttl: Option<PostStopTtlGuard<'_>>,
) -> Result<(bool, bool, Option<String>, Option<u64>), EffectError> {
    let no_del = || {
        refused(
            reason::SW_MACHINE_INSTANCE_UNKNOWN,
            format!("the {id} instance deletes no machines"),
        )
    };
    let (ext0, gen0) = (resource.external_id.clone(), Some(resource.generation.0));
    match &served.provisioning {
        Provisioning::Verbs(verbs) => {
            let was_running = resource.state == MachineState::Running;
            let target = if was_running {
                let stopped = verbs
                    .lifecycle
                    .transition(op, stop_req(machine, Some(resource.generation)))
                    .await?;
                if !same_resource_identity(&resource, &stopped.resource) {
                    return Err(refused(
                        prov::SW_PROVIDER_TARGET_CHANGED,
                        format!(
                            "refusing delete of {machine}: stop returned different resource identity ({}, {:?}) than observed ({}, {:?})",
                            stopped.resource.id.0,
                            stopped.resource.external_id,
                            resource.id.0,
                            resource.external_id
                        ),
                    ));
                }
                let run_guard = |res: &Resource, guard: &PostStopTtlGuard<'_>| {
                    verify_local_ttl_guards(LocalTtlCheck {
                        resource: res,
                        instance: guard.instance,
                        qualified: guard.qualified,
                        reaped_by: guard.reaped_by,
                        requested_action: Some(ReapAction::Delete),
                        expected_generation: None,
                        now: guard.now,
                        activity: guard.activity,
                    })
                };
                match verbs.listed(machine).await? {
                    None => return Ok((true, false, ext0, gen0)),
                    Some(l) if !same_resource_identity(&resource, &l) => {
                        return Err(refused(
                            prov::SW_PROVIDER_TARGET_CHANGED,
                            format!(
                                "refusing delete of {machine}: listed resource identity ({}, {:?}) changed after stop from ({}, {:?})",
                                l.id.0, l.external_id, resource.id.0, resource.external_id
                            ),
                        ));
                    }
                    Some(l) if l.generation.0 > stopped.resource.generation.0 => {
                        return Err(refused(
                            prov::SW_PROVIDER_TARGET_CHANGED,
                            format!(
                                "refusing delete of {machine}: listed generation {} advanced past post-stop generation {}",
                                l.generation.0, stopped.resource.generation.0
                            ),
                        ));
                    }
                    Some(l) => {
                        if let Some(guard) = post_stop_ttl.as_ref() {
                            run_guard(&l, guard)?;
                        }
                        let fell_back = l.state != MachineState::Stopped
                            && stopped.resource.state == MachineState::Stopped;
                        let target = if fell_back { stopped.resource } else { l };
                        if fell_back && let Some(guard) = post_stop_ttl.as_ref() {
                            run_guard(&target, guard)?;
                        }
                        target
                    }
                }
            } else {
                resource
            };
            let (ext, g) = (target.external_id.or(ext0), Some(target.generation.0));
            let allocator = verbs.allocator.as_ref().ok_or_else(no_del)?;
            let plan = allocator.plan(AllocationRequest::Delete {
                id: target.id,
                generation: target.generation,
            })?;
            match allocator.apply(op, plan).await {
                Ok(_) => Ok((true, false, ext, g)),
                Err(ProviderError::Refused(r)) if r.reason == prov::SW_PROVIDER_TARGET_ABSENT => {
                    Ok((false, true, ext, g))
                }
                Err(err) => Err(err.into()),
            }
        }
        Provisioning::Program(program) => {
            let d = program.delete(op, machine, true).await?;
            Ok((d.deleted, !d.deleted, ext0, gen0))
        }
        Provisioning::None => Err(no_del()),
    }
}
