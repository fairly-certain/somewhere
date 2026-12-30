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
    META_ACCOUNT_SCOPE, META_OWNER_DAEMON, meta_non_empty, parse_reap_action,
    policy::{ForeignLiveCheck, verify_foreign_live_guards},
    stop_req,
};
use crate::handlers::{Served, refused, resource_aliases};
use crate::idle::ActivitySource;
use crate::idle::lease::resolve_lease_expiry;
use crate::options::OwnerLivenessOracle;
use crate::provisioning::Provisioning;
use crate::reason;

/// Sealed proof that a live machine passed fresh inventory verification (no unhandled clock
/// gap) and every local-TTL or cross-daemon expiry/ownership guard.
///
/// All fields are private to `reap::local`, so no caller outside the certification helpers can
/// forge a [`ReapWitness`] or invoke reap deletion without live verification.
#[derive(Debug)]
pub(crate) struct ReapWitness {
    instance: InstanceId,
    machine: String,
    qualified: String,
    action: ReapAction,
    effective_expiry: Timestamp,
    owner_daemon: String,
    reaped_by: String,
    account_scope: String,
    certified_at: Timestamp,
    resource: Resource,
    reverified_after_clock_gap: bool,
    local_ttl: bool,
}

impl ReapWitness {
    pub(crate) fn instance(&self) -> &InstanceId {
        &self.instance
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "diagnostic accessor on sealed ReapWitness")
    )]
    pub(crate) fn machine(&self) -> &str {
        &self.machine
    }

    pub(crate) fn qualified(&self) -> &str {
        &self.qualified
    }

    pub(crate) fn action(&self) -> ReapAction {
        self.action
    }

    pub(crate) fn effective_expiry(&self) -> Timestamp {
        self.effective_expiry
    }

    pub(crate) fn owner_daemon(&self) -> &str {
        &self.owner_daemon
    }

    pub(crate) fn account_scope(&self) -> &str {
        &self.account_scope
    }

    pub(crate) fn aliases(&self) -> Vec<String> {
        resource_aliases(&self.resource)
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "diagnostic accessor on sealed ReapWitness")
    )]
    pub(crate) fn reaped_by(&self) -> &str {
        &self.reaped_by
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "diagnostic accessor on sealed ReapWitness")
    )]
    pub(crate) fn certified_at(&self) -> Timestamp {
        self.certified_at
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "diagnostic accessor on sealed ReapWitness")
    )]
    pub(crate) fn reverified_after_clock_gap(&self) -> bool {
        self.reverified_after_clock_gap
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "diagnostic accessor on sealed ReapWitness")
    )]
    pub(crate) fn is_local_ttl(&self) -> bool {
        self.local_ttl
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "diagnostic accessor on sealed ReapWitness")
    )]
    pub(crate) fn expected_generation(&self) -> sw_compute::ResourceGeneration {
        self.resource.generation
    }
}

/// Inputs for [`certify_local_ttl`].
pub(super) struct LocalTtlWitnessInput<'a> {
    pub(super) instance: InstanceId,
    pub(super) machine: &'a str,
    pub(super) qualified: &'a str,
    pub(super) reaped_by: &'a str,
    pub(super) requested_action: Option<ReapAction>,
    pub(super) expected_generation: Option<u64>,
    pub(super) now: Timestamp,
    pub(super) activity: &'a dyn ActivitySource,
    pub(super) resource: Resource,
    pub(super) reverified_after_clock_gap: bool,
}

/// Inputs for [`certify_cross_daemon`].
pub(super) struct CrossDaemonWitnessInput<'a> {
    pub(super) has_daemon: bool,
    pub(super) instance: InstanceId,
    pub(super) machine: &'a str,
    pub(super) qualified: &'a str,
    pub(super) action: ReapAction,
    pub(super) owner_daemon: &'a str,
    pub(super) account_scope: &'a str,
    pub(super) expected_generation: Option<u64>,
    pub(super) owner_liveness: Option<&'a OwnerLivenessOracle>,
    pub(super) now: Timestamp,
    pub(super) resource: Resource,
    pub(super) reverified_after_clock_gap: bool,
}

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

fn verify_target_matches(
    machine: &str,
    qualified: &str,
    resource: &Resource,
) -> Result<(), EffectError> {
    if resource.name != machine {
        return Err(refused(
            prov::SW_PROVIDER_TARGET_CHANGED,
            format!(
                "refusing reap of {qualified}: live resource name {:?} does not match requested machine {machine:?}",
                resource.name
            ),
        ));
    }
    Ok(())
}

/// Validates every local-owner TTL guard against live `input.resource` and mints a sealed
/// [`ReapWitness`] only if every check passes.
pub(super) fn certify_local_ttl(
    input: LocalTtlWitnessInput<'_>,
) -> Result<ReapWitness, EffectError> {
    verify_target_matches(input.machine, input.qualified, &input.resource)?;
    let verified = verify_local_ttl_guards(LocalTtlCheck {
        resource: &input.resource,
        instance: input.instance.as_str(),
        qualified: input.qualified,
        reaped_by: input.reaped_by,
        requested_action: input.requested_action,
        expected_generation: input.expected_generation,
        now: input.now,
        activity: input.activity,
    })?;
    Ok(ReapWitness {
        instance: input.instance,
        machine: input.machine.to_owned(),
        qualified: input.qualified.to_owned(),
        action: verified.action,
        effective_expiry: verified.effective_expiry,
        owner_daemon: verified.owner_daemon,
        reaped_by: input.reaped_by.to_owned(),
        account_scope: verified.account_scope,
        certified_at: input.now,
        resource: input.resource,
        reverified_after_clock_gap: input.reverified_after_clock_gap,
        local_ttl: true,
    })
}

/// Validates every cross-daemon orphan guard against live `input.resource` and mints a sealed
/// [`ReapWitness`] only if every check passes.
pub(super) fn certify_cross_daemon(
    input: CrossDaemonWitnessInput<'_>,
) -> Result<ReapWitness, EffectError> {
    verify_target_matches(input.machine, input.qualified, &input.resource)?;
    let effective_expiry = verify_foreign_live_guards(ForeignLiveCheck {
        has_daemon: input.has_daemon,
        resource: &input.resource,
        qualified: input.qualified,
        owner_daemon: input.owner_daemon,
        account_scope: input.account_scope,
        expected_generation: input.expected_generation,
        expected_action: None,
        owner_liveness: input.owner_liveness,
        now: input.now,
    })?;
    Ok(ReapWitness {
        instance: input.instance,
        machine: input.machine.to_owned(),
        qualified: input.qualified.to_owned(),
        action: input.action,
        effective_expiry,
        owner_daemon: input.owner_daemon.to_owned(),
        reaped_by: input.owner_daemon.to_owned(),
        account_scope: input.account_scope.to_owned(),
        certified_at: input.now,
        resource: input.resource,
        reverified_after_clock_gap: input.reverified_after_clock_gap,
        local_ttl: false,
    })
}

/// Result returned by [`execute_reap_with_witness`].
pub(super) struct ReapExecution {
    pub(super) changed: bool,
    pub(super) already_absent: bool,
    pub(super) external_id: Option<String>,
    pub(super) generation: Option<u64>,
}

fn same_resource_identity(expected: &Resource, actual: &Resource) -> bool {
    actual.id == expected.id
        && expected
            .external_id
            .as_deref()
            .is_none_or(|e| actual.external_id.as_deref() == Some(e))
}

/// Executes the exact certified action (`Stop` or `Delete`) against the exact certified target
/// bound inside `witness`. No caller can supply a competing instance, machine, or action, nor
/// omit the mandatory post-stop TTL re-check for `local_ttl` deletes.
pub(super) async fn execute_reap_with_witness<F>(
    op: &OperationContext,
    served: &Served,
    witness: ReapWitness,
    activity: &dyn ActivitySource,
    owner_liveness: Option<&OwnerLivenessOracle>,
    now: Timestamp,
    before_delete: F,
) -> Result<ReapExecution, EffectError>
where
    F: FnOnce(&ReapWitness) -> Result<(), EffectError>,
{
    let id = witness.instance.clone();
    let machine = witness.machine.clone();
    let qualified = witness.qualified.clone();
    let action = witness.action;
    let owner_daemon = witness.owner_daemon.clone();
    let account_scope = witness.account_scope.clone();
    let reaped_by = witness.reaped_by.clone();
    let local_ttl = witness.local_ttl;
    let guard_now = now.max(witness.certified_at);

    match action {
        ReapAction::Stop if witness.resource.state == MachineState::Stopped => Ok(ReapExecution {
            changed: false,
            already_absent: false,
            external_id: None,
            generation: None,
        }),
        ReapAction::Stop => {
            let lc = served.lifecycle.as_ref().ok_or_else(|| {
                refused(
                    reason::SW_MACHINE_INSTANCE_UNKNOWN,
                    format!("the {id} instance transitions no machines"),
                )
            })?;
            let done = lc
                .transition(op, stop_req(&machine, Some(witness.resource.generation)))
                .await?;
            if !same_resource_identity(&witness.resource, &done.resource) {
                return Err(refused(
                    prov::SW_PROVIDER_TARGET_CHANGED,
                    format!(
                        "refusing stop of {machine}: stop returned different resource identity ({}, {:?}) than observed ({}, {:?})",
                        done.resource.id.0,
                        done.resource.external_id,
                        witness.resource.id.0,
                        witness.resource.external_id
                    ),
                ));
            }
            Ok(ReapExecution {
                changed: done.changed,
                already_absent: false,
                external_id: None,
                generation: None,
            })
        }
        ReapAction::Delete => {
            before_delete(&witness)?;
            let resource = witness.resource;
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
                            .transition(op, stop_req(&machine, Some(resource.generation)))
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
                        let recheck_post_stop = |res: &Resource| -> Result<(), EffectError> {
                            if local_ttl {
                                verify_local_ttl_guards(LocalTtlCheck {
                                    resource: res,
                                    instance: id.as_str(),
                                    qualified: &qualified,
                                    reaped_by: &reaped_by,
                                    requested_action: Some(ReapAction::Delete),
                                    expected_generation: Some(res.generation.0),
                                    now: guard_now,
                                    activity,
                                })?;
                            } else {
                                verify_foreign_live_guards(ForeignLiveCheck {
                                    has_daemon: true,
                                    resource: res,
                                    qualified: &qualified,
                                    owner_daemon: &owner_daemon,
                                    account_scope: &account_scope,
                                    expected_generation: Some(res.generation.0),
                                    expected_action: Some(ReapAction::Delete),
                                    owner_liveness,
                                    now: guard_now,
                                })?;
                            }
                            Ok(())
                        };
                        match verbs.listed(&machine).await? {
                            None => {
                                return Ok(ReapExecution {
                                    changed: true,
                                    already_absent: false,
                                    external_id: ext0,
                                    generation: gen0,
                                });
                            }
                            Some(l) if !same_resource_identity(&resource, &l) => {
                                return Err(refused(
                                    prov::SW_PROVIDER_TARGET_CHANGED,
                                    format!(
                                        "refusing delete of {machine}: listed resource identity ({}, {:?}) changed after stop from ({}, {:?})",
                                        l.id.0, l.external_id, resource.id.0, resource.external_id
                                    ),
                                ));
                            }
                            Some(l) if l.generation.0 != stopped.resource.generation.0 => {
                                return Err(refused(
                                    prov::SW_PROVIDER_TARGET_CHANGED,
                                    format!(
                                        "refusing delete of {machine}: listed generation {} moved from post-stop generation {}",
                                        l.generation.0, stopped.resource.generation.0
                                    ),
                                ));
                            }
                            Some(l) => {
                                recheck_post_stop(&l)?;
                                let fell_back = l.state != MachineState::Stopped
                                    && stopped.resource.state == MachineState::Stopped;
                                let target = if fell_back { stopped.resource } else { l };
                                if fell_back {
                                    recheck_post_stop(&target)?;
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
                        Ok(_) => Ok(ReapExecution {
                            changed: true,
                            already_absent: false,
                            external_id: ext,
                            generation: g,
                        }),
                        Err(ProviderError::Refused(r))
                            if r.reason == prov::SW_PROVIDER_TARGET_ABSENT =>
                        {
                            Ok(ReapExecution {
                                changed: false,
                                already_absent: true,
                                external_id: ext,
                                generation: g,
                            })
                        }
                        Err(err) => Err(err.into()),
                    }
                }
                Provisioning::Program(program) => {
                    if !local_ttl {
                        return Err(refused(
                            prov::SW_PROVIDER_ACTION_UNSUPPORTED,
                            format!(
                                "refusing cross-daemon foreign delete of {qualified}: program provisioner lacks generation-fenced deletion"
                            ),
                        ));
                    }
                    let d = program.delete(op, &machine, true).await?;
                    Ok(ReapExecution {
                        changed: d.deleted,
                        already_absent: !d.deleted,
                        external_id: ext0,
                        generation: gen0,
                    })
                }
                Provisioning::None => Err(no_del()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use jiff::SignedDuration;
    use sw_compute::{LifecycleAction, Platform, ResourceGeneration, ResourceId};

    use super::*;
    use crate::{META_LEASE_UNTIL, META_MANAGED};
    #[derive(Debug)]
    struct EmptyActivity;

    impl ActivitySource for EmptyActivity {
        fn last_activity_at(&self, _: &str, _: &str) -> Option<Timestamp> {
            None
        }
    }

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + secs).expect("valid ts")
    }

    fn test_resource(state: MachineState, metadata: BTreeMap<String, String>) -> Resource {
        Resource {
            id: ResourceId("res_1".into()),
            name: "sbx-1".into(),
            external_id: Some("ext-1".into()),
            generation: ResourceGeneration(3),
            state,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(2048),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata,
        }
    }

    #[test]
    fn certify_local_ttl_mints_witness_only_when_all_guards_pass() {
        let activity = EmptyActivity;
        let id = InstanceId::new("cloud").expect("id");
        let meta = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_local".into()),
            (META_LEASE_UNTIL.into(), ts(100).to_string()),
            ("sw.reap_action".into(), "delete".into()),
        ]);

        // Unexpired lease is rejected.
        let err = certify_local_ttl(LocalTtlWitnessInput {
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            reaped_by: "dmn_local",
            requested_action: Some(ReapAction::Delete),
            expected_generation: Some(3),
            now: ts(99),
            activity: &activity,
            resource: test_resource(MachineState::Running, meta.clone()),
            reverified_after_clock_gap: false,
        })
        .expect_err("active lease must not mint witness");
        assert_eq!(
            err.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );

        // Mismatched machine name is rejected.
        let err = certify_local_ttl(LocalTtlWitnessInput {
            instance: id.clone(),
            machine: "sbx-other",
            qualified: "cloud/sbx-other",
            reaped_by: "dmn_local",
            requested_action: Some(ReapAction::Delete),
            expected_generation: Some(3),
            now: ts(200),
            activity: &activity,
            resource: test_resource(MachineState::Running, meta.clone()),
            reverified_after_clock_gap: false,
        })
        .expect_err("mismatched machine name must not mint witness");
        assert_eq!(
            err.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );

        // Wrong owner is rejected.
        let err = certify_local_ttl(LocalTtlWitnessInput {
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            reaped_by: "dmn_other",
            requested_action: None,
            expected_generation: None,
            now: ts(200),
            activity: &activity,
            resource: test_resource(MachineState::Running, meta.clone()),
            reverified_after_clock_gap: false,
        })
        .expect_err("mismatched owner must not mint witness");
        assert_eq!(
            err.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );

        // Expired managed resource owned by this daemon mints a valid witness.
        let w = certify_local_ttl(LocalTtlWitnessInput {
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            reaped_by: "dmn_local",
            requested_action: Some(ReapAction::Delete),
            expected_generation: Some(3),
            now: ts(200),
            activity: &activity,
            resource: test_resource(MachineState::Running, meta),
            reverified_after_clock_gap: true,
        })
        .expect("expired managed local TTL resource should mint witness");
        assert_eq!(w.instance(), &id);
        assert_eq!(w.machine(), "sbx-1");
        assert_eq!(w.qualified(), "cloud/sbx-1");
        assert_eq!(w.action(), ReapAction::Delete);
        assert_eq!(w.effective_expiry(), ts(100));
        assert_eq!(w.owner_daemon(), "dmn_local");
        assert_eq!(w.reaped_by(), "dmn_local");
        assert_eq!(w.account_scope(), "local");
        assert_eq!(w.certified_at(), ts(200));
        assert_eq!(w.aliases(), vec!["res_1", "ext-1"]);
        assert!(w.is_local_ttl());
        assert!(w.reverified_after_clock_gap());
    }

    #[test]
    fn certify_cross_daemon_mints_witness_only_past_coyote_grace() {
        let id = InstanceId::new("cloud").expect("id");
        let lease = ts(100);
        let meta = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), "sha256:scope-a".into()),
            (META_LEASE_UNTIL.into(), lease.to_string()),
        ]);

        // Inside 60s coyote grace is rejected.
        let inside = lease
            .checked_add(SignedDuration::from_secs(30))
            .expect("ts");
        assert!(
            certify_cross_daemon(CrossDaemonWitnessInput {
                has_daemon: true,
                instance: id.clone(),
                machine: "sbx-1",
                qualified: "cloud/sbx-1",
                action: ReapAction::Stop,
                owner_daemon: "dmn_laptop",
                account_scope: "sha256:scope-a",
                expected_generation: Some(3),
                owner_liveness: None,
                now: inside,
                resource: test_resource(MachineState::Running, meta.clone()),
                reverified_after_clock_gap: false,
            })
            .is_err()
        );

        // Missing expected_generation is rejected fail-closed.
        let past = lease
            .checked_add(SignedDuration::from_secs(61))
            .expect("ts");
        let missing_gen = certify_cross_daemon(CrossDaemonWitnessInput {
            has_daemon: true,
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            action: ReapAction::Stop,
            owner_daemon: "dmn_laptop",
            account_scope: "sha256:scope-a",
            expected_generation: None,
            owner_liveness: None,
            now: past,
            resource: test_resource(MachineState::Running, meta.clone()),
            reverified_after_clock_gap: false,
        })
        .expect_err("missing expected_generation must not mint witness");
        assert_eq!(
            missing_gen.reason.as_str(),
            prov::SW_PROVIDER_ACTION_UNSUPPORTED.as_str()
        );

        // Stale expected_generation is rejected fail-closed.
        let stale = certify_cross_daemon(CrossDaemonWitnessInput {
            has_daemon: true,
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            action: ReapAction::Stop,
            owner_daemon: "dmn_laptop",
            account_scope: "sha256:scope-a",
            expected_generation: Some(2),
            owner_liveness: None,
            now: past,
            resource: test_resource(MachineState::Running, meta.clone()),
            reverified_after_clock_gap: false,
        })
        .expect_err("stale expected_generation must not mint witness");
        assert_eq!(
            stale.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );

        // Past grace with matching generation mints a valid cross-daemon witness.
        let w = certify_cross_daemon(CrossDaemonWitnessInput {
            has_daemon: true,
            instance: id,
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            action: ReapAction::Stop,
            owner_daemon: "dmn_laptop",
            account_scope: "sha256:scope-a",
            expected_generation: Some(3),
            owner_liveness: None,
            now: past,
            resource: test_resource(MachineState::Running, meta),
            reverified_after_clock_gap: false,
        })
        .expect("past grace should mint witness");
        assert_eq!(w.machine(), "sbx-1");
        assert_eq!(w.action(), ReapAction::Stop);
        assert_eq!(w.effective_expiry(), lease);
        assert_eq!(w.owner_daemon(), "dmn_laptop");
        assert_eq!(w.account_scope(), "sha256:scope-a");
        assert_eq!(w.expected_generation(), ResourceGeneration(3));
        assert!(!w.is_local_ttl());
        assert!(!w.reverified_after_clock_gap());
    }

    #[derive(Default)]
    struct StubEvents {
        stopped: std::sync::Mutex<Vec<String>>,
        deleted: std::sync::Mutex<Vec<ResourceId>>,
    }

    struct StubProvider {
        events: std::sync::Arc<StubEvents>,
        post_stop_resource: std::sync::Mutex<Option<Resource>>,
    }

    impl sw_compute::Inventory for StubProvider {
        fn observe(
            &self,
            _query: sw_compute::InventoryQuery,
        ) -> sw_kernel_types::EffectFuture<'_, Result<sw_compute::InventoryPage, ProviderError>>
        {
            let res = self.post_stop_resource.lock().expect("lock").clone();
            Box::pin(async move {
                Ok(sw_compute::InventoryPage {
                    resources: res.into_iter().collect(),
                    coverage: vec![sw_compute::PageCoverage {
                        scope: sw_compute::CoverageScope::Inventory,
                        status: sw_kernel_types::CoverageStatus::Checked,
                        complete: true,
                        detail: None,
                    }],
                    etag: None,
                    not_modified: false,
                })
            })
        }
    }

    impl sw_compute::Lifecycle for StubProvider {
        fn transition<'a>(
            &'a self,
            _op: &'a OperationContext,
            request: sw_compute::TransitionRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<sw_compute::TransitionReceipt, ProviderError>>
        {
            self.events
                .stopped
                .lock()
                .expect("lock")
                .push(request.resource);
            let res = self
                .post_stop_resource
                .lock()
                .expect("lock")
                .clone()
                .unwrap_or_else(|| test_resource(MachineState::Stopped, BTreeMap::new()));
            Box::pin(async move {
                Ok(sw_compute::TransitionReceipt {
                    action: request.action,
                    resource: res,
                    changed: true,
                    repeated: false,
                    native: serde_json::json!({}),
                })
            })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a sw_compute::LookupContext,
            _request: &'a sw_compute::TransitionRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<sw_kernel_types::Disposition, ProviderError>>
        {
            Box::pin(async {
                Ok(sw_kernel_types::Disposition::Unknown {
                    observation: sw_kernel_types::Observation {
                        provider: "cloud".into(),
                        native: serde_json::json!({"stub": true}),
                    },
                })
            })
        }
    }

    impl sw_compute::Allocator for StubProvider {
        fn plan(
            &self,
            request: AllocationRequest,
        ) -> Result<sw_compute::AllocationPlan, ProviderError> {
            Ok(sw_compute::AllocationPlan {
                request,
                detail: serde_json::json!({"stub": true}),
            })
        }

        fn apply<'a>(
            &'a self,
            _op: &'a OperationContext,
            plan: sw_compute::AllocationPlan,
        ) -> sw_kernel_types::EffectFuture<'a, Result<sw_compute::AllocationReceipt, ProviderError>>
        {
            if let AllocationRequest::Delete { id, .. } = &plan.request {
                self.events.deleted.lock().expect("lock").push(id.clone());
            }
            let res = self
                .post_stop_resource
                .lock()
                .expect("lock")
                .clone()
                .unwrap_or_else(|| test_resource(MachineState::Stopped, BTreeMap::new()));
            Box::pin(async move {
                Ok(sw_compute::AllocationReceipt {
                    action: sw_compute::Action::DELETE,
                    resource: res,
                    repeated: false,
                    native: serde_json::json!({}),
                })
            })
        }

        fn reconcile<'a>(
            &'a self,
            _at: &'a sw_compute::LookupContext,
            _request: &'a AllocationRequest,
        ) -> sw_kernel_types::EffectFuture<'a, Result<sw_kernel_types::Disposition, ProviderError>>
        {
            Box::pin(async {
                Ok(sw_kernel_types::Disposition::Unknown {
                    observation: sw_kernel_types::Observation {
                        provider: "cloud".into(),
                        native: serde_json::json!({"stub": true}),
                    },
                })
            })
        }
    }

    fn test_op() -> OperationContext {
        OperationContext::unleased(
            sw_kernel_types::OperationId::from_parts(Timestamp::UNIX_EPOCH, 1),
            sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
                Timestamp::UNIX_EPOCH,
                1,
            )),
            sw_kernel_types::CapabilityName::new("machine.reap.v1").expect("cap"),
            None,
        )
    }

    fn stub_served(provider: std::sync::Arc<StubProvider>) -> Served {
        Served {
            kind: sw_compute::ProviderKind::new("cloud").expect("kind"),
            emulator_path: None,
            class: sw_kernel_types::ProviderClass::EvidenceOnly,
            isolation: sw_compute::Isolation::Container,
            inventory: Some(provider.clone()),
            lifecycle: Some(provider.clone()),
            provisioning: Provisioning::Verbs(crate::provisioning::Verbs {
                inventory: provider.clone(),
                allocator: Some(provider.clone()),
                lifecycle: provider,
                captures: None,
                channels: None,
                executor: None,
                profile: None,
            }),
            ready: None,
            guest: None,
            idleness: crate::handlers::Idleness::Reported,
            captures: None,
            executor: None,
            file_transfer: None,
            preview: None,
            channel: false,
            restores: None,
            data_locality: None,
            cost: None,
            economics: None,
        }
    }

    #[tokio::test]
    async fn execute_reap_with_witness_binds_action_target_and_mandatory_post_stop_ttl_guard() {
        let activity = EmptyActivity;
        let id = InstanceId::new("cloud").expect("id");
        let op = test_op();

        // 1. A Stop witness calls lifecycle.stop for the witness's exact machine and NEVER deletes.
        let stop_meta = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_local".into()),
            (META_LEASE_UNTIL.into(), ts(100).to_string()),
            ("sw.reap_action".into(), "stop".into()),
        ]);
        let stop_events = std::sync::Arc::new(StubEvents::default());
        let stop_provider = std::sync::Arc::new(StubProvider {
            events: stop_events.clone(),
            post_stop_resource: std::sync::Mutex::new(Some(test_resource(
                MachineState::Stopped,
                stop_meta.clone(),
            ))),
        });
        let stop_witness = certify_local_ttl(LocalTtlWitnessInput {
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            reaped_by: "dmn_local",
            requested_action: Some(ReapAction::Stop),
            expected_generation: Some(3),
            now: ts(200),
            activity: &activity,
            resource: test_resource(MachineState::Running, stop_meta),
            reverified_after_clock_gap: false,
        })
        .expect("stop witness");
        let mut before_delete_called = false;
        let exec = execute_reap_with_witness(
            &op,
            &stub_served(stop_provider),
            stop_witness,
            &activity,
            None,
            ts(200),
            |_| {
                before_delete_called = true;
                Ok(())
            },
        )
        .await
        .expect("stop executes cleanly");
        assert!(exec.changed);
        assert!(!before_delete_called);
        assert_eq!(*stop_events.stopped.lock().expect("lock"), vec!["sbx-1"]);
        assert!(stop_events.deleted.lock().expect("lock").is_empty());

        // 2. A local_ttl Delete witness on a running machine unconditionally re-checks TTL after
        // stop and refuses deletion if the lease was extended — even if caller back-dates `now`.
        let del_meta = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_local".into()),
            (META_LEASE_UNTIL.into(), ts(100).to_string()),
            ("sw.reap_action".into(), "delete".into()),
        ]);
        let mut extended_meta = del_meta.clone();
        extended_meta.insert(META_LEASE_UNTIL.into(), ts(500).to_string());
        let del_events = std::sync::Arc::new(StubEvents::default());
        let del_provider = std::sync::Arc::new(StubProvider {
            events: del_events.clone(),
            post_stop_resource: std::sync::Mutex::new(Some(test_resource(
                MachineState::Stopped,
                extended_meta,
            ))),
        });
        let del_witness = certify_local_ttl(LocalTtlWitnessInput {
            instance: id,
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            reaped_by: "dmn_local",
            requested_action: Some(ReapAction::Delete),
            expected_generation: Some(3),
            now: ts(200),
            activity: &activity,
            resource: test_resource(MachineState::Running, del_meta),
            reverified_after_clock_gap: false,
        })
        .expect("delete witness");
        let err = match execute_reap_with_witness(
            &op,
            &stub_served(del_provider),
            del_witness,
            &activity,
            None,
            Timestamp::UNIX_EPOCH,
            |_| Ok(()),
        )
        .await
        {
            Ok(_) => panic!("post-stop extended lease must block deletion"),
            Err(err) => err,
        };
        assert_eq!(
            err.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );
        assert_eq!(*del_events.stopped.lock().expect("lock"), vec!["sbx-1"]);
        assert!(del_events.deleted.lock().expect("lock").is_empty());
    }

    #[tokio::test]
    async fn foreign_post_stop_revalidation_refuses_lease_renewal_and_owner_change() {
        let activity = EmptyActivity;
        let id = InstanceId::new("cloud").expect("id");
        let op = test_op();
        let dead: OwnerLivenessOracle =
            std::sync::Arc::new(|_, _| crate::reap::OwnerLiveness::Dead {
                last_heartbeat: Some(ts(50)),
            });
        let base_meta = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), "sha256:scope-a".into()),
            ("sw.lease_until".into(), ts(100).to_string()),
            ("sw.reap_action".into(), "delete".into()),
        ]);

        // 1. Foreign lease renewed at the same generation after stop must abort delete.
        let mut renewed_meta = base_meta.clone();
        renewed_meta.insert("sw.lease_until".into(), ts(500).to_string());
        let events1 = std::sync::Arc::new(StubEvents::default());
        let provider1 = std::sync::Arc::new(StubProvider {
            events: events1.clone(),
            post_stop_resource: std::sync::Mutex::new(Some(test_resource(
                MachineState::Stopped,
                renewed_meta,
            ))),
        });
        let w1 = certify_cross_daemon(CrossDaemonWitnessInput {
            has_daemon: true,
            instance: id.clone(),
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            action: ReapAction::Delete,
            owner_daemon: "dmn_laptop",
            account_scope: "sha256:scope-a",
            expected_generation: Some(3),
            owner_liveness: Some(&dead),
            now: ts(200),
            resource: test_resource(MachineState::Running, base_meta.clone()),
            reverified_after_clock_gap: false,
        })
        .expect("witness 1");
        let err1 = match execute_reap_with_witness(
            &op,
            &stub_served(provider1),
            w1,
            &activity,
            Some(&dead),
            ts(200),
            |_| Ok(()),
        )
        .await
        {
            Ok(_) => panic!("post-stop foreign lease renewal must block deletion"),
            Err(e) => e,
        };
        assert_eq!(
            err1.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );
        assert!(events1.deleted.lock().expect("lock").is_empty());

        // 2. Foreign ownership change at the same generation after stop must abort delete.
        let mut takeover_meta = base_meta.clone();
        takeover_meta.insert(META_OWNER_DAEMON.into(), "dmn_new_owner".into());
        let events2 = std::sync::Arc::new(StubEvents::default());
        let provider2 = std::sync::Arc::new(StubProvider {
            events: events2.clone(),
            post_stop_resource: std::sync::Mutex::new(Some(test_resource(
                MachineState::Stopped,
                takeover_meta,
            ))),
        });
        let w2 = certify_cross_daemon(CrossDaemonWitnessInput {
            has_daemon: true,
            instance: id,
            machine: "sbx-1",
            qualified: "cloud/sbx-1",
            action: ReapAction::Delete,
            owner_daemon: "dmn_laptop",
            account_scope: "sha256:scope-a",
            expected_generation: Some(3),
            owner_liveness: Some(&dead),
            now: ts(200),
            resource: test_resource(MachineState::Running, base_meta),
            reverified_after_clock_gap: false,
        })
        .expect("witness 2");
        let err2 = match execute_reap_with_witness(
            &op,
            &stub_served(provider2),
            w2,
            &activity,
            Some(&dead),
            ts(200),
            |_| Ok(()),
        )
        .await
        {
            Ok(_) => panic!("post-stop ownership change must block deletion"),
            Err(e) => e,
        };
        assert_eq!(
            err2.reason.as_str(),
            prov::SW_PROVIDER_TARGET_CHANGED.as_str()
        );
        assert!(events2.deleted.lock().expect("lock").is_empty());
    }
}
