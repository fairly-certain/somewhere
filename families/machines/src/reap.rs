//! Cross-daemon expired-lease orphan reaping policy and durable `machine.reap.v1` audit verb.
//!
//! Every safety guard must hold before any machine is reaped:
//! 1. `metadata["sw.managed"] == "true"` (never touch unmanaged/foreign VMs).
//! 2. Valid parseable `metadata["sw.lease_until"]` (RFC 3339 or Unix epoch seconds) and
//!    `now > lease_until`.
//! 3. Valid `metadata["sw.owner_daemon"]` naming a daemon that is NOT healthy/live.
//! 4. This daemon is a designated Layer-3 reaper host and the provider instance satisfies
//!    [`ProviderReapQualification`] (verified account identity, observable lease renewal,
//!    and conditional mutation fencing).
//! 5. Fresh live verification (`max_age=0`) with no unhandled [`sw_kernel_types::RecordedClockGap`] since verify.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    InstanceId, Inventory, InventoryQuery, LifecycleAction, OperationContext, ReapAction, Resource,
    ResourceGeneration, TransitionRequest, reason as prov,
};
use sw_kernel_types::{EffectCall, EffectError};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, PostDelete, Served, refused};
use crate::idle::ActivitySource;
use crate::options::{DurabilityOptions, OwnerLivenessOracle};
use crate::reason;
use crate::row::{MachineRef, WireInstanceId};
use crate::verb::{Failure, ran};

mod local;
mod policy;
pub(crate) use local::ReapWitness;
use policy::meta_non_empty;
pub use policy::{
    OwnerLiveness, ProviderReapQualification, ReapCandidate, ReapDecision, ReapPolicyContext,
    ReapSkipReason, evaluate_reap_candidate, parse_lease_until, parse_reap_action,
};

/// Durable audit capability name for cross-daemon expired-lease reaping.
pub const REAP: &str = sw_names::MACHINE_REAP_V1;

pub const META_MANAGED: &str = "sw.managed";
pub const META_OWNER_DAEMON: &str = "sw.owner_daemon";
pub const META_ACCOUNT_SCOPE: &str = "sw.account_scope";
pub const META_LEASE_UNTIL: &str = "sw.lease_until";
pub const META_REAP_ACTION: &str = "sw.reap_action";

/// Default peer liveness grace window before an owner daemon is treated as dead (45 s).
pub const DEFAULT_OWNER_LIVENESS_GRACE: SignedDuration = SignedDuration::from_secs(45);

/// Default coyote-time grace window past `lease_until` before reaping (60 s).
pub const DEFAULT_LEASE_EXPIRY_GRACE: SignedDuration = SignedDuration::from_secs(60);

const TIMEOUT: SignedDuration = SignedDuration::from_mins(15);

/// Input arguments for `machine.reap.v1`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ReapArguments {
    #[schemars(with = "String")]
    pub machine: MachineRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<WireInstanceId>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_daemon: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lease_until: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub reap_action: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub reaped_by: Option<String>,
    #[serde(default)]
    pub local_ttl: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub resource_generation: Option<u64>,
}

/// Durable audit receipt emitted by `machine.reap.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ReapResult {
    pub machine: String,
    pub provider_instance: String,
    pub owner_daemon: String,
    pub lease_until: String,
    pub reap_action: String,
    pub account_scope: String,
    pub reaped_by: String,
    pub changed: bool,
    pub already_absent: bool,
}

fn retryable_read(message: String) -> EffectError {
    EffectError {
        retryable: true,
        ..refused(prov::SW_PROVIDER_READ_FAILED, message)
    }
}

fn stop_req(machine: &str, generation: Option<ResourceGeneration>) -> TransitionRequest {
    TransitionRequest {
        resource: machine.to_owned(),
        action: LifecycleAction::Stop,
        generation,
        force: false,
    }
}

pub(crate) struct Reap {
    instances: Arc<Instances>,
    activity: Arc<dyn ActivitySource>,
    designated_reaper: bool,
    designated_reaper_scopes: std::collections::BTreeSet<String>,
    qualifications: BTreeMap<InstanceId, ProviderReapQualification>,
    owner_liveness: Option<OwnerLivenessOracle>,
}

impl Reap {
    async fn verify_live(
        &self,
        op: &OperationContext,
        id: &InstanceId,
        served: &Served,
        inventory: &Arc<dyn Inventory>,
        machine: &str,
    ) -> Result<(Option<Resource>, bool), EffectError> {
        let mut reverified = false;
        for attempt in 0..2u8 {
            let before = self.instances.daemon.get().map(|d| d.now());
            let query = InventoryQuery {
                names: vec![machine.to_owned()],
                if_none_match: None,
            };
            let page = served.observe(op, inventory, query).await?;
            if !page.complete() {
                let detail = page
                    .coverage
                    .iter()
                    .filter_map(|c| c.detail.as_deref())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(retryable_read(format!(
                    "live verification of {id}/{machine} is incomplete: {detail}"
                )));
            }
            if let (Some(daemon), Some(since)) = (self.instances.daemon.get(), before) {
                let gaps = daemon
                    .clock_gaps_since(since)
                    .await
                    .map_err(|e| retryable_read(format!("failed to read clock gaps: {e}")))?;
                if !gaps.is_empty() {
                    if attempt == 0 {
                        reverified = true;
                        continue;
                    }
                    return Err(retryable_read(format!(
                        "clock jump detected while verifying {id}/{machine}; refusing to reap until clock stabilizes"
                    )));
                }
            }
            return Ok((page.find(machine).cloned(), reverified));
        }
        Err(retryable_read(format!(
            "live verification of {id}/{machine} did not settle"
        )))
    }
}

impl Verb for Reap {
    const NAME: &'static str = REAP;
    type Input = ReapArguments;
    type Output = ReapResult;
    type Class = IdempotentWrite;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify an expired-lease orphan live and reap it (stop or delete) with a durable audit receipt.",
            "Never directly: called by a designated Layer-3 reaper host for a qualified provider when an owning peer misses heartbeats past its liveness grace and a managed machine's lease has expired.",
        )
        .example(json!({
            "machine": "cloud/sandbox-1",
            "owner_daemon": "dmn_01M6FYH37WM416B4G08RYAJBBG",
            "lease_until": "2026-11-26T10:00:00Z",
            "reap_action": "delete",
            "account_scope": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }))
        .arguments(&[
            ("machine", "Its provider/name, as the machines View names it."),
            ("instance", "The provider instance ID; the host's own when absent."),
            ("owner_daemon", "Owning daemon ID whose lease expired while offline."),
            ("lease_until", "Lease expiration timestamp (RFC 3339 or Unix epoch seconds)."),
            ("reap_action", "Action to execute: stop (default) or delete."),
            ("account_scope", "Non-secret SHA-256 account_scope hash this daemon owns."),
            ("reaped_by", "Optional daemon ID executing the reap; defaults to this daemon."),
            ("local_ttl", "When true, validate and reap a local-owner expired TTL lease against fresh live inventory."),
            ("resource_generation", "Optional expected resource generation checked against live inventory."),
        ])
    }

    async fn run(
        &self,
        input: ReapArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ReapResult>, Failure> {
        let invalid = |msg| refused(reason::SW_MACHINE_NAME_INVALID, msg);
        let unknown = |msg| refused(reason::SW_MACHINE_INSTANCE_UNKNOWN, msg);
        let requested_action = match input.reap_action.as_deref() {
            None => None,
            Some(raw) => Some(ReapAction::parse(raw).ok_or_else(|| {
                invalid(format!(
                    "reap_action {raw:?} must be \"stop\" or \"delete\""
                ))
            })?),
        };
        let mut owner_daemon = input.owner_daemon.trim().to_owned();
        let mut account_scope = input.account_scope.trim().to_owned();
        let mut requested_lease = None;
        let mut action = requested_action.unwrap_or(ReapAction::Stop);
        if !input.local_ttl {
            if owner_daemon.is_empty() || account_scope.is_empty() {
                return Err(
                    invalid("owner_daemon and account_scope must not be empty".into()).into(),
                );
            }
            requested_lease = Some(parse_lease_until(&input.lease_until).ok_or_else(|| {
                invalid(format!(
                    "lease_until {:?} is not RFC 3339 or Unix epoch seconds",
                    input.lease_until
                ))
            })?);
        } else if !input.lease_until.trim().is_empty() {
            requested_lease = Some(parse_lease_until(&input.lease_until).ok_or_else(|| {
                invalid(format!(
                    "lease_until {:?} is not RFC 3339 or Unix epoch seconds",
                    input.lease_until
                ))
            })?);
        }
        let (id, served, name) = self
            .instances
            .target(&input.machine, input.instance.as_deref())?;
        let inventory = served
            .inventory
            .clone()
            .ok_or_else(|| unknown(format!("the {id} instance keeps no inventory")))?;
        if !input.local_ttl {
            if !self.designated_reaper
                || (!self.designated_reaper_scopes.is_empty()
                    && !self.designated_reaper_scopes.contains(&account_scope))
            {
                return Err(refused(
                    prov::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "refusing cross-daemon reap of {id}/{}: this daemon is not designated for account_scope {account_scope:?}",
                        name.name
                    ),
                )
                .into());
            }
            let qual = self.qualifications.get(&id).copied().unwrap_or_default();
            if !qual.is_qualified() {
                return Err(refused(
                    prov::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "refusing cross-daemon reap of {id}/{}: provider instance {id} is not Layer-3 qualified (verified_account_identity={}, observable_lease_renewal={}, conditional_mutation_fencing={})",
                        name.name,
                        qual.verified_account_identity,
                        qual.observable_lease_renewal,
                        qual.conditional_mutation_fencing,
                    ),
                )
                .into());
            }
            if input.resource_generation.is_none() {
                return Err(refused(
                    prov::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "refusing cross-daemon reap of {id}/{}: resource_generation is required for fenced mutation",
                        name.name
                    ),
                )
                .into());
            }
            let Some(liveness_oracle) = self.owner_liveness.as_ref() else {
                return Err(refused(
                    prov::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "refusing cross-daemon reap of {id}/{}: owner_liveness oracle is not configured",
                        name.name
                    ),
                )
                .into());
            };
            let check_now = self
                .instances
                .daemon
                .get()
                .map_or(Timestamp::UNIX_EPOCH, |d| d.now());
            let liveness = liveness_oracle(&owner_daemon, check_now);
            if !liveness.is_confirmed_dead() {
                return Err(refused(
                    prov::SW_PROVIDER_TARGET_CHANGED,
                    format!(
                        "refusing cross-daemon reap of {id}/{}: owner {owner_daemon} is not confirmed dead ({liveness:?})",
                        name.name
                    ),
                )
                .into());
            }
            if action == ReapAction::Stop && served.lifecycle.is_none() {
                return Err(unknown(format!("the {id} instance transitions no machines")).into());
            }
            if action == ReapAction::Delete && !served.provisioning.creates() {
                return Err(unknown(format!("the {id} instance deletes no machines")).into());
            }
        }
        if let Some(daemon) = self.instances.daemon.get() {
            self.instances
                .freshness
                .activity
                .record_daemon_started(daemon.info().started);
        }

        let op = OperationContext::of(&call, None);
        let (live, reverified_after_clock_gap) = self
            .verify_live(&op, &id, served, &inventory, &name.name)
            .await?;
        let qualified = format!("{}/{}", served.kind, name.name);
        let now = self
            .instances
            .daemon
            .get()
            .map_or(Timestamp::UNIX_EPOCH, |d| d.now());
        let supplied_reaped_by = input
            .reaped_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let reaped_by = if input.local_ttl {
            let local_id = self
                .instances
                .daemon
                .get()
                .map(|d| d.info().id.to_string())
                .unwrap_or_else(|| "local".to_owned());
            if let Some(supplied) = supplied_reaped_by
                && supplied != local_id
            {
                return Err(refused(
                    prov::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "refusing local TTL reap of {qualified}: reaped_by {supplied:?} does not match local daemon {local_id:?}"
                    ),
                )
                .into());
            }
            local_id
        } else {
            supplied_reaped_by
                .map(str::to_owned)
                .or_else(|| self.instances.daemon.get().map(|d| d.info().id.to_string()))
                .unwrap_or_else(|| "local".to_owned())
        };

        let mut effective_lease = requested_lease.unwrap_or(now);
        let (changed, already_absent, aliases, del_ext, del_gen) = match live {
            None => {
                if input.local_ttl && owner_daemon.is_empty() {
                    owner_daemon = reaped_by.clone();
                }
                if input.local_ttl && account_scope.is_empty() {
                    account_scope = "local".to_owned();
                }
                (false, true, Vec::new(), None, None)
            }
            Some(resource) => {
                let witness: ReapWitness = if input.local_ttl {
                    let w = local::certify_local_ttl(local::LocalTtlWitnessInput {
                        instance: id.clone(),
                        machine: &name.name,
                        qualified: &qualified,
                        reaped_by: &reaped_by,
                        requested_action,
                        expected_generation: input.resource_generation,
                        now,
                        activity: self.activity.as_ref(),
                        resource,
                        reverified_after_clock_gap,
                    })?;
                    effective_lease = w.effective_expiry();
                    action = w.action();
                    owner_daemon = w.owner_daemon().to_owned();
                    account_scope = w.account_scope().to_owned();
                    if action == ReapAction::Stop && served.lifecycle.is_none() {
                        return Err(
                            unknown(format!("the {id} instance transitions no machines")).into(),
                        );
                    }
                    if action == ReapAction::Delete && !served.provisioning.creates() {
                        return Err(
                            unknown(format!("the {id} instance deletes no machines")).into()
                        );
                    }
                    w
                } else {
                    let w = local::certify_cross_daemon(local::CrossDaemonWitnessInput {
                        has_daemon: self.instances.daemon.get().is_some(),
                        instance: id.clone(),
                        machine: &name.name,
                        qualified: &qualified,
                        action,
                        owner_daemon: &owner_daemon,
                        account_scope: &account_scope,
                        expected_generation: input.resource_generation,
                        owner_liveness: self.owner_liveness.as_ref(),
                        now,
                        resource,
                        reverified_after_clock_gap,
                    })?;
                    effective_lease = w.effective_expiry();
                    w
                };
                let aliases = witness.aliases();
                let exec = local::execute_reap_with_witness(
                    &op,
                    served,
                    witness,
                    self.activity.as_ref(),
                    self.owner_liveness.as_ref(),
                    now,
                    |w| {
                        self.instances.stage_pending_context_aliases(
                            w.instance(),
                            w.qualified(),
                            &aliases,
                        )
                    },
                )
                .await?;
                (
                    exec.changed,
                    exec.already_absent,
                    aliases,
                    exec.external_id,
                    exec.generation,
                )
            }
        };

        if action == ReapAction::Delete {
            self.instances
                .post_delete(PostDelete {
                    instance: &id,
                    machine: &name.name,
                    qualified: &qualified,
                    aliases: &aliases,
                    external_id: del_ext.as_deref(),
                    generation: del_gen,
                    now,
                    record_tombstone: true,
                })
                .await?;
        }

        let result = ReapResult {
            machine: qualified.clone(),
            provider_instance: id.to_string(),
            owner_daemon: owner_daemon.clone(),
            lease_until: effective_lease.to_string(),
            reap_action: action.as_str().to_owned(),
            account_scope,
            reaped_by,
            changed,
            already_absent,
        };
        let summary = if already_absent {
            format!(
                "{qualified} on {id} was already absent during {action} reap for expired lease of {owner_daemon}."
            )
        } else if changed {
            format!(
                "Reaped {qualified} on {id} ({action}) for expired lease owned by {owner_daemon}."
            )
        } else {
            format!(
                "{qualified} on {id} was already at rest for {action} reap of expired lease owned by {owner_daemon}."
            )
        };
        let mut native = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
        if let Some(map) = native.as_object_mut() {
            map.insert(
                "reverified_after_clock_gap".into(),
                json!(reverified_after_clock_gap),
            );
        }
        ran(result, native, summary, None, id.as_str())
    }
}

pub(crate) fn register(
    composer: &mut Composer,
    instances: &Arc<Instances>,
    activity: Arc<dyn ActivitySource>,
    durability: &DurabilityOptions,
) -> Result<(), RegisterError> {
    let verb = Reap {
        instances: instances.clone(),
        activity,
        designated_reaper: durability.designated_reaper,
        designated_reaper_scopes: durability.designated_reaper_scopes.clone(),
        qualifications: durability.provider_reap_qualifications.clone(),
        owner_liveness: durability.owner_liveness.clone(),
    };
    let host = instances.host.as_str();
    composer.capability(sw_verb::complete(sw_verb::declare(verb, host).options(
        |o| {
            o.bulkhead = Some(crate::bulkheads(instances));
            o.leases = vec![crate::handlers::machine_lease(instances, TIMEOUT)];
            o.resource = Some(crate::handlers::machine_resource(instances));
            o.publishes = vec!["operation".into()];
            o.timeout = TIMEOUT;
        },
    ))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use sw_kernel_types::ClockGap;

    use super::*;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_second(1_794_000_000 + secs).expect("valid ts")
    }

    fn candidate(lease: &str, action: Option<&str>) -> ReapCandidate {
        let mut metadata = BTreeMap::from([
            (META_MANAGED.into(), "true".into()),
            (META_OWNER_DAEMON.into(), "dmn_laptop".into()),
            (META_ACCOUNT_SCOPE.into(), "sha256:scope-a".into()),
            (META_LEASE_UNTIL.into(), lease.into()),
        ]);
        if let Some(a) = action {
            metadata.insert(META_REAP_ACTION.into(), a.into());
        }
        ReapCandidate {
            machine: "cloud/sbx-1".into(),
            provider_instance: "cloud".into(),
            account_scope: None,
            metadata,
            verified_live_at: Some(ts(200)),
        }
    }

    fn ctx(now: Timestamp) -> ReapPolicyContext {
        ReapPolicyContext {
            self_daemon_id: "dmn_workstation".into(),
            now,
            designated_reaper: true,
            designated_reaper_scopes: std::collections::BTreeSet::new(),
            provider_qualification: ProviderReapQualification::qualified(),
            owner_liveness: OwnerLiveness::Dead {
                last_heartbeat: Some(ts(100)),
            },
            clock_gaps_since_verify: Vec::new(),
            lease_expiry_grace: DEFAULT_LEASE_EXPIRY_GRACE,
        }
    }

    #[test]
    fn parses_lease_formats_and_enforces_all_five_guards() {
        let now = ts(200);
        let expired = ts(120).to_string();
        assert_eq!(parse_lease_until("1794000060"), Some(ts(60)));
        assert_eq!(parse_lease_until("garbage"), None);
        assert_eq!(parse_reap_action(&BTreeMap::new()), ReapAction::Stop);

        let c = ctx(now);
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, None), &c),
            ReapDecision::Reap(ReapAction::Stop)
        );
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &c),
            ReapDecision::Reap(ReapAction::Delete)
        );
        assert_eq!(
            evaluate_reap_candidate(&candidate(&(1_794_000_120).to_string(), Some("delete")), &c),
            ReapDecision::Reap(ReapAction::Delete)
        );

        let mut unmanaged = candidate(&expired, Some("delete"));
        unmanaged.metadata.remove(META_MANAGED);
        assert_eq!(
            evaluate_reap_candidate(&unmanaged, &c),
            ReapDecision::Skip(ReapSkipReason::Unmanaged)
        );

        assert_eq!(
            evaluate_reap_candidate(&candidate("bad", Some("delete")), &c),
            ReapDecision::Skip(ReapSkipReason::InvalidLeaseUntil)
        );
        assert_eq!(
            evaluate_reap_candidate(&candidate(&now.to_string(), Some("delete")), &c),
            ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
        );

        let healthy = ReapPolicyContext {
            owner_liveness: OwnerLiveness::from_heartbeat(
                Some(ts(180)),
                true,
                now,
                DEFAULT_OWNER_LIVENESS_GRACE,
            ),
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &healthy),
            ReapDecision::Skip(ReapSkipReason::OwnerDaemonHealthy)
        );

        let non_designated = ReapPolicyContext {
            designated_reaper: false,
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &non_designated),
            ReapDecision::Skip(ReapSkipReason::NotDesignatedReaper)
        );

        let wrong_scope = ReapPolicyContext {
            designated_reaper_scopes: ["sha256:other-scope".to_owned()].into(),
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &wrong_scope),
            ReapDecision::Skip(ReapSkipReason::NotDesignatedReaper)
        );

        let right_scope = ReapPolicyContext {
            designated_reaper_scopes: ["sha256:scope-a".to_owned()].into(),
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &right_scope),
            ReapDecision::Reap(ReapAction::Delete)
        );

        // Unheard peer (last_heartbeat: None) fails closed as Unknown, never Dead.
        assert_eq!(
            OwnerLiveness::from_heartbeat(None, false, now, DEFAULT_OWNER_LIVENESS_GRACE),
            OwnerLiveness::Unknown
        );
        let unknown_owner = ReapPolicyContext {
            owner_liveness: OwnerLiveness::Unknown,
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &unknown_owner),
            ReapDecision::Skip(ReapSkipReason::OwnerLivenessUnknown)
        );

        for unqualified in [
            ProviderReapQualification::default(),
            ProviderReapQualification {
                verified_account_identity: false,
                observable_lease_renewal: true,
                conditional_mutation_fencing: true,
            },
            ProviderReapQualification {
                verified_account_identity: true,
                observable_lease_renewal: false,
                conditional_mutation_fencing: true,
            },
            ProviderReapQualification {
                verified_account_identity: true,
                observable_lease_renewal: true,
                conditional_mutation_fencing: false,
            },
        ] {
            let unqual_ctx = ReapPolicyContext {
                provider_qualification: unqualified,
                ..ctx(now)
            };
            assert_eq!(
                evaluate_reap_candidate(&candidate(&expired, Some("delete")), &unqual_ctx),
                ReapDecision::Skip(ReapSkipReason::ProviderNotQualified)
            );
        }

        let mut unverified = candidate(&expired, Some("delete"));
        unverified.verified_live_at = None;
        assert_eq!(
            evaluate_reap_candidate(&unverified, &c),
            ReapDecision::Skip(ReapSkipReason::NotVerifiedLive)
        );

        let gap_ctx = ReapPolicyContext {
            clock_gaps_since_verify: vec![sw_kernel_types::RecordedClockGap {
                at: ts(200),
                gap: ClockGap::Slept(SignedDuration::from_secs(120)),
            }],
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &gap_ctx),
            ReapDecision::Skip(ReapSkipReason::ClockGapDetected)
        );
    }

    #[test]
    fn lease_expiry_coyote_time_grace_skips_within_grace_and_reaps_past_grace() {
        let lease_until = ts(100);
        let cand = candidate(&lease_until.to_string(), Some("delete"));

        // 1 s past lease_until is still within the default 60 s coyote-time grace.
        assert_eq!(
            evaluate_reap_candidate(&cand, &ctx(ts(101))),
            ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
        );
        // Exactly at lease_until + 60 s boundary (<=) is still skipped.
        assert_eq!(
            evaluate_reap_candidate(&cand, &ctx(ts(160))),
            ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
        );
        // 61 s past lease_until is past the default 60 s grace and eligible to reap.
        assert_eq!(
            evaluate_reap_candidate(&cand, &ctx(ts(161))),
            ReapDecision::Reap(ReapAction::Delete)
        );

        // Configurable zero grace reaps 1 s after lease_until.
        let zero_grace = ReapPolicyContext {
            lease_expiry_grace: SignedDuration::ZERO,
            ..ctx(ts(101))
        };
        assert_eq!(
            evaluate_reap_candidate(&cand, &zero_grace),
            ReapDecision::Reap(ReapAction::Delete)
        );

        // Configurable wider grace (120 s) holds off until lease_until + 121 s.
        let wide_grace = ReapPolicyContext {
            lease_expiry_grace: SignedDuration::from_secs(120),
            ..ctx(ts(200))
        };
        assert_eq!(
            evaluate_reap_candidate(&cand, &wide_grace),
            ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
        );
        let past_wide = ReapPolicyContext {
            now: ts(221),
            ..wide_grace
        };
        assert_eq!(
            evaluate_reap_candidate(&cand, &past_wide),
            ReapDecision::Reap(ReapAction::Delete)
        );

        // Negative grace is clamped to 0 so a lease can never be reaped early.
        let negative_grace = ReapPolicyContext {
            lease_expiry_grace: SignedDuration::from_secs(-30),
            ..ctx(ts(90))
        };
        assert_eq!(
            evaluate_reap_candidate(&cand, &negative_grace),
            ReapDecision::Skip(ReapSkipReason::LeaseNotExpired)
        );
    }
}
