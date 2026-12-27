//! Cross-daemon expired-lease orphan reaping policy and durable `machine.reap.v1` audit verb.
//!
//! Every safety guard must hold before any machine is reaped:
//! 1. `metadata["sw.managed"] == "true"` (never touch unmanaged/foreign VMs).
//! 2. Valid parseable `metadata["sw.lease_until"]` (RFC 3339 or Unix epoch seconds) and
//!    `now > lease_until`.
//! 3. Valid `metadata["sw.owner_daemon"]` naming a daemon that is NOT healthy/live.
//! 4. This daemon is the elected HRW primary for the resource's `account_scope`.
//! 5. Fresh live verification (`max_age=0`) with no unhandled [`RecordedClockGap`] since verify.

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar as Composer;
use sw_compute::{
    InstanceId, Inventory, InventoryQuery, LifecycleAction, MachineState, OperationContext,
    ReapAction, Resource, ResourceGeneration, TransitionRequest, reason as prov,
};
use sw_kernel_types::{EffectCall, EffectError, RecordedClockGap};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::RegisterError;
use crate::handlers::{Instances, Served, refused};
use crate::idle::ActivitySource;
use crate::reason;
use crate::row::MachineRow;
use crate::verb::{Failure, ran};

mod local;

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

/// Observed liveness of the daemon named by `metadata["sw.owner_daemon"]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum OwnerLiveness {
    Healthy {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_heartbeat: Option<Timestamp>,
    },
    Dead {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_heartbeat: Option<Timestamp>,
    },
}

impl OwnerLiveness {
    /// Classifies an owner daemon's liveness from its last heartbeat, reachability, `now`, and `grace`.
    pub fn from_heartbeat(
        last_heartbeat: Option<Timestamp>,
        reachable: bool,
        now: Timestamp,
        grace: SignedDuration,
    ) -> Self {
        if reachable && last_heartbeat.is_some_and(|hb| now.duration_since(hb) <= grace) {
            Self::Healthy { last_heartbeat }
        } else {
            Self::Dead { last_heartbeat }
        }
    }

    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy { .. })
    }
}

/// Candidate machine evaluated against the cross-daemon reap eligibility policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapCandidate {
    pub machine: String,
    pub provider_instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_scope: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_live_at: Option<Timestamp>,
}

impl ReapCandidate {
    pub fn from_row(
        row: &MachineRow,
        account_scope: Option<String>,
        verified_live_at: Option<Timestamp>,
    ) -> Self {
        Self {
            machine: row.machine.clone(),
            provider_instance: row.provider_instance.clone(),
            account_scope,
            metadata: row.metadata.clone(),
            verified_live_at,
        }
    }

    pub fn resolved_account_scope(&self) -> Option<&str> {
        meta_non_empty(&self.metadata, META_ACCOUNT_SCOPE).or_else(|| {
            self.account_scope
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    }
}

/// Evaluation inputs supplied by the calling daemon for [`evaluate_reap_candidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapPolicyContext {
    pub self_daemon_id: String,
    pub now: Timestamp,
    pub elected_primary_daemon: Option<String>,
    pub owner_liveness: OwnerLiveness,
    pub clock_gaps_since_verify: Vec<RecordedClockGap>,
    /// Coyote-time grace past `lease_until` before a candidate is considered expired.
    pub lease_expiry_grace: SignedDuration,
}

/// Why a candidate was skipped instead of reaped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapSkipReason {
    Unmanaged,
    MissingLeaseUntil,
    InvalidLeaseUntil,
    LeaseNotExpired,
    MissingOwnerDaemon,
    OwnerDaemonHealthy,
    MissingAccountScope,
    NotPrimaryForScope,
    NotVerifiedLive,
    ClockGapDetected,
}

/// Auditable output of [`evaluate_reap_candidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", content = "detail", rename_all = "snake_case")]
pub enum ReapDecision {
    Reap(ReapAction),
    Skip(ReapSkipReason),
}

impl ReapDecision {
    pub fn action(&self) -> Option<ReapAction> {
        match self {
            Self::Reap(action) => Some(*action),
            Self::Skip(_) => None,
        }
    }
}

fn meta_non_empty<'a>(metadata: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    metadata
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

/// Parses `forge.lease_until` as either integer Unix epoch seconds or an RFC 3339 timestamp.
pub fn parse_lease_until(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(epoch_secs) = trimmed.parse::<i64>() {
        return Timestamp::from_second(epoch_secs).ok();
    }
    trimmed.parse::<Timestamp>().ok()
}

/// Parses `metadata["sw.reap_action"]` (`"stop"` default, `"delete"` when `"delete"`).
pub fn parse_reap_action(metadata: &BTreeMap<String, String>) -> ReapAction {
    metadata
        .get(META_REAP_ACTION)
        .and_then(|raw| ReapAction::parse(raw))
        .unwrap_or(ReapAction::Stop)
}

/// Pure, auditable evaluation of all five cross-daemon reap safety guards.
pub fn evaluate_reap_candidate(candidate: &ReapCandidate, ctx: &ReapPolicyContext) -> ReapDecision {
    if meta_non_empty(&candidate.metadata, META_MANAGED) != Some("true") {
        return ReapDecision::Skip(ReapSkipReason::Unmanaged);
    }
    let Some(raw_lease) = meta_non_empty(&candidate.metadata, META_LEASE_UNTIL) else {
        return ReapDecision::Skip(ReapSkipReason::MissingLeaseUntil);
    };
    let Some(lease_until) = parse_lease_until(raw_lease) else {
        return ReapDecision::Skip(ReapSkipReason::InvalidLeaseUntil);
    };
    let grace = ctx.lease_expiry_grace.max(SignedDuration::ZERO);
    let reap_after = lease_until.checked_add(grace).unwrap_or(Timestamp::MAX);
    if ctx.now <= reap_after {
        return ReapDecision::Skip(ReapSkipReason::LeaseNotExpired);
    }
    let Some(owner_daemon) = meta_non_empty(&candidate.metadata, META_OWNER_DAEMON) else {
        return ReapDecision::Skip(ReapSkipReason::MissingOwnerDaemon);
    };
    if owner_daemon == ctx.self_daemon_id || ctx.owner_liveness.is_healthy() {
        return ReapDecision::Skip(ReapSkipReason::OwnerDaemonHealthy);
    }
    if candidate.resolved_account_scope().is_none() {
        return ReapDecision::Skip(ReapSkipReason::MissingAccountScope);
    }
    if ctx.elected_primary_daemon.as_deref() != Some(ctx.self_daemon_id.as_str()) {
        return ReapDecision::Skip(ReapSkipReason::NotPrimaryForScope);
    }
    let Some(verified_at) = candidate.verified_live_at else {
        return ReapDecision::Skip(ReapSkipReason::NotVerifiedLive);
    };
    if ctx
        .clock_gaps_since_verify
        .iter()
        .any(|g| g.at >= verified_at)
    {
        return ReapDecision::Skip(ReapSkipReason::ClockGapDetected);
    }
    ReapDecision::Reap(parse_reap_action(&candidate.metadata))
}

/// Input arguments for `machine.reap.v1`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct ReapArguments {
    pub machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub instance: Option<String>,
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
            "Never directly: called by the elected HRW primary daemon when an owning peer misses heartbeats past its liveness grace and a managed machine's lease has expired.",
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
                if input.local_ttl {
                    let v = local::verify_local_ttl_guards(local::LocalTtlCheck {
                        resource: &resource,
                        instance: id.as_str(),
                        qualified: &qualified,
                        reaped_by: &reaped_by,
                        requested_action,
                        expected_generation: input.resource_generation,
                        now,
                        activity: self.activity.as_ref(),
                    })?;
                    effective_lease = v.effective_expiry;
                    action = v.action;
                    owner_daemon = v.owner_daemon;
                    account_scope = v.account_scope;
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
                } else {
                    effective_lease = local::verify_cross_daemon_live_guards(
                        self.instances.daemon.get().is_some(),
                        &resource,
                        &qualified,
                        &owner_daemon,
                        &account_scope,
                        now,
                    )?;
                }
                let mut aliases = vec![resource.id.0.clone()];
                if let Some(ext) = &resource.external_id {
                    aliases.push(ext.clone());
                }
                match action {
                    ReapAction::Stop if resource.state == MachineState::Stopped => {
                        (false, false, aliases, None, None)
                    }
                    ReapAction::Stop => {
                        let lc = served.lifecycle.as_ref().ok_or_else(|| {
                            unknown(format!("the {id} instance transitions no machines"))
                        })?;
                        let done = lc
                            .transition(&op, stop_req(&name.name, Some(resource.generation)))
                            .await?;
                        (done.changed, false, aliases, None, None)
                    }
                    ReapAction::Delete => {
                        self.instances
                            .stage_pending_context_aliases(&id, &qualified, &aliases)?;
                        let post_stop = input.local_ttl.then_some(local::PostStopTtlGuard {
                            instance: id.as_str(),
                            qualified: &qualified,
                            reaped_by: &reaped_by,
                            now,
                            activity: self.activity.as_ref(),
                        });
                        let (c, a, ext, g) = local::delete_resource(
                            &op, &id, served, &name.name, resource, post_stop,
                        )
                        .await?;
                        (c, a, aliases, ext, g)
                    }
                }
            }
        };

        if action == ReapAction::Delete {
            self.instances
                .purge_machine_contexts(&id, &name.name, &qualified, &aliases)
                .await?;
            let mut refs: Vec<&str> = vec![qualified.as_str()];
            refs.extend(aliases.iter().map(String::as_str));
            let ts = &self.instances.freshness.tombstones;
            ts.record_deleted_incarnation(
                id.as_str(),
                &name.name,
                &refs,
                del_ext.as_deref(),
                del_gen,
                now,
            );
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
) -> Result<(), RegisterError> {
    let verb = Reap {
        instances: instances.clone(),
        activity,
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
            elected_primary_daemon: Some("dmn_workstation".into()),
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

        let non_primary = ReapPolicyContext {
            elected_primary_daemon: Some("dmn_other".into()),
            ..ctx(now)
        };
        assert_eq!(
            evaluate_reap_candidate(&candidate(&expired, Some("delete")), &non_primary),
            ReapDecision::Skip(ReapSkipReason::NotPrimaryForScope)
        );

        let mut unverified = candidate(&expired, Some("delete"));
        unverified.verified_live_at = None;
        assert_eq!(
            evaluate_reap_candidate(&unverified, &c),
            ReapDecision::Skip(ReapSkipReason::NotVerifiedLive)
        );

        let gap_ctx = ReapPolicyContext {
            clock_gaps_since_verify: vec![RecordedClockGap {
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
