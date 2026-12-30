//! Pure cross-daemon expired-lease orphan reaping policy and Layer-3 provider qualification.

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_compute::{ReapAction, Resource, reason as prov};
use sw_kernel_types::{EffectError, RecordedClockGap};

use super::{
    DEFAULT_LEASE_EXPIRY_GRACE, META_ACCOUNT_SCOPE, META_LEASE_UNTIL, META_MANAGED,
    META_OWNER_DAEMON, META_REAP_ACTION,
};
use crate::handlers::refused;
use crate::options::OwnerLivenessOracle;
use crate::row::MachineRow;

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
    /// Peer was never observed (or liveness is ambiguous); fails closed.
    Unknown,
}

impl OwnerLiveness {
    /// Classifies an owner daemon's liveness from its last heartbeat, reachability, `now`, and `grace`.
    ///
    /// A peer with `last_heartbeat: None` (never observed) returns [`Self::Unknown`] rather than
    /// `Dead` so unheard peers can never be reaped.
    pub fn from_heartbeat(
        last_heartbeat: Option<Timestamp>,
        reachable: bool,
        now: Timestamp,
        grace: SignedDuration,
    ) -> Self {
        let Some(hb) = last_heartbeat else {
            return Self::Unknown;
        };
        if reachable {
            Self::Healthy {
                last_heartbeat: Some(hb),
            }
        } else if now.duration_since(hb) > grace {
            Self::Dead {
                last_heartbeat: Some(hb),
            }
        } else {
            Self::Unknown
        }
    }

    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Healthy { .. })
    }

    /// Returns `true` only when the peer was previously observed and is now confirmed dead.
    pub fn is_confirmed_dead(&self) -> bool {
        matches!(
            self,
            Self::Dead {
                last_heartbeat: Some(_)
            }
        )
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

/// Layer-3 provider qualification required before a designated host may perform
/// foreign cross-daemon reaping on an instance.
///
/// Defaults to all `false` (fail-closed): an unqualified provider can never perform
/// foreign cross-daemon reaping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderReapQualification {
    pub verified_account_identity: bool,
    pub observable_lease_renewal: bool,
    pub conditional_mutation_fencing: bool,
}

impl ProviderReapQualification {
    /// Returns `true` only when every required Layer-3 fencing property holds.
    pub const fn is_qualified(self) -> bool {
        self.verified_account_identity
            && self.observable_lease_renewal
            && self.conditional_mutation_fencing
    }

    /// Fully qualified preset for certified providers and tests.
    pub const fn qualified() -> Self {
        Self {
            verified_account_identity: true,
            observable_lease_renewal: true,
            conditional_mutation_fencing: true,
        }
    }
}

/// Evaluation inputs supplied by the calling daemon for [`evaluate_reap_candidate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapPolicyContext {
    pub self_daemon_id: String,
    pub now: Timestamp,
    pub designated_reaper: bool,
    /// When non-empty, only candidates whose resolved `account_scope` is listed may be reaped.
    pub designated_reaper_scopes: BTreeSet<String>,
    pub provider_qualification: ProviderReapQualification,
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
    OwnerLivenessUnknown,
    MissingAccountScope,
    NotDesignatedReaper,
    ProviderNotQualified,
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

pub(super) fn meta_non_empty<'a>(
    metadata: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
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

/// Pure, auditable evaluation of all cross-daemon reap safety guards.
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
    if !ctx.owner_liveness.is_confirmed_dead() {
        return ReapDecision::Skip(ReapSkipReason::OwnerLivenessUnknown);
    }
    let Some(scope) = candidate.resolved_account_scope() else {
        return ReapDecision::Skip(ReapSkipReason::MissingAccountScope);
    };
    if !ctx.designated_reaper
        || (!ctx.designated_reaper_scopes.is_empty()
            && !ctx.designated_reaper_scopes.contains(scope))
    {
        return ReapDecision::Skip(ReapSkipReason::NotDesignatedReaper);
    }
    if !ctx.provider_qualification.is_qualified() {
        return ReapDecision::Skip(ReapSkipReason::ProviderNotQualified);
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

/// Parameters for live cross-daemon guard checks (both initial certification and post-stop recheck).
pub(super) struct ForeignLiveCheck<'a> {
    pub(super) has_daemon: bool,
    pub(super) resource: &'a Resource,
    pub(super) qualified: &'a str,
    pub(super) owner_daemon: &'a str,
    pub(super) account_scope: &'a str,
    pub(super) expected_generation: Option<u64>,
    pub(super) expected_action: Option<ReapAction>,
    pub(super) owner_liveness: Option<&'a OwnerLivenessOracle>,
    pub(super) now: Timestamp,
}

/// Strict live guard validation for cross-daemon expired-lease orphan reaping.
///
/// Requires non-empty `owner_daemon`, `account_scope`, explicit `expected_generation`,
/// matching live generation and metadata, expired `lease_until` + grace, and a confirmed-dead
/// owner via `owner_liveness` when supplied.
pub(super) fn verify_foreign_live_guards(
    check: ForeignLiveCheck<'_>,
) -> Result<Timestamp, EffectError> {
    let unsupported = |msg| refused(prov::SW_PROVIDER_ACTION_UNSUPPORTED, msg);
    let changed = |msg| refused(prov::SW_PROVIDER_TARGET_CHANGED, msg);
    let qualified = check.qualified;
    let resource = check.resource;
    if check.owner_daemon.trim().is_empty() || check.account_scope.trim().is_empty() {
        return Err(unsupported(format!(
            "refusing cross-daemon reap of {qualified}: owner_daemon and account_scope are required"
        )));
    }
    let Some(expected_gen) = check.expected_generation else {
        return Err(unsupported(format!(
            "refusing cross-daemon reap of {qualified}: expected_generation (resource_generation) is required for fenced mutation"
        )));
    };
    if resource.generation.0 != expected_gen {
        return Err(changed(format!(
            "refusing to reap {qualified}: live generation is {}, expected {expected_gen}",
            resource.generation.0
        )));
    }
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
    if check.has_daemon && check.now <= reap_after {
        return Err(changed(format!(
            "refusing to reap {qualified}: live lease_until ({live_lease}) plus {}s grace has not expired at {}",
            DEFAULT_LEASE_EXPIRY_GRACE.as_secs(),
            check.now
        )));
    }
    let Some(live_owner) = meta_non_empty(&resource.metadata, META_OWNER_DAEMON) else {
        return Err(unsupported(format!(
            "refusing to reap {qualified}: missing {META_OWNER_DAEMON} metadata"
        )));
    };
    if live_owner != check.owner_daemon {
        return Err(changed(format!(
            "refusing to reap {qualified}: live owner_daemon is {live_owner}, not {}",
            check.owner_daemon
        )));
    }
    let Some(live_scope) = meta_non_empty(&resource.metadata, META_ACCOUNT_SCOPE) else {
        return Err(unsupported(format!(
            "refusing to reap {qualified}: missing {META_ACCOUNT_SCOPE} metadata"
        )));
    };
    if live_scope != check.account_scope {
        return Err(changed(format!(
            "refusing to reap {qualified}: live account_scope is {live_scope}, not {}",
            check.account_scope
        )));
    }
    if let Some(expected_action) = check.expected_action {
        let live_action = parse_reap_action(&resource.metadata);
        if live_action != expected_action {
            return Err(changed(format!(
                "refusing to reap {qualified}: live reap_action is {live_action}, expected {expected_action}"
            )));
        }
    }
    if let Some(oracle) = check.owner_liveness {
        let liveness = oracle(check.owner_daemon, check.now);
        if !liveness.is_confirmed_dead() {
            return Err(changed(format!(
                "refusing cross-daemon reap of {qualified}: owner {} is not confirmed dead ({liveness:?})",
                check.owner_daemon
            )));
        }
    }
    Ok(live_lease)
}
