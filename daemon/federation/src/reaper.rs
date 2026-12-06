//! Cross-daemon expired-lease orphan reaper coordinator over [`Federation`].
//!
//! Scans replicated [`DeltaCrdt`](crate::crdt::DeltaCrdt) remote resources across
//! `account_scopes` where this daemon is the elected HRW primary ([`elect_primary`]), checks
//! `owner_daemon` liveness via [`Links`](crate::links::Links), verifies every candidate live
//! (`max_age=0`) with a clock-jump guard, executes idempotent `stop` / `delete` (or
//! `machine.reap.v1`), and merges a tombstoned / stopped [`RemoteResourceDelta`] stamped with
//! a fresh [`Hlc::tick`](crate::hlc::Hlc::tick) into the CRDT so a waking peer reconciles
//! cleanly with zero resurrection and zero fighting.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sw_kernel::RecordedClockGap;

use crate::Federation;
use crate::crdt::{RemoteResourceDelta, RemoteResourceKey, RemoteResourceState};
use crate::hlc::Hlc;
use crate::hrw::{DEFAULT_LIVENESS_THRESHOLD, elect_primary, is_peer_live};
use crate::links::Link;

pub const META_MANAGED: &str = "sw.managed";
pub const META_OWNER_DAEMON: &str = "sw.owner_daemon";
pub const META_ACCOUNT_SCOPE: &str = "sw.account_scope";
pub const META_LEASE_UNTIL: &str = "sw.lease_until";
pub const META_REAP_ACTION: &str = "sw.reap_action";
pub const META_REAPED_BY: &str = "sw.reaped_by";

/// Boxed future returned across [`ReapExecutor`].
pub type ReapFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Action executed when reaping an expired-lease orphan.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ReapKind {
    #[default]
    Stop,
    Delete,
}

impl ReapKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Delete => "delete",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stop" => Some(Self::Stop),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }

    pub fn resolve(reap_action: Option<&str>, metadata: &BTreeMap<String, String>) -> Self {
        metadata
            .get(META_REAP_ACTION)
            .and_then(|v| Self::parse(v))
            .or_else(|| reap_action.and_then(Self::parse))
            .unwrap_or(Self::Stop)
    }
}

/// Parses `forge.lease_until` as integer Unix epoch seconds or an RFC 3339 timestamp.
pub fn parse_lease_until(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(secs) = trimmed.parse::<i64>() {
        return Timestamp::from_second(secs).ok();
    }
    trimmed.parse::<Timestamp>().ok()
}

fn meta_non_empty<'a>(metadata: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    metadata
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

/// Configuration for [`CrossDaemonReaper`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReapConfig {
    pub liveness_grace: SignedDuration,
}

impl Default for ReapConfig {
    fn default() -> Self {
        Self {
            liveness_grace: DEFAULT_LIVENESS_THRESHOLD,
        }
    }
}

/// Reason a tracked CRDT resource was skipped during planning or live verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapSkipReason {
    AlreadyTombstoned,
    AlreadyDeleted,
    AlreadyStopped,
    Unmanaged,
    MissingLeaseUntil,
    InvalidLeaseUntil,
    LeaseNotExpired,
    MissingOwnerDaemon,
    OwnerDaemonHealthy,
    MissingAccountScope,
    NotPrimaryForScope,
    ClockGapDetected,
}

/// One candidate resource selected for live verification and reaping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapTarget {
    pub key: RemoteResourceKey,
    pub owner_daemon: String,
    pub account_scope: String,
    pub lease_until: Timestamp,
    pub reap_action: ReapKind,
    pub provider_generation: u64,
    pub metadata: BTreeMap<String, String>,
}

/// One skipped resource recorded in [`ReapPlan`] or [`ReapSweepReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedResource {
    pub key: RemoteResourceKey,
    pub reason: ReapSkipReason,
}

/// Deterministic plan computed by [`CrossDaemonReaper::plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapPlan {
    pub scanned: usize,
    pub targets: Vec<ReapTarget>,
    pub skipped: Vec<SkippedResource>,
}

/// Live (`max_age=0`) provider state returned right before reaping a target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveResourceObservation {
    pub exists: bool,
    pub state: String,
    pub provider_generation: u64,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub verified_at: Timestamp,
}

/// Durable audit receipt returned by [`ReapExecutor::execute_reap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapAuditRecord {
    pub machine: String,
    pub provider_instance: String,
    pub owner_daemon: String,
    pub lease_until: Timestamp,
    pub reap_action: ReapKind,
    pub account_scope: String,
    pub reaped_by: String,
    pub changed: bool,
    pub already_absent: bool,
}

/// One successfully reaped orphan and the CRDT delta merged for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapedEntry {
    pub key: RemoteResourceKey,
    pub audit: ReapAuditRecord,
    pub delta: RemoteResourceDelta,
    pub reverified_after_clock_gap: bool,
}

/// One target whose live verification or reap execution returned an error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedReap {
    pub key: RemoteResourceKey,
    pub error: String,
}

/// Complete report from one [`CrossDaemonReaper::sweep`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapSweepReport {
    pub scanned: usize,
    pub reaped: Vec<ReapedEntry>,
    pub skipped: Vec<SkippedResource>,
    pub failed: Vec<FailedReap>,
}

/// Runtime seam performing `max_age=0` live verification, clock-gap inspection, and
/// idempotent reap execution (`stop` / `delete` / `machine.reap.v1`).
pub trait ReapExecutor: Send + Sync {
    fn verify_live<'a>(
        &'a self,
        target: &'a ReapTarget,
    ) -> ReapFuture<'a, Result<LiveResourceObservation, String>>;

    fn clock_gaps_since<'a>(
        &'a self,
        since: Timestamp,
    ) -> ReapFuture<'a, Result<Vec<RecordedClockGap>, String>> {
        let _ = since;
        Box::pin(async { Ok(Vec::new()) })
    }

    fn execute_reap<'a>(
        &'a self,
        target: &'a ReapTarget,
        reaped_by: &'a str,
    ) -> ReapFuture<'a, Result<ReapAuditRecord, String>>;
}

/// Checks whether `owner_daemon` is still healthy/live at `now` within `liveness_grace`.
pub fn is_owner_daemon_live(
    federation: &Federation,
    owner_daemon: &str,
    now: Timestamp,
    liveness_grace: SignedDuration,
) -> bool {
    if federation
        .own_daemon_id()
        .is_some_and(|id| id.to_string() == owner_daemon)
    {
        return true;
    }
    match federation.links.link(owner_daemon) {
        Some(Link::Answered(answer)) => is_peer_live(
            answer.heartbeat_at.or(Some(answer.at)),
            true,
            now,
            liveness_grace,
        ),
        Some(Link::Failing { since, last, .. }) => {
            let last_seen = last
                .as_ref()
                .and_then(|a| a.heartbeat_at.or(Some(a.at)))
                .unwrap_or(since);
            now.duration_since(last_seen) <= liveness_grace
        }
        Some(Link::Unheard) => federation
            .links
            .peer(owner_daemon)
            .is_some_and(|peer| now.duration_since(peer.enrolled_at) <= liveness_grace),
        Some(Link::Revoked { .. }) | None => false,
    }
}

/// Cross-daemon expired-lease orphan reaper coordinated over [`Federation`].
#[derive(Debug, Clone)]
pub struct CrossDaemonReaper {
    federation: Arc<Federation>,
    config: ReapConfig,
}

impl CrossDaemonReaper {
    pub fn new(federation: Arc<Federation>) -> Self {
        Self::with_config(federation, ReapConfig::default())
    }

    pub fn with_config(federation: Arc<Federation>, config: ReapConfig) -> Self {
        Self { federation, config }
    }

    pub fn federation(&self) -> &Arc<Federation> {
        &self.federation
    }

    pub fn config(&self) -> &ReapConfig {
        &self.config
    }

    /// Scans the federation's [`DeltaCrdt`](crate::crdt::DeltaCrdt) and builds a deterministic [`ReapPlan`].
    pub fn plan(&self, now: Timestamp) -> ReapPlan {
        let snapshot = self.federation.crdt_snapshot();
        let mut plan = ReapPlan {
            scanned: snapshot.len(),
            targets: Vec::new(),
            skipped: Vec::new(),
        };
        let Some(self_id) = self.federation.own_daemon_id() else {
            return plan;
        };
        let candidates = self
            .federation
            .live_candidates(now, self.config.liveness_grace);
        for (key, state) in snapshot {
            match self.evaluate_entry(&key, &state, now, self_id, &candidates) {
                Ok(target) => plan.targets.push(target),
                Err(reason) => plan.skipped.push(SkippedResource { key, reason }),
            }
        }
        plan
    }

    fn evaluate_entry(
        &self,
        key: &RemoteResourceKey,
        state: &RemoteResourceState,
        now: Timestamp,
        self_id: sw_kernel::DaemonId,
        candidates: &[crate::hrw::PeerCandidate],
    ) -> Result<ReapTarget, ReapSkipReason> {
        if state.tombstoned {
            return Err(ReapSkipReason::AlreadyTombstoned);
        }
        if matches!(state.state.as_str(), "deleted" | "destroyed") {
            return Err(ReapSkipReason::AlreadyDeleted);
        }
        if meta_non_empty(&state.metadata, META_MANAGED) != Some("true") {
            return Err(ReapSkipReason::Unmanaged);
        }
        let lease_until = match meta_non_empty(&state.metadata, META_LEASE_UNTIL) {
            Some(raw) => parse_lease_until(raw).ok_or(ReapSkipReason::InvalidLeaseUntil)?,
            None => state.lease_until.ok_or(ReapSkipReason::MissingLeaseUntil)?,
        };
        if now <= lease_until {
            return Err(ReapSkipReason::LeaseNotExpired);
        }
        let owner_daemon = meta_non_empty(&state.metadata, META_OWNER_DAEMON)
            .or_else(|| {
                state
                    .owner_daemon
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .ok_or(ReapSkipReason::MissingOwnerDaemon)?
            .to_owned();
        if is_owner_daemon_live(
            &self.federation,
            &owner_daemon,
            now,
            self.config.liveness_grace,
        ) {
            return Err(ReapSkipReason::OwnerDaemonHealthy);
        }
        let account_scope = meta_non_empty(&state.metadata, META_ACCOUNT_SCOPE)
            .or_else(|| Some(key.account_scope.trim()).filter(|s| !s.is_empty()))
            .ok_or(ReapSkipReason::MissingAccountScope)?
            .to_owned();
        if elect_primary(&account_scope, candidates) != Some(self_id) {
            return Err(ReapSkipReason::NotPrimaryForScope);
        }
        let reap_action = ReapKind::resolve(state.reap_action.as_deref(), &state.metadata);
        if reap_action == ReapKind::Stop && state.state == "stopped" {
            return Err(ReapSkipReason::AlreadyStopped);
        }
        Ok(ReapTarget {
            key: key.clone(),
            owner_daemon,
            account_scope,
            lease_until,
            reap_action,
            provider_generation: state.provider_generation,
            metadata: state.metadata.clone(),
        })
    }

    async fn verify_with_clock_guard(
        &self,
        executor: &dyn ReapExecutor,
        target: &ReapTarget,
    ) -> Result<Result<(LiveResourceObservation, bool), ReapSkipReason>, String> {
        let mut reverified = false;
        for attempt in 0..2u8 {
            let obs = executor.verify_live(target).await?;
            let mut gaps = executor.clock_gaps_since(obs.verified_at).await?;
            if let Ok(daemon) = self.federation.daemon() {
                gaps.extend(
                    daemon
                        .clock_gaps_since(obs.verified_at)
                        .await
                        .map_err(|e| e.to_string())?,
                );
            }
            if gaps.is_empty() {
                return Ok(Ok((obs, reverified)));
            }
            if attempt == 0 {
                reverified = true;
            }
        }
        Ok(Err(ReapSkipReason::ClockGapDetected))
    }

    fn build_reaped_delta(
        &self,
        target: &ReapTarget,
        action: ReapKind,
        generation: u64,
        metadata: &BTreeMap<String, String>,
        reaped_by: &str,
        at: Timestamp,
    ) -> RemoteResourceDelta {
        let existing_hlc = self.federation.crdt_state(&target.key).map(|s| s.hlc);
        let hlc = self
            .federation
            .tick_hlc_after(at, existing_hlc.as_ref())
            .unwrap_or_else(|| Hlc::from_timestamp(at, reaped_by.to_owned()));
        let mut next_meta = metadata.clone();
        next_meta.insert(META_REAPED_BY.into(), reaped_by.to_owned());
        let (state_word, tombstoned) = match action {
            ReapKind::Delete => ("deleted".to_owned(), true),
            ReapKind::Stop => ("stopped".to_owned(), false),
        };
        RemoteResourceDelta {
            key: target.key.clone(),
            state: RemoteResourceState {
                state: state_word,
                tombstoned,
                provider_generation: generation,
                hlc,
                owner_daemon: Some(target.owner_daemon.clone()),
                lease_until: Some(target.lease_until),
                reap_action: Some(action.as_str().to_owned()),
                metadata: next_meta,
            },
        }
    }

    /// Plans, verifies live (`max_age=0`) with clock-jump guard, executes idempotent reaps,
    /// and merges tombstoned / stopped deltas into this daemon's [`DeltaCrdt`](crate::crdt::DeltaCrdt).
    pub async fn sweep(&self, executor: &dyn ReapExecutor, now: Timestamp) -> ReapSweepReport {
        let plan = self.plan(now);
        let mut report = ReapSweepReport {
            scanned: plan.scanned,
            reaped: Vec::new(),
            skipped: plan.skipped,
            failed: Vec::new(),
        };
        let Some(self_id) = self.federation.own_daemon_id() else {
            return report;
        };
        let self_id_str = self_id.to_string();

        for target in plan.targets {
            let (obs, reverified) = match self.verify_with_clock_guard(executor, &target).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(reason)) => {
                    report.skipped.push(SkippedResource {
                        key: target.key,
                        reason,
                    });
                    continue;
                }
                Err(error) => {
                    report.failed.push(FailedReap {
                        key: target.key,
                        error,
                    });
                    continue;
                }
            };
            let verify_now = now.max(obs.verified_at);
            let generation = obs.provider_generation.max(target.provider_generation);
            if !obs.exists {
                let delta = self.build_reaped_delta(
                    &target,
                    ReapKind::Delete,
                    generation,
                    &target.metadata,
                    &self_id_str,
                    verify_now,
                );
                self.federation.crdt_merge(&delta);
                let audit = ReapAuditRecord {
                    machine: format!("{}/{}", target.key.provider_kind, target.key.external_id),
                    provider_instance: target.key.provider_kind.clone(),
                    owner_daemon: target.owner_daemon.clone(),
                    lease_until: target.lease_until,
                    reap_action: target.reap_action,
                    account_scope: target.account_scope.clone(),
                    reaped_by: self_id_str.clone(),
                    changed: false,
                    already_absent: true,
                };
                report.reaped.push(ReapedEntry {
                    key: target.key,
                    audit,
                    delta,
                    reverified_after_clock_gap: reverified,
                });
                continue;
            }
            if meta_non_empty(&obs.metadata, META_MANAGED) != Some("true") {
                report.skipped.push(SkippedResource {
                    key: target.key,
                    reason: ReapSkipReason::Unmanaged,
                });
                continue;
            }
            let Some(live_lease) = obs
                .metadata
                .get(META_LEASE_UNTIL)
                .and_then(|v| parse_lease_until(v))
            else {
                report.skipped.push(SkippedResource {
                    key: target.key,
                    reason: ReapSkipReason::InvalidLeaseUntil,
                });
                continue;
            };
            if verify_now <= live_lease {
                report.skipped.push(SkippedResource {
                    key: target.key,
                    reason: ReapSkipReason::LeaseNotExpired,
                });
                continue;
            }
            let live_owner = meta_non_empty(&obs.metadata, META_OWNER_DAEMON)
                .unwrap_or(&target.owner_daemon)
                .to_owned();
            if is_owner_daemon_live(
                &self.federation,
                &live_owner,
                verify_now,
                self.config.liveness_grace,
            ) {
                report.skipped.push(SkippedResource {
                    key: target.key,
                    reason: ReapSkipReason::OwnerDaemonHealthy,
                });
                continue;
            }
            let candidates = self
                .federation
                .live_candidates(verify_now, self.config.liveness_grace);
            if elect_primary(&target.account_scope, &candidates) != Some(self_id) {
                report.skipped.push(SkippedResource {
                    key: target.key,
                    reason: ReapSkipReason::NotPrimaryForScope,
                });
                continue;
            }
            let action = ReapKind::resolve(Some(target.reap_action.as_str()), &obs.metadata);
            if action == ReapKind::Stop && obs.state == "stopped" {
                let delta = self.build_reaped_delta(
                    &target,
                    ReapKind::Stop,
                    generation,
                    &obs.metadata,
                    &self_id_str,
                    verify_now,
                );
                self.federation.crdt_merge(&delta);
                report.skipped.push(SkippedResource {
                    key: target.key,
                    reason: ReapSkipReason::AlreadyStopped,
                });
                continue;
            }
            let effective = ReapTarget {
                owner_daemon: live_owner,
                lease_until: live_lease,
                reap_action: action,
                provider_generation: generation,
                metadata: obs.metadata.clone(),
                ..target
            };
            match executor.execute_reap(&effective, &self_id_str).await {
                Ok(audit) => {
                    let delta = self.build_reaped_delta(
                        &effective,
                        action,
                        generation,
                        &obs.metadata,
                        &self_id_str,
                        verify_now,
                    );
                    self.federation.crdt_merge(&delta);
                    report.reaped.push(ReapedEntry {
                        key: effective.key,
                        audit,
                        delta,
                        reverified_after_clock_gap: reverified,
                    });
                }
                Err(error) => report.failed.push(FailedReap {
                    key: effective.key,
                    error,
                }),
            }
        }
        report
    }
}
