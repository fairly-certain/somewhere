//! Stage 7 fleet convergence (`host.upgrade.v1`, `bundle.sync.v1`, `fleet.converge.v1`):
//! progressive 5-wave rollout with `PeerBlobRelay` / `QuarantineStore` gating, `defer_offline`
//! wake-on-reconnect, full-jitter backoff over injectable `Clock`, and circuit-breaking
//! auto-rollback with verbatim `fleet.converge.halted` evidence & notification.

pub mod handlers;
pub mod live;
pub mod waves;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_core::{Composer, DaemonSlot};
use sw_kernel::{
    Clause, Code, EffectError, EffectFuture, NotificationRule, Predicate, Reason, Refetch,
    RuleSource, Side,
};

use crate::SwdError;
use crate::updates::{ClientPresenceStore, QuarantineStore};

/// Local `Verb` trait keeping each capability's `const NAME` inside `impl Verb for <Ty>`.
pub(crate) trait Verb {
    const NAME: &'static str;
}

pub const HALTED_RULE: &str = "fleet.converge.halted";
pub const CONVERGE_EVIDENCE_KIND: &str = "fleet.converge.halted";

pub mod reason {
    use sw_kernel::Reason;

    pub const SW_RELEASE_QUARANTINED: Reason = Reason::new("SW_RELEASE_QUARANTINED");
    pub const SW_CONVERGE_HALTED: Reason = Reason::new("SW_CONVERGE_HALTED");
    pub const SW_CONVERGE_ARGUMENTS: Reason = Reason::new("SW_CONVERGE_ARGUMENTS");
    pub const SW_CONVERGE_DISABLED: Reason = Reason::new("SW_CONVERGE_DISABLED");
    pub const SW_HOST_UPGRADE_FAILED: Reason = Reason::new("SW_HOST_UPGRADE_FAILED");
    pub const SW_BUNDLE_SYNC_FAILED: Reason = Reason::new("SW_BUNDLE_SYNC_FAILED");
    /// A target is neither this host nor an enrolled peer.
    pub const SW_CONVERGE_TARGET_UNKNOWN: Reason = Reason::new("SW_CONVERGE_TARGET_UNKNOWN");
    /// No capability on this daemon can converge the target.
    pub const SW_CONVERGE_UNSUPPORTED: Reason = Reason::new("SW_CONVERGE_UNSUPPORTED");
    /// The release's signed manifest or guest agent is not staged on this host.
    pub const SW_CONVERGE_RELEASE_MISSING: Reason = Reason::new("SW_CONVERGE_RELEASE_MISSING");
    /// A dispatched step waits on a person's decision.
    pub const SW_CONVERGE_APPROVAL_REQUIRED: Reason = Reason::new("SW_CONVERGE_APPROVAL_REQUIRED");
    /// A dispatched step did not settle within the executor's bound.
    pub const SW_CONVERGE_DISPATCH_TIMEOUT: Reason = Reason::new("SW_CONVERGE_DISPATCH_TIMEOUT");
    /// A target cannot roll back by itself; its release stays quarantined.
    pub const SW_CONVERGE_ROLLBACK_UNSUPPORTED: Reason =
        Reason::new("SW_CONVERGE_ROLLBACK_UNSUPPORTED");
    /// The staged or applied release's manifest digest is not the pinned one.
    pub const SW_HOST_UPGRADE_DIGEST_MISMATCH: Reason =
        Reason::new("SW_HOST_UPGRADE_DIGEST_MISMATCH");
    /// The host updater staged the release and deferred applying it.
    pub const SW_HOST_UPGRADE_DEFERRED: Reason = Reason::new("SW_HOST_UPGRADE_DEFERRED");
}

/// Result of dispatching one convergence target step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetOutcome {
    Succeeded { detail: Value },
    DeferredOffline { reason: String },
    RetryableError { reason: Reason, message: String },
    Failed { reason: Reason, message: String },
}

/// Pluggable execution backend for Stage 7 convergence waves (real daemon or test harness).
pub trait ConvergenceExecutor: Send + Sync + std::fmt::Debug {
    fn is_enabled(&self) -> bool {
        true
    }

    fn upgrade_host<'a>(
        &'a self,
        host: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn upgrade_gateway<'a>(
        &'a self,
        gateway: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn sync_bundle<'a>(
        &'a self,
        bundle: &'a str,
        version: Option<&'a str>,
        digest: Option<&'a str>,
        target_host: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn upgrade_sandbox<'a>(
        &'a self,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn rollback_target<'a>(
        &'a self,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>>;
}

/// Default local/in-process executor wired when no custom harness executor is injected.
/// Fails closed unless `updates.experimental_convergence` is explicitly enabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultConvergenceExecutor {
    pub experimental_enabled: bool,
}

impl DefaultConvergenceExecutor {
    fn disabled_outcome(action: &str) -> TargetOutcome {
        TargetOutcome::Failed {
            reason: reason::SW_CONVERGE_DISABLED,
            message: format!(
                "{action} is disabled: no live convergence executor is configured and updates.experimental_convergence is false"
            ),
        }
    }
}

impl ConvergenceExecutor for DefaultConvergenceExecutor {
    fn is_enabled(&self) -> bool {
        self.experimental_enabled
    }

    fn upgrade_host<'a>(
        &'a self,
        host: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            if !self.experimental_enabled {
                return Self::disabled_outcome(handlers::HostUpgrade::NAME);
            }
            TargetOutcome::Succeeded {
                detail: json!({
                    "host": host,
                    "target_version": target_version,
                    "manifest_digest": manifest_digest,
                    "dry_run": dry_run,
                }),
            }
        })
    }

    fn upgrade_gateway<'a>(
        &'a self,
        gateway: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            if !self.experimental_enabled {
                return Self::disabled_outcome(handlers::FleetConverge::NAME);
            }
            TargetOutcome::Succeeded {
                detail: json!({
                    "gateway": gateway,
                    "target_version": target_version,
                    "manifest_digest": manifest_digest,
                }),
            }
        })
    }

    fn sync_bundle<'a>(
        &'a self,
        bundle: &'a str,
        version: Option<&'a str>,
        digest: Option<&'a str>,
        target_host: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            if !self.experimental_enabled {
                return Self::disabled_outcome(handlers::BundleSync::NAME);
            }
            TargetOutcome::Succeeded {
                detail: json!({
                    "bundle": bundle,
                    "version": version,
                    "digest": digest,
                    "target_host": target_host,
                    "dry_run": dry_run,
                }),
            }
        })
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            if !self.experimental_enabled {
                return Self::disabled_outcome(handlers::FleetConverge::NAME);
            }
            TargetOutcome::Succeeded {
                detail: json!({
                    "sandbox": sandbox,
                    "target_version": target_version,
                    "manifest_digest": manifest_digest,
                }),
            }
        })
    }

    fn rollback_target<'a>(
        &'a self,
        _wave: &'a str,
        _target: &'a str,
        _target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
}

/// Offline target deferred with `wake_on_reconnect` for automatic convergence on reconnect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredTarget {
    pub key: String,
    pub wave: String,
    pub target: String,
    pub target_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub wake_on_reconnect: bool,
    pub reason: String,
    pub deferred_at: Timestamp,
}

/// Shared convergence state: deferred offline targets and `fleet.converge.halted` evidence.
#[derive(Debug, Default)]
pub struct ConvergenceState {
    deferred: Mutex<BTreeMap<String, DeferredTarget>>,
    halted_evidence: Mutex<Vec<Value>>,
    evidence_path: Mutex<Option<PathBuf>>,
}

impl ConvergenceState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_evidence_path(path: impl AsRef<Path>) -> Self {
        Self {
            deferred: Mutex::default(),
            halted_evidence: Mutex::default(),
            evidence_path: Mutex::new(Some(path.as_ref().to_path_buf())),
        }
    }

    pub fn set_evidence_path(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.evidence_path.lock() {
            *guard = path;
        }
    }

    pub fn defer(&self, item: DeferredTarget) {
        self.deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(item.key.clone(), item);
    }

    pub fn deferred_list(&self) -> Vec<DeferredTarget> {
        self.deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    pub fn halted_evidence(&self) -> Vec<Value> {
        self.halted_evidence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn record_halted(&self, record: Value) {
        self.halted_evidence
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        let path = self
            .evidence_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(path) = path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(line) = serde_json::to_string(&record) {
                let mut buf = std::fs::read(&path).unwrap_or_default();
                if !buf.is_empty() && !buf.ends_with(b"\n") {
                    buf.push(b'\n');
                }
                buf.extend_from_slice(line.as_bytes());
                buf.push(b'\n');
                let _ = sw_store::durable::replace(&path, &buf);
            }
        }
    }

    /// Replays deferred `wake_on_reconnect` targets matching `target_name` once it reconnects.
    pub async fn wake_reconnected(
        &self,
        executor: &dyn ConvergenceExecutor,
        target_name: &str,
    ) -> Vec<(String, bool)> {
        let matching: Vec<DeferredTarget> = {
            let guard = self.deferred.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .values()
                .filter(|d| d.wake_on_reconnect && d.target == target_name)
                .cloned()
                .collect()
        };
        let mut results = Vec::new();
        for item in matching {
            let outcome = match item.wave.as_str() {
                "canary" | "hosts_bundles" => {
                    executor
                        .upgrade_host(
                            &item.target,
                            &item.target_version,
                            item.manifest_digest.as_deref(),
                            false,
                        )
                        .await
                }
                "gateways" => {
                    executor
                        .upgrade_gateway(
                            &item.target,
                            &item.target_version,
                            item.manifest_digest.as_deref(),
                        )
                        .await
                }
                "sandboxes" => {
                    executor
                        .upgrade_sandbox(
                            &item.target,
                            &item.target_version,
                            item.manifest_digest.as_deref(),
                        )
                        .await
                }
                _ => continue,
            };
            let ok = matches!(outcome, TargetOutcome::Succeeded { .. });
            if ok {
                self.deferred
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&item.key);
            }
            results.push((item.key, ok));
        }
        results
    }
}

/// Notification rule triggered when `fleet.converge.v1` trips a wave circuit breaker.
pub fn halted_notification_rule() -> NotificationRule {
    let converge_name = handlers::FleetConverge::NAME;
    NotificationRule {
        id: HALTED_RULE.into(),
        source: RuleSource::Operations,
        key: "fleet-converge-halted:{id}".into(),
        rows: String::new(),
        alert_when: Predicate(vec![
            Clause::Exists(Side::Previous),
            Clause::is_in(Side::Current, "capability", &[converge_name]),
            Clause::is_in(Side::Current, "state", &["failed"]),
        ]),
        keep: vec!["capability".into(), "error".into()],
        show: vec!["summary".into(), "error".into()],
        refetch: Some(Refetch {
            view: crate::updates::VIEW.into(),
            arguments: Map::new(),
        }),
        message: Some(Arc::new(|f: &Map<String, Value>| {
            f.get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .or_else(|| f.get("summary").and_then(Value::as_str))
                .unwrap_or("Fleet convergence halted by wave circuit breaker.")
                .to_owned()
        })),
        retain: Some(SignedDuration::from_hours(24)),
    }
}

pub(crate) fn failed_err(reason: Reason, message: impl Into<String>) -> EffectError {
    EffectError::new(Code::Failed, reason, message)
}

pub(crate) fn host_upgrade_name() -> Result<sw_kernel::CapabilityName, SwdError> {
    sw_kernel::CapabilityName::new(handlers::HostUpgrade::NAME)
        .map_err(|e| SwdError::Failed(format!("host.upgrade.v1: {e}")))
}

pub(crate) fn bundle_sync_name() -> Result<sw_kernel::CapabilityName, SwdError> {
    sw_kernel::CapabilityName::new(handlers::BundleSync::NAME)
        .map_err(|e| SwdError::Failed(format!("bundle.sync.v1: {e}")))
}

pub(crate) fn fleet_converge_name() -> Result<sw_kernel::CapabilityName, SwdError> {
    sw_kernel::CapabilityName::new(handlers::FleetConverge::NAME)
        .map_err(|e| SwdError::Failed(format!("fleet.converge.v1: {e}")))
}

/// Registers Stage 7 convergence capabilities and the `fleet.converge.halted` rule.
pub fn register(
    composer: &mut Composer,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
) -> Result<(), SwdError> {
    register_with(
        composer,
        quarantines,
        clients,
        clock,
        Arc::new(DefaultConvergenceExecutor::default()),
        Arc::new(ConvergenceState::new()),
    )
}

/// Registers Stage 7 convergence capabilities with an injected executor and state.
pub fn register_with(
    composer: &mut Composer,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
) -> Result<(), SwdError> {
    let daemon: DaemonSlot = composer.daemon();
    handlers::register_all(
        composer,
        daemon,
        quarantines,
        clients,
        clock,
        executor,
        state,
    )?;
    composer.notify(halted_notification_rule());
    Ok(())
}
