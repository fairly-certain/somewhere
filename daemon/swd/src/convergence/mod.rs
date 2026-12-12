//! Stage 7 fleet convergence (`host.upgrade.v1`, `bundle.sync.v1`, `fleet.converge.v1`):
//! progressive 5-wave rollout with `PeerBlobRelay` / `QuarantineStore` gating, `defer_offline`
//! wake-on-reconnect, full-jitter backoff over injectable `Clock`, and circuit-breaking
//! auto-rollback with verbatim `fleet.converge.halted` evidence & notification.

mod checks;
pub mod context;
pub mod deferred;
mod describe;
mod guard;
pub mod handlers;
pub mod live;
pub mod peer_release;
pub mod reconnect;
pub mod waves;

use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_core::{Composer, DaemonSlot};
use sw_kernel::{
    Clause, Code, EffectError, EffectFuture, NotificationRule, Predicate, Reason, Refetch,
    RuleSource, Side,
};

pub use self::context::StepContext;
pub use self::deferred::{ConvergenceState, DeferredTarget, Woke};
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
    /// A pinned digest or channel cannot be checked, or the target cannot be upgraded this
    /// way (a `local` channel, a remote owner's guest agent).
    pub const SW_CONVERGE_TARGET_UNSUPPORTED: Reason =
        Reason::new("SW_CONVERGE_TARGET_UNSUPPORTED");
    /// A peer answered a live upgrade without live evidence (a simulated executor).
    pub const SW_CONVERGE_PEER_NOT_LIVE: Reason = Reason::new("SW_CONVERGE_PEER_NOT_LIVE");
    /// The release's signed manifest names another channel than the one requested.
    pub const SW_HOST_UPGRADE_CHANNEL_MISMATCH: Reason =
        Reason::new("SW_HOST_UPGRADE_CHANNEL_MISMATCH");
    /// A quarantine or rollback record could not be written durably.
    pub const SW_CONVERGE_STATE_UNWRITTEN: Reason = Reason::new("SW_CONVERGE_STATE_UNWRITTEN");
    /// This host is the canary, but its release activates only after the run returns, so it
    /// gives no live health signal before the later waves would run.
    pub const SW_CONVERGE_LOCAL_CANARY_UNVERIFIED: Reason =
        Reason::new("SW_CONVERGE_LOCAL_CANARY_UNVERIFIED");
    /// The canary's step succeeded, but its release was not verified active within the
    /// settle wait, so the later waves are not released.
    pub const SW_CONVERGE_CANARY_UNVERIFIED: Reason = Reason::new("SW_CONVERGE_CANARY_UNVERIFIED");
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
///
/// Every step takes the [`StepContext`] of the Operation it runs in, so what it submits acts
/// for that Operation's caller, as its child, under deterministic keys.
pub trait ConvergenceExecutor: Send + Sync + std::fmt::Debug {
    fn is_enabled(&self) -> bool {
        true
    }

    /// `live` for an executor that changes real targets; `simulated` for one that only
    /// answers. `host.upgrade.v1` reports it, and a coordinator refuses a peer's success that
    /// is not `live`.
    fn executor_kind(&self) -> &'static str {
        "simulated"
    }

    fn upgrade_host<'a>(
        &'a self,
        ctx: &'a StepContext,
        host: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn upgrade_gateway<'a>(
        &'a self,
        ctx: &'a StepContext,
        gateway: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome>;

    /// Syncs `bundle`, here or on `target_host`. `trust`, when given, is the caller's
    /// required trust tier (`trusted` or `untrusted`), forwarded to the capability that
    /// applies it, which refuses a tier the host's configuration does not give the bundle.
    #[allow(clippy::too_many_arguments)]
    fn sync_bundle<'a>(
        &'a self,
        ctx: &'a StepContext,
        bundle: &'a str,
        version: Option<&'a str>,
        digest: Option<&'a str>,
        trust: Option<&'a str>,
        target_host: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn upgrade_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome>;

    fn rollback_target<'a>(
        &'a self,
        ctx: &'a StepContext,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>>;

    /// Runs once the run's steps all succeeded, before its Operation returns: the live
    /// executor schedules the detached activation of a local host it staged here, so `swd`
    /// never restarts itself inside the Operation. Answers what it scheduled.
    fn finish<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Value> {
        let _ = ctx;
        Box::pin(async { Value::Null })
    }

    /// The quarantine the `updates` View holds for `version`, when it holds one: a replay
    /// reads it beside the durable store, so a release quarantined elsewhere (a peer's fold,
    /// a person's `release.quarantine.v1`) is never replayed. Answers its reason, or an error
    /// when the View cannot be read, on which a replay fails closed.
    fn quarantined_in_view<'a>(
        &'a self,
        version: &'a str,
    ) -> EffectFuture<'a, Result<Option<String>, String>> {
        let _ = version;
        Box::pin(async { Ok(None) })
    }

    /// Runs when a deferred `target` of `ctx`'s run converged on reconnect: the live executor
    /// starts only that target's staged activation and leaves the rest of the run (its other
    /// activations and rollback records) alone. Answers what it scheduled.
    fn finish_target<'a>(
        &'a self,
        ctx: &'a StepContext,
        target: &'a str,
    ) -> EffectFuture<'a, Value> {
        let _ = (ctx, target);
        Box::pin(async { Value::Null })
    }

    /// Whether `host` is only staged in its step and activated after the run returns (this
    /// host, for the live executor): as a canary it proves nothing before later waves run.
    fn activates_after_run<'a>(&'a self, host: &'a str) -> EffectFuture<'a, bool> {
        let _ = host;
        Box::pin(async { false })
    }

    /// Verifies that canary `host`, whose step succeeded with `detail`, runs the release
    /// before later waves depend on it: the live executor accepts a receipt that says the
    /// release is active, else waits a bounded time for the peer to advertise it, and fails
    /// otherwise. A simulated executor has nothing more to check.
    fn verify_canary<'a>(
        &'a self,
        host: &'a str,
        detail: Value,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = host;
        Box::pin(async move { TargetOutcome::Succeeded { detail } })
    }

    /// Why the channel `ctx` follows cannot be converged (`local`, or a name `sw update`
    /// does not follow), checked before any wave starts; none when it can.
    fn refuse_channel(&self, ctx: &StepContext) -> Option<String> {
        let _ = ctx;
        None
    }

    /// The executor's clock, when it has one: a replay refuses a grant that ended by it.
    fn now(&self) -> Option<jiff::Timestamp> {
        None
    }

    /// Runs once as the daemon starts serving: the live executor cancels the recorded
    /// children of runs that are no longer running (aborted at their bound, or stopped by a
    /// crash) and reconciles its detached activations again. Answers what it did.
    fn recover(&self) -> EffectFuture<'_, Value> {
        Box::pin(async { Value::Null })
    }

    /// Whether detached local activations are still in flight waiting for updater exit.
    fn has_in_flight_activations(&self) -> bool {
        false
    }

    /// Re-checks in-flight detached activations against the current release and updater log.
    fn reconcile_activations_now(&self) -> Value {
        Value::Null
    }

    /// Attaches the live federation handle so canary verification queries peer `/hello`.
    fn attach_federation(&self, federation: Arc<sw_federation::Federation>) {
        let _ = federation;
    }

    /// Runs when a wave halts or a step times out: the live executor cancels the children of
    /// `ctx`'s Operation still running, and drops a local activation it staged for the run.
    /// Answers what it cancelled.
    fn halt<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Value> {
        let _ = ctx;
        Box::pin(async { Value::Null })
    }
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
        _ctx: &'a StepContext,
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
        _ctx: &'a StepContext,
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
        _ctx: &'a StepContext,
        bundle: &'a str,
        version: Option<&'a str>,
        digest: Option<&'a str>,
        trust: Option<&'a str>,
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
                    "trust": trust,
                    "target_host": target_host,
                    "dry_run": dry_run,
                }),
            }
        })
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        _ctx: &'a StepContext,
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
        _ctx: &'a StepContext,
        _wave: &'a str,
        _target: &'a str,
        _target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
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
