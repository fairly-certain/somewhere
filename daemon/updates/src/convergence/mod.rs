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
pub mod reason;
pub mod reconnect;
pub mod sleeping_sweep;
pub mod waves;
mod waves_sandboxes;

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
use crate::UpdatesError;
use crate::updates::{ClientPresenceStore, QuarantineStore};

/// Local `Verb` trait keeping each capability's `const NAME` inside `impl Verb for <Ty>`.
pub(crate) trait Verb {
    const NAME: &'static str;
}

pub const HALTED_RULE: &str = "fleet.converge.halted";
pub const CONVERGE_EVIDENCE_KIND: &str = "fleet.converge.halted";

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

    /// Reads the power state and optional `guest_control` protocol version of `sandbox`.
    fn sandbox_state<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, sleeping_sweep::SandboxState> {
        let _ = (ctx, sandbox);
        Box::pin(async { sleeping_sweep::SandboxState::default() })
    }

    /// Discovers eligible VM sandboxes in `ctx.context` when `fleet.converge.v1` omits
    /// `sandboxes`. Returns `Err(why)` when the `machines` View cannot be read (fail closed).
    fn discover_sandboxes<'a>(
        &'a self,
        ctx: &'a StepContext,
    ) -> EffectFuture<'a, Result<Vec<String>, String>> {
        let _ = ctx;
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Returns the owning peer daemon ID of `sandbox`, or `None` when owned locally.
    fn sandbox_owner<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, Option<String>> {
        let _ = (ctx, sandbox);
        Box::pin(async { None })
    }

    /// Reads sleeping-sweep metadata (`security_mandatory`, `protocols.guest_control.min`)
    /// from the staged target release manifest; fails closed on missing/unverified manifests.
    fn release_sweep_meta<'a>(
        &'a self,
        ctx: &'a StepContext,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, Result<sleeping_sweep::ReleaseSweepMeta, String>> {
        let _ = (ctx, target_version, manifest_digest);
        Box::pin(async { Ok(sleeping_sweep::ReleaseSweepMeta::default()) })
    }

    /// Wakes a sleeping sandbox (`machine.start.v1`) during a sleeping VM sweep.
    fn wake_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = ctx;
        let name = sandbox.to_owned();
        Box::pin(async move {
            TargetOutcome::Succeeded {
                detail: json!({"machine": name, "state": "running", "changed": true}),
            }
        })
    }

    /// Wakes a sleeping sandbox, returning structured `changed` ownership and exact identity.
    fn wake_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, sleeping_sweep::WakeResult> {
        Box::pin(async move {
            sleeping_sweep::wake_result_from_outcome(self.wake_sandbox(ctx, sandbox).await, None)
        })
    }

    /// Upgrades a sandbox using the exact identity and wake receipt captured at wake time.
    fn upgrade_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a sleeping_sweep::ResolvedSandbox>,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        wake_detail: Option<&'a Value>,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = (resolved, wake_detail);
        self.upgrade_sandbox(ctx, sandbox, target_version, manifest_digest)
    }

    /// Puts a woken sandbox back to sleep (`machine.stop.v1`) after a sleeping VM sweep step.
    fn sleep_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = ctx;
        let name = sandbox.to_owned();
        Box::pin(async move {
            TargetOutcome::Succeeded {
                detail: json!({"machine": name, "state": "stopped"}),
            }
        })
    }

    /// Sleeps a woken sandbox using the exact identity captured at wake time.
    fn sleep_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a sleeping_sweep::ResolvedSandbox>,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = resolved;
        self.sleep_sandbox(ctx, sandbox)
    }

    /// Reconciles persisted wake obligations for `run_id` outside any cancelled parent future.
    fn reconcile_wake_obligations<'a>(&'a self, run_id: &'a str) -> EffectFuture<'a, Value> {
        let _ = run_id;
        Box::pin(async { Value::Null })
    }

    /// Returns the pressure gate checked before waking each sleeping VM.
    fn pressure_gate(&self) -> Arc<dyn sleeping_sweep::PressureGate> {
        Arc::new(sleeping_sweep::AllowAllPressureGate)
    }

    /// Returns a pressure gate incorporating per-peer telemetry for `ctx.context`.
    fn pressure_gate_for<'a>(
        &'a self,
        ctx: &'a StepContext,
    ) -> EffectFuture<'a, Arc<dyn sleeping_sweep::PressureGate>> {
        let _ = ctx;
        let gate = self.pressure_gate();
        Box::pin(async move { gate })
    }

    /// Optionally attaches a custom pressure gate (used by live wiring and tests).
    fn attach_pressure_gate(&self, gate: Arc<dyn sleeping_sweep::PressureGate>) {
        let _ = gate;
    }

    fn rollback_target<'a>(
        &'a self,
        ctx: &'a StepContext,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>>;

    /// Like [`Self::rollback_target`], carrying the candidate `manifest_digest` for quarantine.
    fn rollback_target_with_digest<'a>(
        &'a self,
        ctx: &'a StepContext,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, Result<(), String>> {
        let _ = manifest_digest;
        self.rollback_target(ctx, wave, target, target_version)
    }

    /// Runs once the run's steps all succeeded, before its Operation returns: the live
    /// executor schedules the detached activation of a local host it staged here, so `swd`
    /// never restarts itself inside the Operation. Answers what it scheduled.
    fn finish<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Value> {
        let _ = ctx;
        Box::pin(async { Value::Null })
    }

    /// Reads the `updates` View for a quarantine matching `version` or `manifest_digest`.
    fn quarantined_in_view<'a>(
        &'a self,
        version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, Result<Option<String>, String>> {
        let _ = (version, manifest_digest);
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

    /// Default Wave 0 canary soak window when `fleet.converge.v1` omits `canary_soak_secs`.
    fn default_canary_soak(&self) -> SignedDuration {
        SignedDuration::ZERO
    }

    fn verify_canary<'a>(
        &'a self,
        host: &'a str,
        detail: Value,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = host;
        Box::pin(async move { TargetOutcome::Succeeded { detail } })
    }

    /// Verifies canary `host` is running the release and stays healthy for `soak`.
    fn verify_canary_with_soak<'a>(
        &'a self,
        host: &'a str,
        detail: Value,
        soak: SignedDuration,
    ) -> EffectFuture<'a, TargetOutcome> {
        let _ = soak;
        self.verify_canary(host, detail)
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

    fn wake_sandbox<'a>(
        &'a self,
        _ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            if !self.experimental_enabled {
                return Self::disabled_outcome(handlers::FleetConverge::NAME);
            }
            TargetOutcome::Succeeded {
                detail: json!({"machine": sandbox, "state": "running", "changed": true}),
            }
        })
    }

    fn sleep_sandbox<'a>(
        &'a self,
        _ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            if !self.experimental_enabled {
                return Self::disabled_outcome(handlers::FleetConverge::NAME);
            }
            TargetOutcome::Succeeded {
                detail: json!({"machine": sandbox, "state": "stopped"}),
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

pub(crate) fn host_upgrade_name() -> Result<sw_kernel::CapabilityName, UpdatesError> {
    sw_kernel::CapabilityName::new(handlers::HostUpgrade::NAME)
        .map_err(|e| UpdatesError::Failed(format!("host.upgrade.v1: {e}")))
}

pub(crate) fn bundle_sync_name() -> Result<sw_kernel::CapabilityName, UpdatesError> {
    sw_kernel::CapabilityName::new(handlers::BundleSync::NAME)
        .map_err(|e| UpdatesError::Failed(format!("bundle.sync.v1: {e}")))
}

pub(crate) fn fleet_converge_name() -> Result<sw_kernel::CapabilityName, UpdatesError> {
    sw_kernel::CapabilityName::new(handlers::FleetConverge::NAME)
        .map_err(|e| UpdatesError::Failed(format!("fleet.converge.v1: {e}")))
}

/// Registers Stage 7 convergence capabilities and the `fleet.converge.halted` rule.
pub fn register(
    composer: &mut Composer,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    local_host: String,
) -> Result<(), UpdatesError> {
    register_with(
        composer,
        quarantines,
        clients,
        clock,
        Arc::new(DefaultConvergenceExecutor::default()),
        Arc::new(ConvergenceState::new()),
        local_host,
    )
}

/// Registers Stage 7 convergence capabilities with an injected executor and state.
#[allow(clippy::too_many_arguments)]
pub fn register_with(
    composer: &mut Composer,
    quarantines: Arc<QuarantineStore>,
    clients: Arc<ClientPresenceStore>,
    clock: Arc<dyn Clock>,
    executor: Arc<dyn ConvergenceExecutor>,
    state: Arc<ConvergenceState>,
    local_host: String,
) -> Result<(), UpdatesError> {
    let daemon: DaemonSlot = composer.daemon();
    handlers::register_all(
        composer,
        daemon,
        quarantines,
        clients,
        clock,
        executor,
        state,
        local_host,
    )?;
    composer.notify(halted_notification_rule());
    Ok(())
}
