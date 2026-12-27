//! The live Stage 7 convergence executor (Phase 1B): routes each wave's target to the
//! capability that really changes it, instead of the simulated [`super::DefaultConvergenceExecutor`].
//!
//! Every step acts for its caller ([`StepContext`]): what it submits is a child of the
//! Operation it runs in, under that Operation's principal, delegation and Context, with a
//! deterministic key, so the federation proxy carries it and a retry reconciles with the
//! Operation already submitted.
//!
//! - **Hosts** (`upgrade_host`, Wave 0 and Wave 2): this host stages the release with
//!   `sw update --stage-only --expect-manifest-digest`, checks the staged manifest bytes, and
//!   checkpoints its activation, which [`activation`] runs detached once the run returns:
//!   `swd` never restarts itself inside a step. An enrolled peer is sent `host.upgrade.v1`
//!   through the federation proxy, and its answer counts only with live evidence.
//! - **Gateways** (`upgrade_gateway`, Wave 1): `vpn.gateway.upgrade.v1` when a pack supplies it
//!   (here, or carried to the peer that runs the gateway); otherwise the gateway's host release
//!   is upgraded as a host is.
//! - **Bundles** (`sync_bundle`, Wave 2) and **sandboxes** (`upgrade_sandbox`, Wave 3): see
//!   [`targets`].
//! - **Rollback**, **finish** and **halt**: see [`lifecycle`] and [`journal`].
//!
//! Outcomes map to [`TargetOutcome`]: an owner the proxy cannot reach is `DeferredOffline`, so
//! `defer_offline` and `wake_on_reconnect` work; a busy daemon, timeout or transport failure is
//! `RetryableError`; anything else is `Failed` with the child's own reason.
//!
//! Nothing here ever runs `sudo`: a release whose root-owned helper changed succeeds with
//! `pending_privileged` detail naming the command a person runs.

pub mod activation;
mod canary_soak;
mod children;
pub mod dispatch;
mod host;
pub mod journal;
mod lifecycle;
mod peer_pressure;
mod ports;
mod reconcile;
pub mod releases;
mod sandbox_discovery;
mod sandbox_wake;
mod targets;
pub mod updater;
pub mod wake_obligations;
mod wire;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::EffectFuture;

use self::activation::Activations;
pub use self::activation::{PendingActivation, ProcessActivationLauncher};
pub use self::canary_soak::DEFAULT_CANARY_SOAK;
pub use self::dispatch::DaemonDispatch;
use self::journal::RollbackJournal;
use self::ports::outcome_of;
pub use self::ports::{
    ActivationLauncher, Dispatched, FleetDispatch, HostUpdateOutcome, HostUpdateRequest,
    HostUpdater, PeerHealth, ReleaseLocator, Route,
};
pub use self::releases::StagedReleaseLocator;
pub use self::updater::{ProcessHostUpdater, ReleaseArtifacts};
use self::wake_obligations::{WakeObligations, WakeOperationLookup};
use super::sleeping_sweep::{
    DEFAULT_MIN_AVAILABLE_MIB, HostPressureGate, PressureGate, ReleaseSweepMeta, ResolvedSandbox,
    SandboxState, WakeResult,
};
use super::{ConvergenceExecutor, StepContext, TargetOutcome, reason};
use crate::updates::QuarantineStore;

struct GatewayUpgrade;
impl super::Verb for GatewayUpgrade {
    const NAME: &'static str = "vpn.gateway.upgrade.v1";
}

/// The capability a pack may register to upgrade a VPN gateway in place. The built-in one was
/// retired in Phase 3; without it a gateway converges through its host's release.
pub const GATEWAY_UPGRADE: &str = <GatewayUpgrade as super::Verb>::NAME;

/// Settings the composition root reads from `config.toml`.
#[derive(Debug, Clone)]
pub struct LiveSettings {
    /// Names that mean this host: `local`, its short host name and `fleet.local_name`.
    pub local_names: Vec<String>,
    /// The channel a step follows when none is requested.
    pub channel: Option<String>,
    /// Whether a local host's activation also applies the release's `swd` (`--apply-daemon`).
    pub apply_daemon: bool,
}

impl LiveSettings {
    fn is_local(&self, target: &str) -> bool {
        let target = target.trim();
        self.local_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(target))
    }
}

/// The ports and state a [`LiveConvergenceExecutor`] is built from.
#[derive(Debug)]
pub struct LivePorts {
    pub dispatch: Arc<dyn FleetDispatch>,
    pub updater: Arc<dyn HostUpdater>,
    pub releases: Arc<dyn ReleaseLocator>,
    pub quarantines: Arc<QuarantineStore>,
    pub clock: Arc<dyn Clock>,
    pub activation: Arc<dyn ActivationLauncher>,
    /// The `sw` the detached activation runs.
    pub program: PathBuf,
    /// Where checkpoints and rollback records are kept; none keeps them in memory (tests).
    pub state_dir: Option<PathBuf>,
}

/// The live [`ConvergenceExecutor`].
pub struct LiveConvergenceExecutor {
    settings: LiveSettings,
    dispatch: Arc<dyn FleetDispatch>,
    updater: Arc<dyn HostUpdater>,
    releases: Arc<dyn ReleaseLocator>,
    quarantines: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
    activation: Arc<dyn ActivationLauncher>,
    program: PathBuf,
    activations: Activations,
    journal: RollbackJournal,
    wake_obligations: WakeObligations,
    wake_lookup: std::sync::Mutex<Option<Arc<dyn WakeOperationLookup>>>,
    pressure_gate: std::sync::Mutex<Option<Arc<dyn PressureGate>>>,
}

impl fmt::Debug for LiveConvergenceExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveConvergenceExecutor")
            .field("settings", &self.settings)
            .field("dispatch", &self.dispatch)
            .field("updater", &self.updater)
            .finish_non_exhaustive()
    }
}

impl LiveConvergenceExecutor {
    /// The executor, reloading the checkpoints and rollback records a previous start kept
    /// under `ports.state_dir`, and reconciling the activations it launched
    /// ([`Self::reconcile_activations`]).
    pub fn new(settings: LiveSettings, ports: LivePorts) -> Result<Self, String> {
        let (activations, journal, wake_obligations) = match &ports.state_dir {
            Some(dir) => (
                Activations::durable(dir)?,
                RollbackJournal::durable(dir)?,
                WakeObligations::durable(dir)?,
            ),
            None => (
                Activations::default(),
                RollbackJournal::default(),
                WakeObligations::default(),
            ),
        };
        let executor = Self {
            settings,
            dispatch: ports.dispatch,
            updater: ports.updater,
            releases: ports.releases,
            quarantines: ports.quarantines,
            clock: ports.clock,
            activation: ports.activation,
            program: ports.program,
            activations,
            journal,
            wake_obligations,
            wake_lookup: std::sync::Mutex::new(None),
            pressure_gate: std::sync::Mutex::new(None),
        };
        let pending_wakes = executor.wake_obligations.list(None).len();
        if pending_wakes > 0 {
            tracing::warn!(
                pending_wakes,
                "fleet.converge: persisted wake obligations await recover() reconciliation"
            );
        }
        let reconciled = executor.reconcile_activations();
        if reconciled.as_array().is_some_and(|r| !r.is_empty()) {
            tracing::info!(%reconciled, "fleet.converge: reconciled detached activations at start");
        }
        Ok(executor)
    }

    /// Attaches an optional lookup port for reconciling ambiguous mid-start wake obligations.
    pub fn attach_wake_lookup(&self, lookup: Arc<dyn WakeOperationLookup>) {
        *self
            .wake_lookup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(lookup);
    }

    /// The checkpoint of `target`'s staged release in `run`, when it staged one.
    pub fn pending_activation(&self, run: &str, target: &str) -> Option<PendingActivation> {
        self.activations.get(run, target)
    }

    /// Persisted wake obligations currently held for `run_filter` (all runs when `None`).
    pub fn wake_obligations_list(
        &self,
        run_filter: Option<&str>,
    ) -> Vec<wake_obligations::WakeObligation> {
        self.wake_obligations.list(run_filter)
    }

    async fn route(&self, target: &str) -> Option<Route> {
        if self.settings.is_local(target) {
            return Some(Route::Local);
        }
        self.dispatch.resolve(target).await
    }

    fn unknown_target(kind: &str, target: &str) -> TargetOutcome {
        TargetOutcome::Failed {
            reason: reason::SW_CONVERGE_TARGET_UNKNOWN,
            message: format!(
                "{kind} {target} is neither this host nor an enrolled peer; read sw://views/peers"
            ),
        }
    }

    /// Sends `capability` along `route` as `ctx`'s caller under its deterministic key.
    async fn carry(
        &self,
        ctx: &StepContext,
        route: &Route,
        capability: &str,
        arguments: Value,
        target: &str,
        version: &str,
    ) -> TargetOutcome {
        let verb = capability.split('.').next().unwrap_or("step");
        let key = ctx.key(verb, target, version);
        let dispatched = self
            .dispatch
            .dispatch(ctx, route, capability, arguments, key)
            .await;
        outcome_of(route, capability, target, dispatched)
    }

    async fn upgrade_gateway_step(
        &self,
        ctx: &StepContext,
        gateway: &str,
        version: &str,
        pinned: Option<&str>,
    ) -> TargetOutcome {
        let route = self.route(gateway).await;
        if self.dispatch.has_capability(GATEWAY_UPGRADE) {
            let mut args = Map::new();
            args.insert("gateway".into(), json!(gateway));
            args.insert("target_version".into(), json!(version));
            if let Some(d) = pinned {
                args.insert("manifest_digest".into(), json!(d));
            }
            let route = route.unwrap_or(Route::Local);
            return self
                .carry(
                    ctx,
                    &route,
                    GATEWAY_UPGRADE,
                    Value::Object(args),
                    gateway,
                    version,
                )
                .await;
        }
        match route {
            Some(Route::Local) => {
                self.upgrade_local_host(ctx, gateway, version, pinned, false)
                    .await
            }
            Some(route) => {
                self.upgrade_peer_host(ctx, &route, gateway, version, pinned, false)
                    .await
            }
            None => TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_UNSUPPORTED,
                message: format!(
                    "gateway {gateway} is neither this host nor an enrolled peer, and no pack registers {GATEWAY_UPGRADE}"
                ),
            },
        }
    }
}

/// The directory a daemon under `home` keeps its convergence state in.
pub fn state_dir(home: &Path) -> PathBuf {
    home.join(".local")
        .join("state")
        .join("somewhere")
        .join("convergence")
}

impl ConvergenceExecutor for LiveConvergenceExecutor {
    fn executor_kind(&self) -> &'static str {
        "live"
    }

    fn upgrade_host<'a>(
        &'a self,
        ctx: &'a StepContext,
        host: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            match self.route(host).await {
                Some(Route::Local) => {
                    self.upgrade_local_host(ctx, host, target_version, manifest_digest, dry_run)
                        .await
                }
                Some(route) => {
                    self.upgrade_peer_host(
                        ctx,
                        &route,
                        host,
                        target_version,
                        manifest_digest,
                        dry_run,
                    )
                    .await
                }
                None => Self::unknown_target("host", host),
            }
        })
    }

    fn upgrade_gateway<'a>(
        &'a self,
        ctx: &'a StepContext,
        gateway: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.upgrade_gateway_step(ctx, gateway, target_version, manifest_digest))
    }

    fn sync_bundle<'a>(
        &'a self,
        ctx: &'a StepContext,
        bundle: &'a str,
        version: Option<&'a str>,
        digest: Option<&'a str>,
        trust: Option<&'a str>,
        target_host: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.sync_bundle_step(
            ctx,
            targets::BundleStep {
                bundle,
                version,
                digest,
                trust,
                target_host,
                dry_run,
            },
        ))
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.upgrade_sandbox_step(ctx, sandbox, target_version, manifest_digest))
    }

    fn upgrade_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a ResolvedSandbox>,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        wake_detail: Option<&'a Value>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.upgrade_sandbox_resolved_step(
            ctx,
            sandbox,
            resolved,
            target_version,
            manifest_digest,
            wake_detail,
        ))
    }

    fn discover_sandboxes<'a>(
        &'a self,
        ctx: &'a StepContext,
    ) -> EffectFuture<'a, Result<Vec<String>, String>> {
        Box::pin(self.discover_sandboxes_step(ctx))
    }

    fn sandbox_owner<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, Option<String>> {
        Box::pin(self.sandbox_owner_step(ctx, sandbox))
    }

    fn sandbox_state<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, SandboxState> {
        Box::pin(self.sandbox_state_step(ctx, sandbox))
    }

    fn release_sweep_meta<'a>(
        &'a self,
        ctx: &'a StepContext,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, Result<ReleaseSweepMeta, String>> {
        Box::pin(self.release_sweep_meta_step(ctx, target_version, manifest_digest))
    }

    fn wake_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            match self.wake_sandbox_resolved_step(ctx, sandbox).await {
                WakeResult::Succeeded(w) => TargetOutcome::Succeeded { detail: w.detail },
                WakeResult::Failed(other) => other,
            }
        })
    }

    fn wake_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, WakeResult> {
        Box::pin(self.wake_sandbox_resolved_step(ctx, sandbox))
    }

    fn sleep_sandbox<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.sleep_sandbox_resolved_step(ctx, sandbox, None))
    }

    fn sleep_sandbox_resolved<'a>(
        &'a self,
        ctx: &'a StepContext,
        sandbox: &'a str,
        resolved: Option<&'a ResolvedSandbox>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.sleep_sandbox_resolved_step(ctx, sandbox, resolved))
    }

    fn reconcile_wake_obligations<'a>(&'a self, run_id: &'a str) -> EffectFuture<'a, Value> {
        Box::pin(self.reconcile_wake_obligations_step(Some(run_id)))
    }

    fn pressure_gate(&self) -> Arc<dyn PressureGate> {
        if let Some(gate) = self
            .pressure_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .cloned()
        {
            return gate;
        }
        Arc::new(HostPressureGate::from_system(
            self.clock.clone(),
            DEFAULT_MIN_AVAILABLE_MIB,
        ))
    }

    fn pressure_gate_for<'a>(
        &'a self,
        ctx: &'a StepContext,
    ) -> EffectFuture<'a, Arc<dyn PressureGate>> {
        Box::pin(self.pressure_gate_for_step(ctx))
    }

    fn attach_pressure_gate(&self, gate: Arc<dyn PressureGate>) {
        *self
            .pressure_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(gate);
    }

    fn rollback_target<'a>(
        &'a self,
        ctx: &'a StepContext,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(self.rollback(ctx, wave, target, target_version, None))
    }

    fn rollback_target_with_digest<'a>(
        &'a self,
        ctx: &'a StepContext,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(self.rollback(ctx, wave, target, target_version, manifest_digest))
    }

    fn quarantined_in_view<'a>(
        &'a self,
        version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            let want_digest = manifest_digest.map(str::trim).filter(|d| !d.is_empty());
            Ok(self
                .dispatch
                .view_rows(crate::updates::VIEW, &sw_kernel::ContextId::default())
                .await?
                .iter()
                .find(|row| {
                    if row.get("kind").and_then(Value::as_str) != Some("quarantine")
                        || row.get("quarantined").and_then(Value::as_bool) != Some(true)
                    {
                        return false;
                    }
                    let ver_hit = row
                        .get("version")
                        .and_then(Value::as_str)
                        .is_some_and(|v| releases::same_version(v, version));
                    let dig_hit = want_digest.is_some_and(|want| {
                        row.get("manifest_digest")
                            .and_then(Value::as_str)
                            .is_some_and(|got| crate::updates::quarantine::digests_match(got, want))
                    });
                    ver_hit || dig_hit
                })
                .map(|row| {
                    row.get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("quarantined in the updates View")
                        .to_owned()
                }))
        })
    }

    fn finish<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Value> {
        Box::pin(self.finish_run(ctx, None))
    }

    fn finish_target<'a>(
        &'a self,
        ctx: &'a StepContext,
        target: &'a str,
    ) -> EffectFuture<'a, Value> {
        Box::pin(self.finish_run(ctx, Some(target)))
    }

    fn activates_after_run<'a>(&'a self, host: &'a str) -> EffectFuture<'a, bool> {
        Box::pin(async move { matches!(self.route(host).await, Some(Route::Local)) })
    }

    fn default_canary_soak(&self) -> jiff::SignedDuration {
        DEFAULT_CANARY_SOAK
    }

    fn verify_canary<'a>(
        &'a self,
        host: &'a str,
        detail: Value,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.verify_canary_step(host, detail))
    }

    fn verify_canary_with_soak<'a>(
        &'a self,
        host: &'a str,
        detail: Value,
        soak: jiff::SignedDuration,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(self.verify_canary_with_soak_step(host, detail, soak))
    }

    fn refuse_channel(&self, ctx: &StepContext) -> Option<String> {
        match self.channel_for(ctx) {
            Ok(_) => None,
            Err(TargetOutcome::Failed { message, .. }) => Some(message),
            Err(other) => Some(format!("{other:?}")),
        }
    }

    fn now(&self) -> Option<jiff::Timestamp> {
        Some(self.clock.now())
    }

    fn halt<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Value> {
        Box::pin(self.halt_run(ctx))
    }

    fn recover(&self) -> EffectFuture<'_, Value> {
        Box::pin(async move {
            json!({
                "cancelled_children": self.dispatch.recover_children().await,
                "activations": self.reconcile_activations(),
                "wake_obligations": self.reconcile_wake_obligations_step(None).await,
            })
        })
    }

    fn has_in_flight_activations(&self) -> bool {
        !self.activations.in_flight().is_empty()
    }

    fn reconcile_activations_now(&self) -> Value {
        self.reconcile_activations()
    }

    fn attach_federation(&self, federation: Arc<sw_federation::Federation>) {
        self.dispatch.attach_federation(federation);
    }
}

#[cfg(test)]
pub(crate) mod fakes;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tests_activation;

#[cfg(test)]
mod tests_canary_soak;

#[cfg(test)]
mod tests_lifecycle;

#[cfg(test)]
mod tests_sleeping_sweep;
