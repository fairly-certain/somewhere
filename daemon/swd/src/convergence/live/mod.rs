//! The live Stage 7 convergence executor (Phase 1B): routes each wave's target to the
//! capability that really changes it, instead of the simulated [`super::DefaultConvergenceExecutor`].
//!
//! - **Hosts** (`upgrade_host`, Wave 0 and Wave 2): this host runs the Go host updater
//!   (`sw update --version <v> --wait-for-drain [--apply-daemon]`, or `--stage-only` on a dry
//!   run), with the manifest digest checked on a staged copy before anything is applied. An
//!   enrolled peer is sent `host.upgrade.v1` through the federation proxy ([`FleetDispatch`]),
//!   which the peer runs against its own updater.
//! - **Gateways** (`upgrade_gateway`, Wave 1): `vpn.gateway.upgrade.v1` when a pack supplies it
//!   (here, or carried to the peer that runs the gateway); otherwise the gateway's host release
//!   is upgraded as a host is.
//! - **Bundles** (`sync_bundle`, Wave 2): `kernel.module.upgrade.v1` here, or `bundle.sync.v1`
//!   carried to the peer named by `target_host`.
//! - **Sandboxes** (`upgrade_sandbox`, Wave 3): `guest.upgrade.v1` with the staged release's
//!   signed manifest and `sw-guestd` binary; the daemon carries it to the peer that owns the
//!   machine.
//! - **Rollback**: quarantines the release in the [`QuarantineStore`] (and folds the row into
//!   the `updates` View through `release.quarantine.v1`), then rolls back what this executor
//!   applied on this host, or says why a target cannot roll back by itself.
//!
//! Outcomes map to [`TargetOutcome`]: an owner the proxy cannot reach is `DeferredOffline`, so
//! `defer_offline` and `wake_on_reconnect` work; a busy daemon, timeout or transport failure is
//! `RetryableError`; anything else is `Failed` with the child's own reason.
//!
//! Nothing here ever runs `sudo`: a release whose root-owned helper changed succeeds with
//! `pending_privileged` detail naming the command a person runs.

pub mod dispatch;
mod ports;
pub mod updater;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Map, Value, json};
use sw_compute::Clock;
use sw_kernel::{EffectFuture, Reason};

pub use self::dispatch::DaemonDispatch;
use self::ports::outcome_of;
pub use self::ports::{
    Dispatched, FleetDispatch, HostUpdateOutcome, HostUpdateRequest, HostUpdater, ReleaseLocator,
    Route,
};
pub use self::updater::{ProcessHostUpdater, ReleaseArtifacts, StagedReleaseLocator};
use super::{ConvergenceExecutor, TargetOutcome, reason};
use crate::updates::{QuarantineEntry, QuarantineStore};

/// The capability a pack may register to upgrade a VPN gateway in place. The built-in one was
/// retired in Phase 3; without it a gateway converges through its host's release.
pub const GATEWAY_UPGRADE: &str = "vpn.gateway.upgrade.v1"; // ast-grep-ignore: no-capability-literal-rust -- home(names): pack-supplied verb, not registered by this build

/// Settings the composition root reads from `config.toml`.
#[derive(Debug, Clone)]
pub struct LiveSettings {
    /// Names that mean this host: `local`, its short host name and `fleet.local_name`.
    pub local_names: Vec<String>,
    /// The channel passed to `sw update`; `local` and unknown channels are never passed.
    pub channel: Option<String>,
    /// Whether a local host upgrade also applies the release's `swd` (`--apply-daemon`).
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

/// The live [`ConvergenceExecutor`].
pub struct LiveConvergenceExecutor {
    settings: LiveSettings,
    dispatch: Arc<dyn FleetDispatch>,
    updater: Arc<dyn HostUpdater>,
    releases: Arc<dyn ReleaseLocator>,
    quarantines: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
    /// `(target, version)` pairs this executor applied on this host, the only ones its
    /// rollback undoes, so a rollback never swaps a host back past a release it did not apply.
    applied_here: Mutex<BTreeSet<(String, String)>>,
    sequence: AtomicU64,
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
    pub fn new(
        settings: LiveSettings,
        dispatch: Arc<dyn FleetDispatch>,
        updater: Arc<dyn HostUpdater>,
        releases: Arc<dyn ReleaseLocator>,
        quarantines: Arc<QuarantineStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            settings,
            dispatch,
            updater,
            releases,
            quarantines,
            clock,
            applied_here: Mutex::default(),
            sequence: AtomicU64::new(0),
        }
    }

    async fn route(&self, target: &str) -> Option<Route> {
        if self.settings.is_local(target) {
            return Some(Route::Local);
        }
        self.dispatch.resolve(target).await
    }

    /// A fresh Intent key: a retry after a failure must not name the settled Operation again.
    fn key(&self, verb: &str, target: &str, version: &str) -> String {
        let n = self.sequence.fetch_add(1, Ordering::Relaxed);
        let ms = self.clock.now().as_millisecond();
        let raw = format!("converge-{verb}-{target}-{version}-{ms}-{n}");
        let clean: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        let max = sw_kernel::IntentKey::MAX;
        if clean.chars().count() <= max {
            return clean;
        }
        let tail = format!("-{ms}-{n}");
        let head: String = clean.chars().take(max - tail.len()).collect();
        format!("{head}{tail}")
    }

    fn mark_applied(&self, target: &str, version: &str) {
        self.applied_here
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((target.to_ascii_lowercase(), version.to_owned()));
    }

    fn take_applied(&self, target: &str, version: &str) -> bool {
        self.applied_here
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&(target.to_ascii_lowercase(), version.to_owned()))
    }

    fn unknown_target(kind: &str, target: &str) -> TargetOutcome {
        TargetOutcome::Failed {
            reason: reason::SW_CONVERGE_TARGET_UNKNOWN,
            message: format!(
                "{kind} {target} is neither this host nor an enrolled peer; read sw://views/peers"
            ),
        }
    }

    /// Runs the host updater here: stage and check the digest first when one is pinned, then
    /// apply unless this is a dry run.
    async fn upgrade_local_host(
        &self,
        target: &str,
        version: &str,
        manifest_digest: Option<&str>,
        dry_run: bool,
    ) -> TargetOutcome {
        let request = |stage_only: bool| HostUpdateRequest {
            version: version.to_owned(),
            channel: self.settings.channel.clone(),
            stage_only,
            apply_daemon: self.settings.apply_daemon && !stage_only,
        };
        let stage_first = dry_run || manifest_digest.is_some();
        let mut staged = None;
        if stage_first {
            let result = match self.updater.update(&request(true)).await {
                HostUpdateOutcome::Done { result } => result,
                failed => return host_failure(failed),
            };
            if let Some(expected) = manifest_digest
                && let Some(got) = result.get("manifest_digest").and_then(Value::as_str)
                && !got.eq_ignore_ascii_case(expected)
            {
                return TargetOutcome::Failed {
                    reason: reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                    message: format!(
                        "release {version} staged with manifest digest {got}, not the pinned {expected}; nothing was applied"
                    ),
                };
            }
            if dry_run {
                return TargetOutcome::Succeeded {
                    detail: host_detail(target, version, &Route::Local, true, &result),
                };
            }
            staged = Some(result);
        }
        let result = match self.updater.update(&request(false)).await {
            HostUpdateOutcome::Done { result } => result,
            failed => return host_failure(failed),
        };
        if let (Some(expected), Some(got)) = (
            manifest_digest,
            result.get("manifest_digest").and_then(Value::as_str),
        ) && !got.eq_ignore_ascii_case(expected)
        {
            self.mark_applied(target, version);
            return TargetOutcome::Failed {
                reason: reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                message: format!(
                    "release {version} applied with manifest digest {got}, not the pinned {expected}"
                ),
            };
        }
        let deferred = result.get("deferred").and_then(Value::as_bool) == Some(true);
        if deferred {
            let why = result
                .get("defer_reason")
                .and_then(Value::as_str)
                .unwrap_or("the host updater deferred the apply");
            return TargetOutcome::RetryableError {
                reason: reason::SW_HOST_UPGRADE_DEFERRED,
                message: format!("release {version} is staged but not applied: {why}"),
            };
        }
        self.mark_applied(target, version);
        let mut detail = host_detail(target, version, &Route::Local, false, &result);
        if let (Some(map), Some(staged)) = (detail.as_object_mut(), staged) {
            map.insert(
                "staged_manifest_digest".into(),
                staged
                    .get("manifest_digest")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
        }
        TargetOutcome::Succeeded { detail }
    }

    async fn carry(
        &self,
        route: &Route,
        capability: &str,
        arguments: Value,
        target: &str,
        version: &str,
    ) -> TargetOutcome {
        let key = self.key(
            capability.split('.').next().unwrap_or("step"),
            target,
            version,
        );
        let dispatched = self
            .dispatch
            .dispatch(route, capability, arguments, key)
            .await;
        outcome_of(route, capability, target, dispatched)
    }

    async fn upgrade_peer_host(
        &self,
        route: &Route,
        target: &str,
        version: &str,
        manifest_digest: Option<&str>,
        dry_run: bool,
    ) -> TargetOutcome {
        // No `host`: the peer upgrades itself, so its own name for itself never matters
        // and the proxy never chains the Intent onward.
        let mut args = Map::new();
        args.insert("target_version".into(), json!(version));
        if let Some(d) = manifest_digest {
            args.insert("manifest_digest".into(), json!(d));
        }
        if dry_run {
            args.insert("dry_run".into(), json!(true));
        }
        self.carry(
            route,
            sw_names::HOST_UPGRADE_V1,
            Value::Object(args),
            target,
            version,
        )
        .await
    }

    async fn quarantine(&self, wave: &str, target: &str, version: &str) -> Value {
        let why =
            format!("fleet.converge halted at wave {wave} on {target}; quarantined by rollback");
        self.quarantines.set(QuarantineEntry {
            version: version.to_owned(),
            manifest_digest: None,
            reason: why.clone(),
            quarantined: true,
            updated_at: self.clock.now(),
        });
        if !self
            .dispatch
            .has_capability(sw_names::RELEASE_QUARANTINE_V1)
        {
            return json!({"recorded": true, "folded": false});
        }
        let key = self.key("quarantine", target, version);
        let folded = self
            .dispatch
            .dispatch(
                &Route::Local,
                sw_names::RELEASE_QUARANTINE_V1,
                json!({"version": version, "reason": why}),
                key,
            )
            .await;
        json!({
            "recorded": true,
            "folded": matches!(folded, Dispatched::Succeeded { .. }),
        })
    }

    async fn rollback_local_host(&self, target: &str, version: &str) -> Result<(), String> {
        if !self.take_applied(target, version) {
            // Nothing was applied here for this target, so there is nothing to undo.
            return Ok(());
        }
        match self.updater.rollback().await {
            HostUpdateOutcome::Done { .. } => Ok(()),
            HostUpdateOutcome::Failed {
                reason, message, ..
            } => Err(format!(
                "{reason}: host {target} could not roll back from {version}: {message}"
            )),
        }
    }
}

fn bundle_key(bundle: &str) -> String {
    format!("bundle:{bundle}")
}

fn host_detail(target: &str, version: &str, route: &Route, dry_run: bool, result: &Value) -> Value {
    let pending = result.get("pending_privileged").and_then(Value::as_bool) == Some(true);
    let mut detail = json!({
        "host": target,
        "target_version": version,
        "route": route.as_json(),
        "dry_run": dry_run,
        "updater": result,
    });
    if pending && let Some(map) = detail.as_object_mut() {
        map.insert("pending_privileged".into(), json!(true));
        map.insert(
            "privileged_hint".into(),
            result
                .get("privileged_hint")
                .cloned()
                .unwrap_or_else(|| json!("sudo somewhere update finalize-privileged")),
        );
    }
    detail
}

fn host_failure(outcome: HostUpdateOutcome) -> TargetOutcome {
    match outcome {
        HostUpdateOutcome::Done { result } => TargetOutcome::Succeeded { detail: result },
        HostUpdateOutcome::Failed {
            reason,
            message,
            retryable: true,
        } => TargetOutcome::RetryableError {
            reason: Reason::read(reason),
            message,
        },
        HostUpdateOutcome::Failed {
            reason, message, ..
        } => TargetOutcome::Failed {
            reason: Reason::read(reason),
            message,
        },
    }
}

impl ConvergenceExecutor for LiveConvergenceExecutor {
    fn upgrade_host<'a>(
        &'a self,
        host: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
        dry_run: bool,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            match self.route(host).await {
                Some(Route::Local) => {
                    self.upgrade_local_host(host, target_version, manifest_digest, dry_run)
                        .await
                }
                Some(route) => {
                    self.upgrade_peer_host(&route, host, target_version, manifest_digest, dry_run)
                        .await
                }
                None => Self::unknown_target("host", host),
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
            let route = self.route(gateway).await;
            if self.dispatch.has_capability(GATEWAY_UPGRADE) {
                let mut args = Map::new();
                args.insert("gateway".into(), json!(gateway));
                args.insert("target_version".into(), json!(target_version));
                if let Some(d) = manifest_digest {
                    args.insert("manifest_digest".into(), json!(d));
                }
                let route = route.unwrap_or(Route::Local);
                return self
                    .carry(
                        &route,
                        GATEWAY_UPGRADE,
                        Value::Object(args),
                        gateway,
                        target_version,
                    )
                    .await;
            }
            match route {
                Some(Route::Local) => {
                    self.upgrade_local_host(gateway, target_version, manifest_digest, false)
                        .await
                }
                Some(route) => {
                    self.upgrade_peer_host(&route, gateway, target_version, manifest_digest, false)
                        .await
                }
                None => TargetOutcome::Failed {
                    reason: reason::SW_CONVERGE_UNSUPPORTED,
                    message: format!(
                        "gateway {gateway} is neither this host nor an enrolled peer, and no pack registers {GATEWAY_UPGRADE}"
                    ),
                },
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
            let label = version.unwrap_or("latest");
            let route = match target_host.map(str::trim).filter(|h| !h.is_empty()) {
                None => Route::Local,
                Some(host) => match self.route(host).await {
                    Some(route) => route,
                    None => return Self::unknown_target("bundle target host", host),
                },
            };
            if let Route::Peer { .. } = route {
                let mut args = Map::new();
                args.insert("bundle".into(), json!(bundle));
                if let Some(v) = version {
                    args.insert("version".into(), json!(v));
                }
                if let Some(d) = digest {
                    args.insert("digest".into(), json!(d));
                }
                if dry_run {
                    args.insert("dry_run".into(), json!(true));
                }
                return self
                    .carry(
                        &route,
                        sw_names::BUNDLE_SYNC_V1,
                        Value::Object(args),
                        bundle,
                        label,
                    )
                    .await;
            }
            let upgrade = sw_names::KERNEL_MODULE_UPGRADE_V1;
            if !self.dispatch.has_capability(upgrade) {
                return TargetOutcome::Failed {
                    reason: reason::SW_CONVERGE_UNSUPPORTED,
                    message: format!("{upgrade} is not registered on this daemon"),
                };
            }
            if dry_run {
                // kernel.module.upgrade.v1 has no dry run: the check is that it can run here.
                return TargetOutcome::Succeeded {
                    detail: json!({
                        "bundle": bundle,
                        "version": version,
                        "digest": digest,
                        "route": Route::Local.as_json(),
                        "dry_run": true,
                        "capability": upgrade,
                    }),
                };
            }
            let mut args = Map::new();
            args.insert("bundle".into(), json!(bundle));
            args.insert("action".into(), json!("upgrade"));
            if let Some(v) = version {
                args.insert("version".into(), json!(v));
            }
            if let Some(d) = digest {
                args.insert("digest".into(), json!(d));
            }
            let outcome = self
                .carry(&Route::Local, upgrade, Value::Object(args), bundle, label)
                .await;
            if matches!(outcome, TargetOutcome::Succeeded { .. }) {
                self.mark_applied(&bundle_key(bundle), label);
            }
            outcome
        })
    }

    fn upgrade_sandbox<'a>(
        &'a self,
        sandbox: &'a str,
        target_version: &'a str,
        manifest_digest: Option<&'a str>,
    ) -> EffectFuture<'a, TargetOutcome> {
        Box::pin(async move {
            let artifacts = match self.releases.artifacts(target_version) {
                Ok(a) => a,
                Err(why) => {
                    return TargetOutcome::Failed {
                        reason: reason::SW_CONVERGE_RELEASE_MISSING,
                        message: format!(
                            "release {target_version} is not staged on this host ({why}); stage it with sw update --stage-only --version {target_version}"
                        ),
                    };
                }
            };
            if let (Some(expected), Some(got)) =
                (manifest_digest, artifacts.manifest_digest.as_deref())
                && !got.eq_ignore_ascii_case(expected)
            {
                return TargetOutcome::Failed {
                    reason: reason::SW_HOST_UPGRADE_DIGEST_MISMATCH,
                    message: format!(
                        "staged release {target_version} has manifest digest {got}, not the pinned {expected}"
                    ),
                };
            }
            let args = json!({
                "machine": sandbox,
                "target_version": target_version,
                "manifest_json": artifacts.manifest_json,
                "manifest_sig": artifacts.manifest_sig,
                "binary": artifacts.guest_binary.display().to_string(),
            });
            // The daemon carries it to the peer that owns the machine, by the catalogue.
            self.carry(
                &Route::Local,
                sw_names::GUEST_UPGRADE_V1,
                args,
                sandbox,
                target_version,
            )
            .await
        })
    }

    fn rollback_target<'a>(
        &'a self,
        wave: &'a str,
        target: &'a str,
        target_version: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let quarantine = self.quarantine(wave, target, target_version).await;
            tracing::warn!(wave, target, target_version, %quarantine, "fleet.converge: release quarantined by rollback");
            match wave {
                "canary" | "hosts_bundles" | "gateways" => match self.route(target).await {
                    Some(Route::Local) => self.rollback_local_host(target, target_version).await,
                    Some(Route::Peer { daemon }) => Err(format!(
                        "{}: peer {target} ({daemon}) cannot roll back remotely; release {target_version} is quarantined, run sw rollback on {target}",
                        reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED
                    )),
                    None if wave == "hosts_bundles" => {
                        if !self.take_applied(&bundle_key(target), target_version) {
                            // Not a bundle this executor upgraded: nothing to undo here.
                            return Ok(());
                        }
                        let key = self.key("rollback", target, target_version);
                        match self
                            .dispatch
                            .dispatch(
                                &Route::Local,
                                sw_names::KERNEL_MODULE_UPGRADE_V1,
                                json!({"bundle": target, "action": "rollback"}),
                                key,
                            )
                            .await
                        {
                            Dispatched::Succeeded { .. } => Ok(()),
                            other => Err(format!(
                                "{}: bundle {target} did not roll back: {other:?}",
                                reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED
                            )),
                        }
                    }
                    None => Err(format!(
                        "{}: {target} is neither this host nor an enrolled peer; release {target_version} is quarantined",
                        reason::SW_CONVERGE_ROLLBACK_UNSUPPORTED
                    )),
                },
                // guest.upgrade.v1 rolls a failed swap back itself before it settles.
                "sandboxes" => Ok(()),
                _ => Ok(()),
            }
        })
    }
}

#[cfg(test)]
pub(crate) mod fakes;

#[cfg(test)]
mod tests;
