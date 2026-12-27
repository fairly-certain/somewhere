//! Fakes for the live executor's ports, shared by its unit tests and the wave engine's.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_kernel::EffectFuture;

use super::releases::manifest_digest;
use super::*;
use crate::convergence::StepContext;
use crate::updates::QuarantineStore;

pub(crate) fn t0() -> Timestamp {
    "2026-12-10T09:00:00Z".parse().unwrap()
}

pub(crate) const DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
pub(crate) const OTHER: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// The manifest the fake updater stages for `version` on `channel`.
pub(crate) fn manifest(version: &str, channel: &str) -> String {
    json!({"channel": channel, "schema_version": 2, "version": version}).to_string()
}

/// The canonical digest of [`manifest`].
pub(crate) fn staged_digest(version: &str, channel: &str) -> String {
    manifest_digest(&manifest(version, channel)).unwrap()
}

#[derive(Debug, Clone)]
pub(crate) struct Call {
    pub(crate) route: Route,
    pub(crate) capability: String,
    pub(crate) arguments: Value,
    pub(crate) key: String,
    pub(crate) ctx: StepContext,
}

/// A fleet of named routes, registered capabilities and scripted settlements.
#[derive(Debug, Default)]
pub(crate) struct FakeDispatch {
    pub(crate) routes: Mutex<BTreeMap<String, Route>>,
    pub(crate) capabilities: Mutex<BTreeSet<String>>,
    /// View rows by View name.
    pub(crate) views: Mutex<BTreeMap<String, Vec<Value>>>,
    /// View rows of a Context other than the default one, by View name and Context.
    pub(crate) context_views: Mutex<BTreeMap<(String, String), Vec<Value>>>,
    /// Views whose read fails.
    pub(crate) unreadable: Mutex<BTreeSet<String>>,
    /// Scripted settlements by `(capability, target)`, else success echoing the arguments
    /// (a peer's `host.upgrade.v1` echoes them with live evidence).
    pub(crate) scripted: Mutex<BTreeMap<(String, String), Vec<Dispatched>>>,
    pub(crate) calls: Mutex<Vec<Call>>,
    pub(crate) cancelled: Mutex<Vec<String>>,
}

impl FakeDispatch {
    pub(crate) fn with_peer(self, name: &str, daemon: &str) -> Self {
        self.routes.lock().unwrap().insert(
            name.to_owned(),
            Route::Peer {
                daemon: daemon.to_owned(),
            },
        );
        self
    }

    pub(crate) fn with_capability(self, capability: &str) -> Self {
        self.capabilities
            .lock()
            .unwrap()
            .insert(capability.to_owned());
        self
    }

    pub(crate) fn with_rows(self, view: &str, rows: Vec<Value>) -> Self {
        self.views.lock().unwrap().insert(view.to_owned(), rows);
        self
    }

    /// Rows of `view` as the kernel folds them for `context`, a Context other than the
    /// default one.
    pub(crate) fn with_rows_in(self, view: &str, context: &str, rows: Vec<Value>) -> Self {
        self.context_views
            .lock()
            .unwrap()
            .insert((view.to_owned(), context.to_owned()), rows);
        self
    }

    pub(crate) fn script(&self, capability: &str, target: &str, outcomes: Vec<Dispatched>) {
        self.scripted
            .lock()
            .unwrap()
            .insert((capability.to_owned(), target.to_owned()), outcomes);
    }

    pub(crate) fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    pub(crate) fn calls_to(&self, capability: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.capability == capability)
            .collect()
    }
}

pub(crate) fn target_of(arguments: &Value) -> String {
    ["machine", "bundle", "gateway", "version", "target_version"]
        .iter()
        .find_map(|k| arguments.get(*k).and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned()
}

impl FleetDispatch for FakeDispatch {
    fn resolve<'a>(&'a self, target: &'a str) -> EffectFuture<'a, Option<Route>> {
        Box::pin(async move {
            let routes = self.routes.lock().unwrap();
            if let Some(route) = routes.get(target) {
                return Some(route.clone());
            }
            routes
                .values()
                .find(|r| matches!(r, Route::Peer { daemon } if daemon == target))
                .cloned()
        })
    }

    fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.lock().unwrap().contains(capability)
    }

    fn local_daemon(&self) -> Option<String> {
        Some("dmn_me".to_owned())
    }

    fn view_rows<'a>(
        &'a self,
        view: &'a str,
        context: &'a sw_kernel::ContextId,
    ) -> EffectFuture<'a, Result<Vec<Value>, String>> {
        Box::pin(async move {
            if self.unreadable.lock().unwrap().contains(view) {
                return Err(format!("the {view} View cannot be read: scripted"));
            }
            if !context.is_default() {
                return Ok(self
                    .context_views
                    .lock()
                    .unwrap()
                    .get(&(view.to_owned(), context.as_str().to_owned()))
                    .cloned()
                    .unwrap_or_default());
            }
            Ok(self
                .views
                .lock()
                .unwrap()
                .get(view)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn dispatch<'a>(
        &'a self,
        ctx: &'a StepContext,
        route: &'a Route,
        capability: &'a str,
        arguments: Value,
        key: String,
    ) -> EffectFuture<'a, Dispatched> {
        Box::pin(async move {
            let peer_host =
                matches!(route, Route::Peer { .. }) && capability == sw_names::HOST_UPGRADE_V1;
            let target = match route {
                Route::Peer { daemon } if peer_host => daemon.clone(),
                _ => target_of(&arguments),
            };
            self.calls.lock().unwrap().push(Call {
                route: route.clone(),
                capability: capability.to_owned(),
                arguments: arguments.clone(),
                key,
                ctx: ctx.clone(),
            });
            let mut scripted = self.scripted.lock().unwrap();
            if let Some(queue) = scripted.get_mut(&(capability.to_owned(), target.clone()))
                && !queue.is_empty()
            {
                return queue.remove(0);
            }
            let mut output = arguments;
            if peer_host {
                let digest = output
                    .get("manifest_digest")
                    .cloned()
                    .unwrap_or_else(|| json!(DIGEST));
                output["executor"] = json!("live");
                output["manifest_digest"] = digest;
                // A live peer stages and schedules its activation; it is not yet running.
                if output.get("dry_run").and_then(Value::as_bool) != Some(true) {
                    output["upgraded"] = json!(false);
                    output["activation"] = json!("scheduled_detached");
                }
            } else if capability == sw_names::GUEST_UPGRADE_V1 {
                if let Some(ver) = output.get("target_version").cloned() {
                    output["guestd_version"] = ver;
                }
                output["status"] = json!("upgraded");
                output["upgraded"] = json!(true);
            } else if capability == sw_names::MACHINE_START_V1 {
                let name = output
                    .get("machine")
                    .cloned()
                    .unwrap_or_else(|| json!(target));
                output["machine"] = json!({
                    "name": name,
                    "state": "running",
                    "changed": true,
                    "generation": 5,
                });
            }
            Dispatched::Succeeded { output }
        })
    }

    fn cancel_children<'a>(&'a self, ctx: &'a StepContext) -> EffectFuture<'a, Vec<String>> {
        Box::pin(async move {
            self.cancelled.lock().unwrap().push(ctx.run.clone());
            Vec::new()
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct FakeUpdater {
    pub(crate) requests: Mutex<Vec<HostUpdateRequest>>,
    pub(crate) rollbacks: Mutex<u32>,
    /// The digest the updater reports, when it reports one other than the manifest's.
    pub(crate) reported_digest: Mutex<Option<String>>,
    pub(crate) pending_privileged: Mutex<bool>,
    pub(crate) fail_with: Mutex<Option<(String, bool)>>,
    /// Leaves `release_dir` out of the answer, as an older updater would.
    pub(crate) no_release_dir: Mutex<bool>,
}

impl HostUpdater for FakeUpdater {
    fn update<'a>(&'a self, request: &'a HostUpdateRequest) -> EffectFuture<'a, HostUpdateOutcome> {
        Box::pin(async move {
            self.requests.lock().unwrap().push(request.clone());
            if let Some((reason, retryable)) = self.fail_with.lock().unwrap().clone() {
                return HostUpdateOutcome::Failed {
                    reason,
                    message: "scripted".into(),
                    retryable,
                };
            }
            let mut result = json!({
                "version": request.version,
                "active_path": "/home/u/.local/bin/sw",
                "staged": request.stage_only,
            });
            if !*self.no_release_dir.lock().unwrap() {
                result["release_dir"] = json!(format!("/rel/{}", request.version));
            }
            if let Some(d) = self.reported_digest.lock().unwrap().clone() {
                result["manifest_digest"] = json!(d);
            }
            if *self.pending_privileged.lock().unwrap() {
                result["pending_privileged"] = json!(true);
                result["privileged_hint"] = json!("sudo somewhere update finalize-privileged");
            }
            HostUpdateOutcome::Done { result }
        })
    }

    fn rollback(&self) -> EffectFuture<'_, HostUpdateOutcome> {
        Box::pin(async move {
            *self.rollbacks.lock().unwrap() += 1;
            HostUpdateOutcome::Done {
                result: json!({"version": "v0.46.0"}),
            }
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct FakeReleases {
    pub(crate) staged: Mutex<Option<ReleaseArtifacts>>,
    /// The channel the staged manifests name.
    pub(crate) channel: Mutex<Option<String>>,
    pub(crate) current: Mutex<Option<String>>,
    pub(crate) asked_platform: Mutex<Vec<String>>,
}

impl ReleaseLocator for FakeReleases {
    fn artifacts(
        &self,
        version: &str,
        platform: &str,
        pinned: Option<&str>,
        channel: Option<&str>,
    ) -> Result<ReleaseArtifacts, String> {
        self.asked_platform
            .lock()
            .unwrap()
            .push(platform.to_owned());
        let staged = self
            .staged
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| format!("no release {version}"))?;
        if let Some(p) = pinned
            && p != staged.manifest_digest
        {
            return Err(format!(
                "no staged release {version} has the pinned manifest digest {p}"
            ));
        }
        if let Some(want) = channel
            && staged.channel.as_deref() != Some(want)
        {
            return Err(format!(
                "release {version} {} than the requested {want}",
                super::releases::CHANNEL_MISMATCH
            ));
        }
        Ok(staged)
    }

    fn manifest_at(&self, release_dir: &str) -> Result<String, String> {
        let version = release_dir
            .strip_prefix("/rel/")
            .ok_or_else(|| format!("{release_dir} is not staged"))?;
        let channel = self
            .channel
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| "beta".into());
        Ok(manifest(version, &channel))
    }

    fn current_digest(&self) -> Option<String> {
        self.current.lock().unwrap().clone()
    }
}

/// Records each launch instead of starting anything.
#[derive(Debug, Default)]
pub(crate) struct FakeLauncher {
    pub(crate) launched: Mutex<Vec<(PathBuf, Vec<String>, String)>>,
    pub(crate) fail: Mutex<bool>,
    /// A state directory whose `activations.json` each launch reads as it starts.
    pub(crate) observe: Mutex<Option<PathBuf>>,
    pub(crate) observed: Mutex<Vec<String>>,
}

impl ActivationLauncher for FakeLauncher {
    fn launch<'a>(
        &'a self,
        program: &'a Path,
        args: Vec<String>,
        _log: &'a Path,
        unit: &'a str,
    ) -> EffectFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if let Some(dir) = self.observe.lock().unwrap().clone() {
                let on_disk =
                    std::fs::read_to_string(dir.join("activations.json")).unwrap_or_default();
                self.observed.lock().unwrap().push(on_disk);
            }
            if *self.fail.lock().unwrap() {
                return Err("scripted launch failure".into());
            }
            self.launched
                .lock()
                .unwrap()
                .push((program.to_owned(), args, unit.to_owned()));
            Ok(())
        })
    }
}

pub(crate) struct World {
    pub(crate) executor: LiveConvergenceExecutor,
    pub(crate) dispatch: Arc<FakeDispatch>,
    pub(crate) updater: Arc<FakeUpdater>,
    pub(crate) releases: Arc<FakeReleases>,
    pub(crate) quarantines: Arc<QuarantineStore>,
    pub(crate) launcher: Arc<FakeLauncher>,
    pub(crate) clock: Arc<ManualClock>,
}

pub(crate) fn world(dispatch: FakeDispatch) -> World {
    world_in(dispatch, None)
}

pub(crate) fn world_in(dispatch: FakeDispatch, state_dir: Option<PathBuf>) -> World {
    world_at(dispatch, state_dir, None)
}

/// A world whose host runs the release `current` from the start, as a restart finds it.
pub(crate) fn world_at(
    dispatch: FakeDispatch,
    state_dir: Option<PathBuf>,
    current: Option<String>,
) -> World {
    let dispatch = Arc::new(dispatch);
    let updater = Arc::new(FakeUpdater::default());
    let releases = Arc::new(FakeReleases::default());
    *releases.current.lock().unwrap() = current;
    let quarantines = Arc::new(QuarantineStore::new());
    let launcher = Arc::new(FakeLauncher::default());
    let clock = Arc::new(ManualClock::new(t0()));
    let executor = LiveConvergenceExecutor::new(
        LiveSettings {
            local_names: vec!["local".into(), "ws-1".into()],
            channel: Some("beta".into()),
            apply_daemon: true,
        },
        LivePorts {
            dispatch: dispatch.clone(),
            updater: updater.clone(),
            releases: releases.clone(),
            quarantines: quarantines.clone(),
            clock: clock.clone(),
            activation: launcher.clone(),
            program: PathBuf::from("/home/u/.local/bin/sw"),
            state_dir,
        },
    )
    .expect("executor");
    World {
        executor,
        dispatch,
        updater,
        releases,
        quarantines,
        launcher,
        clock,
    }
}
