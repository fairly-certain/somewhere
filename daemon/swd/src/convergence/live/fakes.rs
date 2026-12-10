//! Fakes for the live executor's ports, shared by its unit tests and the wave engine's.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_kernel::EffectFuture;

use super::*;
use crate::updates::QuarantineStore;

pub(crate) fn t0() -> Timestamp {
    "2026-12-10T09:00:00Z".parse().unwrap()
}

#[derive(Debug, Clone)]
pub(crate) struct Call {
    pub(crate) route: Route,
    pub(crate) capability: String,
    pub(crate) arguments: Value,
    pub(crate) key: String,
}

/// A fleet of named routes, registered capabilities and scripted settlements.
#[derive(Debug, Default)]
pub(crate) struct FakeDispatch {
    pub(crate) routes: Mutex<BTreeMap<String, Route>>,
    pub(crate) capabilities: Mutex<BTreeSet<String>>,
    /// Scripted settlements by `(capability, target)`, else success echoing the arguments.
    pub(crate) scripted: Mutex<BTreeMap<(String, String), Vec<Dispatched>>>,
    pub(crate) calls: Mutex<Vec<Call>>,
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
        Box::pin(async move { self.routes.lock().unwrap().get(target).cloned() })
    }

    fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.lock().unwrap().contains(capability)
    }

    fn dispatch<'a>(
        &'a self,
        route: &'a Route,
        capability: &'a str,
        arguments: Value,
        key: String,
    ) -> EffectFuture<'a, Dispatched> {
        Box::pin(async move {
            let target = match route {
                Route::Peer { daemon } if capability == sw_names::HOST_UPGRADE_V1 => daemon.clone(),
                _ => target_of(&arguments),
            };
            self.calls.lock().unwrap().push(Call {
                route: route.clone(),
                capability: capability.to_owned(),
                arguments: arguments.clone(),
                key,
            });
            let mut scripted = self.scripted.lock().unwrap();
            if let Some(queue) = scripted.get_mut(&(capability.to_owned(), target))
                && !queue.is_empty()
            {
                return queue.remove(0);
            }
            Dispatched::Succeeded { output: arguments }
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct FakeUpdater {
    pub(crate) requests: Mutex<Vec<HostUpdateRequest>>,
    pub(crate) rollbacks: Mutex<u32>,
    pub(crate) digest: Mutex<Option<String>>,
    pub(crate) pending_privileged: Mutex<bool>,
    pub(crate) fail_with: Mutex<Option<(String, bool)>>,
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
            if let Some(d) = self.digest.lock().unwrap().clone() {
                result["manifest_digest"] = json!(d);
            }
            if *self.pending_privileged.lock().unwrap() && !request.stage_only {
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
}

impl ReleaseLocator for FakeReleases {
    fn artifacts(&self, version: &str) -> Result<ReleaseArtifacts, String> {
        self.staged
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| format!("no release {version}"))
    }
}

pub(crate) struct World {
    pub(crate) executor: LiveConvergenceExecutor,
    pub(crate) dispatch: Arc<FakeDispatch>,
    pub(crate) updater: Arc<FakeUpdater>,
    pub(crate) releases: Arc<FakeReleases>,
    pub(crate) quarantines: Arc<QuarantineStore>,
    pub(crate) clock: Arc<ManualClock>,
}

pub(crate) fn world(dispatch: FakeDispatch) -> World {
    let dispatch = Arc::new(dispatch);
    let updater = Arc::new(FakeUpdater::default());
    let releases = Arc::new(FakeReleases::default());
    let quarantines = Arc::new(QuarantineStore::new());
    let clock = Arc::new(ManualClock::new(t0()));
    let executor = LiveConvergenceExecutor::new(
        LiveSettings {
            local_names: vec!["local".into(), "ws-1".into()],
            channel: Some("beta".into()),
            apply_daemon: true,
        },
        dispatch.clone(),
        updater.clone(),
        releases.clone(),
        quarantines.clone(),
        clock.clone(),
    );
    World {
        executor,
        dispatch,
        updater,
        releases,
        quarantines,
        clock,
    }
}

pub(crate) const DIGEST: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
pub(crate) const OTHER: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
