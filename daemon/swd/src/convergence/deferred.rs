//! [`ConvergenceState`]: the targets `defer_offline` set aside for wake-on-reconnect, kept on
//! disk so they outlive a daemon restart, and the `fleet.converge.halted` evidence.
//!
//! A deferred target is replayed when its peer answers again ([`ConvergenceState::wake_reconnected`],
//! which the daemon's reconnect watcher calls on a `peers` View change). Every replay first
//! reads the [`QuarantineStore`]: a release quarantined since it was deferred is never
//! replayed, and the target stays deferred with the quarantine named.
//!
//! A record is keyed by its run, wave and target ([`DeferredTarget::key_of`]), so a newer run's
//! deferral of the same target is never overwritten or removed by an older one's replay. A
//! run's deferrals are written `held` while it executes, so no replay can act on them (or
//! finish the run) before it settles: the run publishes them when it succeeds
//! ([`ConvergenceState::publish_run`]) and discards them when it halts
//! ([`ConvergenceState::discard_run`]). A record names the executor kind that deferred it, and
//! only an executor of that kind replays it: a simulated executor never consumes a live
//! deferral.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::context::StepContext;
use super::{ConvergenceExecutor, TargetOutcome};
use crate::updates::QuarantineStore;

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
    /// The run's caller, delegation and channel ([`StepContext::persisted`]), so a replay
    /// acts for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<Value>,
    /// The run that deferred it; a record written before runs were named has none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub run: String,
    /// Written while its run still executes: not replayed until the run settles and
    /// publishes it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
    /// The executor kind that deferred it (`live`, `simulated`); only that kind replays it.
    /// A record written before kinds were named is a live one.
    #[serde(default = "live_kind")]
    pub executor: String,
}

fn live_kind() -> String {
    "live".to_owned()
}

impl DeferredTarget {
    /// The record key of `target` in `run`'s `wave`.
    pub fn key_of(run: &str, wave: &str, target: &str) -> String {
        format!("{run}/{wave}:{}", target.to_ascii_lowercase())
    }

    fn replayable(&self) -> bool {
        self.wake_on_reconnect && !self.held
    }
}

/// What a wake did with one deferred target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Woke {
    /// It converged and is no longer deferred.
    Converged,
    /// It did not converge and stays deferred: why.
    StillDeferred(String),
    /// Its release is quarantined now: it was not replayed and stays deferred.
    Quarantined(String),
}

/// Shared convergence state: deferred offline targets, `fleet.converge.halted` evidence, and
/// the halts of runs stopped before they returned, which the daemon's reconnect watcher runs
/// ([`ConvergenceState::run_pending_halts`]).
#[derive(Debug, Default)]
pub struct ConvergenceState {
    deferred: Mutex<BTreeMap<String, DeferredTarget>>,
    halted_evidence: Mutex<Vec<Value>>,
    evidence_path: Mutex<Option<PathBuf>>,
    deferred_path: Mutex<Option<PathBuf>>,
    pending_halts: Mutex<Vec<StepContext>>,
    halt_requested: tokio::sync::Notify,
    peer_release: Mutex<Option<super::peer_release::PeerReleasePublisher>>,
}

impl ConvergenceState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_evidence_path(path: impl AsRef<Path>) -> Self {
        let state = Self::default();
        state.set_evidence_path(Some(path.as_ref().to_path_buf()));
        state
    }

    /// A state whose deferred targets live in `dir/deferred.json` and evidence in
    /// `dir/halted.jsonl`, reloading the deferred targets a previous start left there.
    pub fn durable(dir: &Path) -> Result<Self, String> {
        let state = Self::with_evidence_path(dir.join("halted.jsonl"));
        let path = dir.join("deferred.json");
        let loaded: BTreeMap<String, DeferredTarget> = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} does not read: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        *state
            .deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = loaded;
        *state
            .deferred_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(path);
        Ok(state)
    }

    pub fn set_evidence_path(&self, path: Option<PathBuf>) {
        *self
            .evidence_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = path;
    }

    pub(crate) fn set_peer_release(&self, publisher: super::peer_release::PeerReleasePublisher) {
        *self
            .peer_release
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(publisher);
    }

    pub(crate) fn peer_release(&self) -> Option<super::peer_release::PeerReleasePublisher> {
        self.peer_release
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Writes the deferred targets to disk when the state is durable.
    fn persist(&self, deferred: &BTreeMap<String, DeferredTarget>) -> Result<(), String> {
        let path = self
            .deferred_path
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(path) = path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(deferred).map_err(|e| e.to_string())?;
        sw_store::durable::replace(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Applies `change` to a copy of the deferred targets, writes the copy to disk when the
    /// state is durable and `change` changed anything, and only then makes it the state: a
    /// failed write leaves memory as the disk has it, so nothing becomes replayable (or is
    /// dropped) in memory that a restart would not see.
    fn commit(
        &self,
        change: impl FnOnce(&mut BTreeMap<String, DeferredTarget>) -> bool,
    ) -> Result<(), String> {
        let mut guard = self.deferred.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = guard.clone();
        if !change(&mut next) {
            return Ok(());
        }
        self.persist(&next)?;
        *guard = next;
        Ok(())
    }

    /// Defers `item`, durably when the state is durable: an error means it would not
    /// survive a restart, which the caller reports rather than claiming the deferral.
    pub fn defer(&self, item: DeferredTarget) -> Result<(), String> {
        self.commit(|deferred| {
            deferred.insert(item.key.clone(), item);
            true
        })
    }

    pub fn deferred_list(&self) -> Vec<DeferredTarget> {
        self.deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// The names of the targets waiting on a reconnect: a held record waits on its run.
    pub fn waiting_targets(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|d| d.replayable())
            .map(|d| d.target.clone())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// Makes `run`'s held deferrals replayable, now that the run settled successfully. They
    /// become replayable in memory only once that is on disk.
    pub fn publish_run(&self, run: &str) -> Result<(), String> {
        self.commit(|deferred| {
            let mut changed = false;
            for item in deferred.values_mut().filter(|d| d.held && d.run == run) {
                item.held = false;
                changed = true;
            }
            changed
        })
    }

    /// Drops `run`'s held deferrals: the run halted, so nothing of it is replayed.
    pub fn discard_run(&self, run: &str) -> Result<(), String> {
        self.commit(|deferred| {
            let before = deferred.len();
            deferred.retain(|_, d| !(d.held && d.run == run));
            deferred.len() != before
        })
    }

    /// Removes exactly the record that was replayed: the same key, run and deferral time, so
    /// a newer deferral written since is kept.
    fn settle(&self, replayed: &DeferredTarget) -> Result<(), String> {
        self.commit(|deferred| {
            let same = deferred.get(&replayed.key).is_some_and(|held| {
                held.run == replayed.run && held.deferred_at == replayed.deferred_at
            });
            if same {
                deferred.remove(&replayed.key);
            }
            same
        })
    }

    /// Asks for `ctx`'s run to be halted: a run whose future was dropped before it returned
    /// (the driver aborted or cancelled it) cannot await its own halt.
    pub(crate) fn request_halt(&self, ctx: StepContext) {
        self.pending_halts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ctx);
        self.halt_requested.notify_one();
    }

    /// Resolves once a halt was requested since the last [`Self::run_pending_halts`].
    pub(crate) async fn halt_requested(&self) {
        self.halt_requested.notified().await;
    }

    /// Halts every run whose halt was requested: its children still running are cancelled
    /// and the activations it staged discarded. Answers the runs it halted.
    pub async fn run_pending_halts(&self, executor: &dyn ConvergenceExecutor) -> Vec<String> {
        let pending = std::mem::take(
            &mut *self
                .pending_halts
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let mut halted = Vec::new();
        for ctx in pending {
            let answer = executor.halt(&ctx).await;
            tracing::warn!(run = %ctx.run, %answer, "fleet.converge: a run stopped before it returned was halted");
            halted.push(ctx.run);
        }
        halted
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
        let Some(path) = path else {
            return;
        };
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
            if let Err(e) = sw_store::durable::replace(&path, &buf) {
                tracing::warn!(%e, path = %path.display(), "fleet.converge: halted evidence was not written");
            }
        }
    }

    /// Replays the published `wake_on_reconnect` targets named `target_name` that
    /// `executor`'s kind deferred, now that it answers again. Each replay first reads
    /// `quarantines`: a quarantined release is never replayed. A converged target is no
    /// longer deferred, and only its own staged activation is started; any other stays.
    pub async fn wake_reconnected(
        &self,
        executor: &dyn ConvergenceExecutor,
        quarantines: &QuarantineStore,
        target_name: &str,
    ) -> Vec<(String, Woke)> {
        let kind = executor.executor_kind();
        let matching: Vec<DeferredTarget> = self
            .deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|d| {
                d.replayable() && d.executor == kind && d.target.eq_ignore_ascii_case(target_name)
            })
            .cloned()
            .collect();
        let mut results = Vec::new();
        // The durable store is the authority: read again before any replay, failing closed.
        let durable = quarantines.reload();
        for item in matching {
            if let Err(e) = &durable {
                results.push((
                    item.key,
                    Woke::StillDeferred(format!(
                        "the durable quarantine store does not read ({e}), so no release is replayed"
                    )),
                ));
                continue;
            }
            if let Some(entry) =
                quarantines.active_for(&item.target_version, item.manifest_digest.as_deref())
            {
                results.push((item.key, Woke::Quarantined(entry.reason)));
                continue;
            }
            match executor
                .quarantined_in_view(&item.target_version, item.manifest_digest.as_deref())
                .await
            {
                Ok(None) => {}
                Ok(Some(why)) => {
                    results.push((item.key, Woke::Quarantined(why)));
                    continue;
                }
                // A quarantine this replay cannot read may still hold: fail closed.
                Err(e) => {
                    results.push((
                        item.key,
                        Woke::StillDeferred(format!(
                            "{e}, so no release is replayed until its quarantines can be read"
                        )),
                    ));
                    continue;
                }
            }
            let Some(ctx) = item
                .step
                .as_ref()
                .and_then(|s| StepContext::replayed(s, &item.wave))
            else {
                results.push((
                    item.key,
                    Woke::StillDeferred(
                        "the deferral names no caller to act for; converge the target again".into(),
                    ),
                ));
                continue;
            };
            // A grant that ended is never widened to the principal acting alone; one revoked
            // before its expiry is refused where the replay is admitted (here, and by the
            // federation proxy for a peer).
            if executor
                .now()
                .is_some_and(|now| ctx.delegation_expired(now))
            {
                results.push((
                    item.key,
                    Woke::StillDeferred(format!(
                        "the grant {} acted under has expired; grant the run again, then converge the target",
                        ctx.principal
                    )),
                ));
                continue;
            }
            let digest = item.manifest_digest.as_deref();
            let (target, version) = (item.target.as_str(), item.target_version.as_str());
            let outcome = match item.wave.as_str() {
                "canary" | "hosts_bundles" => {
                    executor
                        .upgrade_host(&ctx, target, version, digest, false)
                        .await
                }
                "gateways" => {
                    executor
                        .upgrade_gateway(&ctx, target, version, digest)
                        .await
                }
                "sandboxes" => {
                    executor
                        .upgrade_sandbox(&ctx, target, version, digest)
                        .await
                }
                other => TargetOutcome::Failed {
                    reason: super::reason::SW_CONVERGE_UNSUPPORTED,
                    message: format!("a deferred {other} target cannot be replayed"),
                },
            };
            let woke = match outcome {
                TargetOutcome::Succeeded { .. } => {
                    // Only this target's own staged activation starts: the rest of its run,
                    // and its rollback records, are not this replay's. The deferral is
                    // removed only once that finished without failing.
                    let finished = executor.finish_target(&ctx, target).await;
                    if finished.get("activation_failed").and_then(Value::as_bool) == Some(true) {
                        tracing::warn!(target_name, %finished, "fleet.converge: a wake-on-reconnect replay's activation failed");
                        Woke::StillDeferred(format!(
                            "converged, but its staged activation failed, so it stays deferred: {finished}"
                        ))
                    } else {
                        match self.settle(&item) {
                            Ok(()) => {
                                tracing::info!(target_name, %finished, "fleet.converge: wake-on-reconnect replay finished");
                                Woke::Converged
                            }
                            Err(e) => Woke::StillDeferred(format!(
                                "converged, but the deferral record was not cleared: {e}"
                            )),
                        }
                    }
                }
                TargetOutcome::DeferredOffline { reason }
                | TargetOutcome::RetryableError {
                    message: reason, ..
                }
                | TargetOutcome::Failed {
                    message: reason, ..
                } => Woke::StillDeferred(reason),
            };
            results.push((item.key, woke));
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convergence::context::test_context;
    use crate::convergence::live::Dispatched;
    use crate::convergence::live::fakes::{FakeDispatch, t0, world};
    use crate::updates::QuarantineEntry;

    fn deferred(target: &str, version: &str, step: Option<Value>) -> DeferredTarget {
        DeferredTarget {
            key: DeferredTarget::key_of("op_test_run", "hosts_bundles", target),
            wave: "hosts_bundles".into(),
            target: target.into(),
            target_version: version.into(),
            manifest_digest: None,
            wake_on_reconnect: true,
            reason: "asleep".into(),
            deferred_at: t0(),
            step,
            run: "op_test_run".into(),
            held: false,
            executor: "live".into(),
        }
    }

    #[tokio::test]
    async fn deferred_targets_survive_a_restart_and_replay_as_their_caller() {
        let dir = tempfile::tempdir().unwrap();
        let caller = test_context().with_channel(Some("beta".into()));
        {
            let state = ConvergenceState::durable(dir.path()).unwrap();
            state
                .defer(deferred("host-3", "v0.47.0", Some(caller.persisted())))
                .unwrap();
        }
        let state = ConvergenceState::durable(dir.path()).unwrap();
        assert_eq!(state.waiting_targets(), vec!["host-3"]);

        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert_eq!(
            woke,
            vec![(
                DeferredTarget::key_of("op_test_run", "hosts_bundles", "host-3"),
                Woke::Converged
            )]
        );
        let calls = w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
        assert_eq!(calls[0].ctx.principal, caller.principal);
        assert_eq!(
            calls[0].ctx.parent, None,
            "a replay is a root under its caller"
        );
        assert_eq!(calls[0].arguments["channel"], "beta");
        assert!(
            ConvergenceState::durable(dir.path())
                .unwrap()
                .deferred_list()
                .is_empty(),
            "the cleared deferral is cleared on disk too"
        );
    }

    #[tokio::test]
    async fn a_quarantined_release_is_never_replayed() {
        let state = ConvergenceState::new();
        state
            .defer(deferred(
                "host-3",
                "v0.47.0",
                Some(test_context().persisted()),
            ))
            .unwrap();
        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        w.quarantines
            .try_set(QuarantineEntry {
                version: "v0.47.0".into(),
                manifest_digest: None,
                reason: "halted at canary".into(),
                quarantined: true,
                updated_at: t0(),
            })
            .unwrap();
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert_eq!(
            woke,
            vec![(
                DeferredTarget::key_of("op_test_run", "hosts_bundles", "host-3"),
                Woke::Quarantined("halted at canary".into())
            )]
        );
        assert!(w.dispatch.calls().is_empty());
        assert_eq!(state.deferred_list().len(), 1, "it stays deferred");
    }

    #[tokio::test]
    async fn a_release_quarantined_on_disk_or_in_the_updates_view_is_never_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quarantine.json");
        let state = ConvergenceState::new();
        state
            .defer(deferred(
                "host-3",
                "v0.47.0",
                Some(test_context().persisted()),
            ))
            .unwrap();
        let held = QuarantineStore::durable(path.clone()).unwrap();
        // Another start recorded the quarantine on disk after this store loaded.
        QuarantineStore::durable(path)
            .unwrap()
            .try_set(QuarantineEntry {
                version: "v0.47.0".into(),
                manifest_digest: None,
                reason: "halted on disk".into(),
                quarantined: true,
                updated_at: t0(),
            })
            .unwrap();
        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        let woke = state.wake_reconnected(&w.executor, &held, "host-3").await;
        assert!(
            matches!(&woke[0].1, Woke::Quarantined(why) if why == "halted on disk"),
            "{woke:?}"
        );

        // Only the updates View holds it (a peer's fold): still never replayed.
        let w = world(
            FakeDispatch::default()
                .with_peer("host-3", "dmn_peer3")
                .with_rows(
                    crate::updates::VIEW,
                    vec![serde_json::json!({"kind": "quarantine", "version": "0.47.0", "quarantined": true, "reason": "folded by a peer"})],
                ),
        );
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert!(
            matches!(&woke[0].1, Woke::Quarantined(why) if why == "folded by a peer"),
            "{woke:?}"
        );
        assert!(w.dispatch.calls().is_empty());

        // An unreadable durable store fails closed.
        let bad = dir.path().join("bad.json");
        #[allow(
            clippy::disallowed_methods,
            reason = "tests: a quarantine file that does not read"
        )]
        std::fs::write(&bad, b"not json").unwrap();
        let unreadable = QuarantineStore::durable(dir.path().join("fresh.json")).unwrap();
        #[allow(
            clippy::disallowed_methods,
            reason = "tests: the store's file is corrupted after it loaded"
        )]
        std::fs::copy(&bad, dir.path().join("fresh.json")).unwrap();
        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        let woke = state
            .wake_reconnected(&w.executor, &unreadable, "host-3")
            .await;
        assert!(
            matches!(&woke[0].1, Woke::StillDeferred(why) if why.contains("does not read")),
            "{woke:?}"
        );
        assert!(w.dispatch.calls().is_empty());
        assert_eq!(state.deferred_list().len(), 1);
    }

    #[tokio::test]
    async fn a_target_still_offline_or_without_a_caller_stays_deferred() {
        let state = ConvergenceState::new();
        state
            .defer(deferred(
                "host-3",
                "v0.47.0",
                Some(test_context().persisted()),
            ))
            .unwrap();
        state.defer(deferred("host-4", "v0.47.0", None)).unwrap();
        let w = world(
            FakeDispatch::default()
                .with_peer("host-3", "dmn_peer3")
                .with_peer("host-4", "dmn_peer4"),
        );
        w.dispatch.script(
            sw_names::HOST_UPGRADE_V1,
            "dmn_peer3",
            vec![Dispatched::Unreachable {
                message: "still asleep".into(),
            }],
        );
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert!(matches!(&woke[0].1, Woke::StillDeferred(why) if why.contains("still asleep")));
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-4")
            .await;
        assert!(matches!(&woke[0].1, Woke::StillDeferred(why) if why.contains("no caller")));
        assert_eq!(state.deferred_list().len(), 2);
    }

    fn of_run(run: &str, target: &str, held: bool) -> DeferredTarget {
        let mut ctx = test_context();
        ctx.run = run.into();
        DeferredTarget {
            key: DeferredTarget::key_of(run, "hosts_bundles", target),
            run: run.into(),
            held,
            step: Some(ctx.persisted()),
            ..deferred(target, "v0.47.0", None)
        }
    }

    #[tokio::test]
    async fn a_running_runs_deferral_is_held_until_it_settles() {
        let state = ConvergenceState::new();
        state.defer(of_run("op_a", "host-3", true)).unwrap();
        assert!(
            state.waiting_targets().is_empty(),
            "a held deferral waits on its run"
        );
        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        assert!(
            state
                .wake_reconnected(&w.executor, &w.quarantines, "host-3")
                .await
                .is_empty()
        );
        assert!(w.dispatch.calls().is_empty(), "nothing replayed mid-run");

        state.publish_run("op_a").unwrap();
        assert_eq!(state.waiting_targets(), vec!["host-3"]);

        state.defer(of_run("op_b", "host-4", true)).unwrap();
        state.discard_run("op_b").unwrap();
        assert_eq!(
            state.deferred_list().len(),
            1,
            "a halted run's held deferral is dropped, a published one kept"
        );
        state.discard_run("op_a").unwrap();
        assert_eq!(state.deferred_list().len(), 1, "a published one is kept");
    }

    #[tokio::test]
    async fn a_replay_finishes_only_its_own_target_and_keeps_newer_deferrals() {
        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        // The same run staged this host, which has not been activated yet.
        let mut run = test_context();
        run.run = "op_a".into();
        let staged = w
            .executor
            .upgrade_host(&run.step("canary", 0), "local", "v0.47.0", None, false)
            .await;
        assert!(
            matches!(staged, TargetOutcome::Succeeded { .. }),
            "{staged:?}"
        );

        let state = ConvergenceState::new();
        state.defer(of_run("op_a", "host-3", false)).unwrap();
        // A newer run deferred the same target and still runs.
        state.defer(of_run("op_b", "host-3", true)).unwrap();
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert_eq!(
            woke,
            vec![(
                DeferredTarget::key_of("op_a", "hosts_bundles", "host-3"),
                Woke::Converged
            )]
        );
        assert!(
            w.launcher.launched.lock().unwrap().is_empty(),
            "the replay never launches the rest of its run's activations"
        );
        assert_eq!(
            w.executor
                .pending_activation("op_a", "local")
                .unwrap()
                .state,
            "staged_pending_activation"
        );
        let left = state.deferred_list();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].run, "op_b", "the newer deferral is kept");
    }

    #[tokio::test]
    async fn a_simulated_executor_never_consumes_a_live_deferral() {
        let state = ConvergenceState::new();
        state.defer(of_run("op_a", "host-3", false)).unwrap();
        let simulated = crate::convergence::DefaultConvergenceExecutor {
            experimental_enabled: true,
        };
        let quarantines = QuarantineStore::new();
        assert!(
            state
                .wake_reconnected(&simulated, &quarantines, "host-3")
                .await
                .is_empty()
        );
        assert_eq!(state.deferred_list().len(), 1, "the live deferral is kept");
        // A record from before kinds were named reads as live.
        let old: DeferredTarget = serde_json::from_value(serde_json::json!({
            "key": "hosts_bundles:host-3", "wave": "hosts_bundles", "target": "host-3",
            "target_version": "v0.47.0", "wake_on_reconnect": true, "reason": "asleep",
            "deferred_at": t0(),
        }))
        .unwrap();
        assert_eq!(old.executor, "live");
        assert!(!old.held);
    }

    #[tokio::test]
    async fn a_replay_under_an_expired_grant_stays_deferred() {
        let mut ctx = test_context();
        ctx.principal = sw_kernel::Principal::Agent {
            harness: "claude".into(),
            run: "run-1".into(),
        };
        ctx.delegation = Some(sw_kernel::Delegation {
            for_person: sw_kernel::Principal::Person("example@local".into()),
            ceiling: "converge".into(),
            expires: "2026-12-10T10:00:00Z".parse().unwrap(),
            granted_by: sw_kernel::DecisionId::from_parts(t0(), 7),
            proxy: None,
            compute_allowance: None,
        });
        let state = ConvergenceState::new();
        let item = deferred("host-3", "v0.47.0", Some(ctx.persisted()));
        state.defer(item.clone()).unwrap();
        let w = world(FakeDispatch::default().with_peer("host-3", "dmn_peer3"));
        // While the grant is in force the replay carries it.
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert_eq!(woke[0].1, Woke::Converged);
        let calls = w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1);
        assert_eq!(calls[0].ctx.delegation, ctx.delegation);
        let calls_before = calls.len();

        // Once it ended, the replay is refused rather than run as the agent alone.
        state.defer(item).unwrap();
        w.clock.set("2026-12-10T10:00:00Z".parse().unwrap());
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert!(
            matches!(&woke[0].1, Woke::StillDeferred(why) if why.contains("expired")),
            "{woke:?}"
        );
        assert_eq!(
            w.dispatch.calls_to(sw_names::HOST_UPGRADE_V1).len(),
            calls_before
        );
        assert_eq!(state.deferred_list().len(), 1);
    }

    #[test]
    fn an_unwritable_deferral_is_an_error_not_a_silent_loss() {
        let dir = tempfile::tempdir().unwrap();
        let state = ConvergenceState::durable(dir.path()).unwrap();
        #[allow(
            clippy::disallowed_methods,
            reason = "tests: the deferral file is blocked by a directory"
        )]
        std::fs::create_dir_all(dir.path().join("deferred.json")).unwrap();
        assert!(state.defer(deferred("host-3", "v0.47.0", None)).is_err());
        assert!(
            state.deferred_list().is_empty(),
            "a deferral not on disk is not in memory either"
        );
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "tests: the deferral file is swapped for a directory to fail its write"
    )]
    fn a_publish_that_cannot_be_written_leaves_nothing_replayable_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let state = ConvergenceState::durable(dir.path()).unwrap();
        let mut item = deferred("host-3", "v0.47.0", Some(test_context().persisted()));
        item.held = true;
        state.defer(item).unwrap();
        assert!(
            state.waiting_targets().is_empty(),
            "held while the run runs"
        );
        let file = dir.path().join("deferred.json");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir_all(&file).unwrap();
        assert!(state.publish_run("op_test_run").is_err());
        assert!(
            state.waiting_targets().is_empty(),
            "the failed publish made nothing replayable"
        );
        assert!(state.deferred_list()[0].held);
    }

    #[tokio::test]
    async fn an_unreadable_updates_view_blocks_the_replay() {
        let state = ConvergenceState::new();
        state
            .defer(deferred(
                "host-3",
                "v0.47.0",
                Some(test_context().persisted()),
            ))
            .unwrap();
        let dispatch = FakeDispatch::default().with_peer("host-3", "dmn_peer3");
        dispatch
            .unreadable
            .lock()
            .unwrap()
            .insert(crate::updates::VIEW.to_owned());
        let w = world(dispatch);
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "host-3")
            .await;
        assert!(
            matches!(&woke[0].1, Woke::StillDeferred(why) if why.contains("cannot be read")),
            "{woke:?}"
        );
        assert!(w.dispatch.calls().is_empty(), "nothing was replayed");
        assert_eq!(state.deferred_list().len(), 1, "it stays deferred");
    }

    #[tokio::test]
    async fn a_replay_whose_activation_fails_stays_deferred() {
        let dir = tempfile::tempdir().unwrap();
        let state = ConvergenceState::new();
        let mut item = deferred("local", "v0.47.0", Some(test_context().persisted()));
        item.key = DeferredTarget::key_of("op_test_run", "hosts_bundles", "local");
        state.defer(item).unwrap();
        let w = crate::convergence::live::fakes::world_in(
            FakeDispatch::default(),
            Some(dir.path().to_path_buf()),
        );
        *w.launcher.fail.lock().unwrap() = true;
        let woke = state
            .wake_reconnected(&w.executor, &w.quarantines, "local")
            .await;
        assert!(
            matches!(&woke[0].1, Woke::StillDeferred(why) if why.contains("activation failed")),
            "{woke:?}"
        );
        assert_eq!(state.deferred_list().len(), 1, "the deferral is kept");
        assert_eq!(state.waiting_targets(), vec!["local"]);
    }
}
