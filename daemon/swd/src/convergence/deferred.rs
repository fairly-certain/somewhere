//! [`ConvergenceState`]: the targets `defer_offline` set aside for wake-on-reconnect, kept on
//! disk so they outlive a daemon restart, and the `fleet.converge.halted` evidence.
//!
//! A deferred target is replayed when its peer answers again ([`ConvergenceState::wake_reconnected`],
//! which the daemon's reconnect watcher calls on a `peers` View change). Every replay first
//! reads the [`QuarantineStore`]: a release quarantined since it was deferred is never
//! replayed, and the target stays deferred with the quarantine named.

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
    /// The run's caller and channel ([`StepContext::persisted`]), so a replay acts for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<Value>,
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

/// Shared convergence state: deferred offline targets and `fleet.converge.halted` evidence.
#[derive(Debug, Default)]
pub struct ConvergenceState {
    deferred: Mutex<BTreeMap<String, DeferredTarget>>,
    halted_evidence: Mutex<Vec<Value>>,
    evidence_path: Mutex<Option<PathBuf>>,
    deferred_path: Mutex<Option<PathBuf>>,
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

    /// Defers `item`, durably when the state is durable: an error means it would not
    /// survive a restart, which the caller reports rather than claiming the deferral.
    pub fn defer(&self, item: DeferredTarget) -> Result<(), String> {
        let mut guard = self.deferred.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(item.key.clone(), item);
        self.persist(&guard)
    }

    pub fn deferred_list(&self) -> Vec<DeferredTarget> {
        self.deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// The names of the targets waiting on a reconnect.
    pub fn waiting_targets(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|d| d.wake_on_reconnect)
            .map(|d| d.target.clone())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    fn settle(&self, key: &str) -> Result<(), String> {
        let mut guard = self.deferred.lock().unwrap_or_else(PoisonError::into_inner);
        guard.remove(key);
        self.persist(&guard)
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

    /// Replays the deferred `wake_on_reconnect` targets named `target_name` now that it
    /// answers again. Each replay first reads `quarantines`: a quarantined release is never
    /// replayed. A converged target is no longer deferred; any other stays.
    pub async fn wake_reconnected(
        &self,
        executor: &dyn ConvergenceExecutor,
        quarantines: &QuarantineStore,
        target_name: &str,
    ) -> Vec<(String, Woke)> {
        let matching: Vec<DeferredTarget> = self
            .deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .filter(|d| d.wake_on_reconnect && d.target.eq_ignore_ascii_case(target_name))
            .cloned()
            .collect();
        let mut results = Vec::new();
        let mut converged_in: Option<StepContext> = None;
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
            if let Some(entry) = quarantines.active(&item.target_version) {
                results.push((item.key, Woke::Quarantined(entry.reason)));
                continue;
            }
            if let Some(why) = executor.quarantined_in_view(&item.target_version).await {
                results.push((item.key, Woke::Quarantined(why)));
                continue;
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
                TargetOutcome::Succeeded { .. } => match self.settle(&item.key) {
                    Ok(()) => {
                        converged_in = Some(ctx);
                        Woke::Converged
                    }
                    Err(e) => Woke::StillDeferred(format!(
                        "converged, but the deferral record was not cleared: {e}"
                    )),
                },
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
        if let Some(ctx) = converged_in {
            // A replayed local host was staged; its detached activation starts now.
            let finished = executor.finish(&ctx).await;
            tracing::info!(target_name, %finished, "fleet.converge: wake-on-reconnect replay finished");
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
            key: format!("hosts_bundles:{target}"),
            wave: "hosts_bundles".into(),
            target: target.into(),
            target_version: version.into(),
            manifest_digest: None,
            wake_on_reconnect: true,
            reason: "asleep".into(),
            deferred_at: t0(),
            step,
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
        assert_eq!(woke, vec![("hosts_bundles:host-3".into(), Woke::Converged)]);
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
                "hosts_bundles:host-3".into(),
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
    }
}
