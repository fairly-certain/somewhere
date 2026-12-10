//! The children a convergence run submitted that have not settled, by run, kept in
//! `active_children.json` beside the run's other state when a directory is given.
//!
//! A child is recorded before its step waits on it, and with the caller it was submitted as,
//! so whatever stops the run (a halt, its own deadline, the driver aborting its future at the
//! capability's bound, or a crash) leaves a record that cancels it: the run's halt here, or
//! the next start's recovery ([`super::DaemonDispatch`]). A record is removed only once its
//! child settled or its cancellation was delivered.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One child that has not settled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Child {
    /// Its Operation's ID.
    pub(crate) operation: String,
    /// The daemon that owns it, when another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    /// The caller it was submitted as ([`crate::convergence::StepContext::persisted`]), whom
    /// its cancellation acts for.
    #[serde(default)]
    pub(crate) caller: Value,
}

/// The ledger of [`Child`] records, by run.
#[derive(Debug, Default)]
pub(crate) struct ChildLedger {
    path: Option<PathBuf>,
    live: Mutex<BTreeMap<String, Vec<Child>>>,
}

impl ChildLedger {
    /// A ledger in `dir/active_children.json`, reloading what a previous start left.
    pub(crate) fn durable(dir: &Path) -> Result<Self, String> {
        let path = dir.join("active_children.json");
        let live = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} does not read: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            path: Some(path),
            live: Mutex::new(live),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<Child>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self, live: &BTreeMap<String, Vec<Child>>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(live).map_err(|e| e.to_string())?;
        sw_store::durable::replace(path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Records `child` of `run`, durably; an error means a crash would orphan it.
    pub(crate) fn track(&self, run: &str, child: Child) -> Result<(), String> {
        let mut live = self.lock();
        let children = live.entry(run.to_owned()).or_default();
        children.retain(|c| c.operation != child.operation);
        children.push(child);
        self.write(&live)
    }

    /// Removes `operation` of `run` once it settled or its cancellation was delivered.
    pub(crate) fn untrack(&self, run: &str, operation: &str) {
        let mut live = self.lock();
        if let Some(children) = live.get_mut(run) {
            children.retain(|c| c.operation != operation);
            if children.is_empty() {
                live.remove(run);
            }
        }
        if let Err(e) = self.write(&live) {
            tracing::warn!(%e, "fleet.converge: a settled child's record was not cleared");
        }
    }

    /// The children of `run` still recorded.
    pub(crate) fn of_run(&self, run: &str) -> Vec<Child> {
        self.lock().get(run).cloned().unwrap_or_default()
    }

    /// Every recorded child, with its run.
    pub(crate) fn all(&self) -> Vec<(String, Child)> {
        self.lock()
            .iter()
            .flat_map(|(run, children)| children.iter().map(|c| (run.clone(), c.clone())))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn child(op: &str) -> Child {
        Child {
            operation: op.into(),
            owner: Some("dmn_peer2".into()),
            caller: serde_json::json!({"principal": "example@local"}),
        }
    }

    #[test]
    fn children_survive_a_restart_until_they_settle_or_are_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = ChildLedger::durable(dir.path()).unwrap();
        ledger.track("op_a", child("op_1")).unwrap();
        ledger.track("op_a", child("op_1")).unwrap();
        ledger.track("op_a", child("op_2")).unwrap();
        ledger.track("op_b", child("op_3")).unwrap();
        assert_eq!(ledger.of_run("op_a").len(), 2, "a child is recorded once");

        let again = ChildLedger::durable(dir.path()).unwrap();
        assert_eq!(again.all().len(), 3, "a crash leaves every child recorded");
        again.untrack("op_a", "op_1");
        let third = ChildLedger::durable(dir.path()).unwrap();
        assert_eq!(third.of_run("op_a"), vec![child("op_2")]);
        assert_eq!(third.of_run("op_b"), vec![child("op_3")]);
    }

    #[test]
    fn an_unwritable_ledger_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = ChildLedger::durable(dir.path()).unwrap();
        #[allow(
            clippy::disallowed_methods,
            reason = "tests: the ledger file is blocked by a directory"
        )]
        std::fs::create_dir_all(dir.path().join("active_children.json")).unwrap();
        assert!(ledger.track("op_a", child("op_1")).is_err());
    }
}
