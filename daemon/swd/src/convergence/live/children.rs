//! The children a convergence run submitted that have not settled, by run, kept in
//! `active_children.json` beside the run's other state when a directory is given.
//!
//! A child is recorded before its step waits on it, and with the caller it was submitted as,
//! so whatever stops the run (a halt, its own deadline, the driver aborting its future at the
//! capability's bound, or a crash) leaves a record that cancels it: the run's halt here, or
//! the next start's recovery ([`super::DaemonDispatch`]). A record is removed only once its
//! child settled or its cancellation was delivered.
//!
//! A child carried to a peer is recorded **before** it is carried, by its deterministic
//! Intent key, with no Operation yet ([`Child::pending`]): an answer lost to a deadline or a
//! crash after the peer admitted it still leaves a record, which the halt or recovery
//! resolves by its key at the peer and cancels. Once the peer answers, the pending record is
//! replaced by the child's Operation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One child that has not settled.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Child {
    /// Its Operation's ID; empty while it is [`Child::pending`].
    #[serde(default)]
    pub(crate) operation: String,
    /// The daemon that owns it, when another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    /// The caller it was submitted as ([`crate::convergence::StepContext::persisted`]), whom
    /// its cancellation acts for.
    #[serde(default)]
    pub(crate) caller: Value,
    /// The Intent key it was carried under, kept while its Operation is not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) key: Option<String>,
    /// The capability it was carried as, to find it by its key at its owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) capability: Option<String>,
    /// The Operation it was carried as a child of, which scopes its key at its owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) parent: Option<String>,
}

impl Child {
    /// Whether it was recorded before it was carried and its owner's answer never came: it
    /// is found by its key at its owner.
    pub(crate) fn pending(&self) -> bool {
        self.operation.is_empty()
    }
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

    /// Records `child` of `run`, durably; an error means a crash would orphan it. A child
    /// known by its Operation replaces the pending record of its key.
    pub(crate) fn track(&self, run: &str, child: Child) -> Result<(), String> {
        let mut live = self.lock();
        let children = live.entry(run.to_owned()).or_default();
        children.retain(|c| {
            let same_operation = !c.pending() && c.operation == child.operation;
            let same_key = c.pending() && child.key.is_some() && c.key == child.key;
            !(same_operation || same_key)
        });
        children.push(child);
        self.write(&live)
    }

    /// Removes the pending record of `key` in `run`: its owner answered, or refused it.
    pub(crate) fn untrack_key(&self, run: &str, key: &str) {
        let mut live = self.lock();
        if let Some(children) = live.get_mut(run) {
            children.retain(|c| !(c.pending() && c.key.as_deref() == Some(key)));
            if children.is_empty() {
                live.remove(run);
            }
        }
        if let Err(e) = self.write(&live) {
            tracing::warn!(%e, "fleet.converge: an answered child's pending record was not cleared");
        }
    }

    /// Removes `operation` of `run` once it settled or its cancellation was delivered.
    pub(crate) fn untrack(&self, run: &str, operation: &str) {
        let mut live = self.lock();
        if let Some(children) = live.get_mut(run) {
            children.retain(|c| c.pending() || c.operation != operation);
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
            key: None,
            capability: None,
            parent: None,
        }
    }

    fn pending(key: &str) -> Child {
        Child {
            key: Some(key.into()),
            capability: Some("host.upgrade.v1".into()),
            parent: Some("op_a".into()),
            ..child("")
        }
    }

    /// A carried child is on disk by its key before it is carried, so a crash or an abort
    /// that loses the owner's answer still leaves it to be found and cancelled; once its
    /// Operation is known, that record replaces the pending one.
    #[test]
    fn a_carried_child_is_recorded_by_its_key_before_its_operation_is_known() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = ChildLedger::durable(dir.path()).unwrap();
        ledger.track("op_a", pending("host-r-1")).unwrap();
        ledger.track("op_a", pending("host-r-2")).unwrap();
        let reloaded = ChildLedger::durable(dir.path()).unwrap();
        let recorded = reloaded.of_run("op_a");
        assert_eq!(recorded.len(), 2, "both survive a crash");
        assert!(recorded.iter().all(Child::pending));
        assert_eq!(recorded[0].key.as_deref(), Some("host-r-1"));

        // Resolved by its key: the Operation's record replaces the pending one.
        reloaded
            .track(
                "op_a",
                Child {
                    operation: "op_peer_1".into(),
                    ..pending("host-r-1")
                },
            )
            .unwrap();
        let after = ChildLedger::durable(dir.path()).unwrap().of_run("op_a");
        assert_eq!(after.len(), 2);
        assert!(after.iter().any(|c| c.operation == "op_peer_1"));
        // Untracking an Operation never removes a pending record, and the pending one
        // goes once its owner answered.
        reloaded.untrack("op_a", "");
        assert_eq!(reloaded.of_run("op_a").len(), 2);
        reloaded.untrack_key("op_a", "host-r-2");
        reloaded.untrack("op_a", "op_peer_1");
        assert!(ChildLedger::durable(dir.path()).unwrap().all().is_empty());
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
