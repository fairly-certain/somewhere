//! The rollback journal: what this executor changed, scoped to the run, wave and target that
//! changed it, with the exact state before and after.
//!
//! A rollback undoes only a record of its own run, only when the target's active state is
//! still the record's `after` (so it never reverts a release another run applied since), and
//! removes the record only once the undo succeeded: a failed compensation keeps its record
//! for a retry and for audit. Records are kept in `rollback.json` when a directory is given.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// What a record undoes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// A local host release staged and checkpointed, not yet current: undone by discarding
    /// its pending activation.
    LocalHostStaged,
    /// A bundle upgraded here by `kernel.module.upgrade.v1`: undone by its `rollback` action.
    Bundle,
}

/// One change, keyed by `(run, wave, target)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Applied {
    pub run: String,
    pub wave: String,
    pub target: String,
    pub change: Change,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_digest: Option<String>,
    pub after_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_digest: Option<String>,
    pub applied_at: Timestamp,
    /// The last compensation that failed, kept for a retry and for audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_compensation: Option<String>,
}

fn key(run: &str, wave: &str, target: &str) -> String {
    format!("{run}/{wave}/{}", target.to_ascii_lowercase())
}

/// The journal of [`Applied`] records.
#[derive(Debug, Default)]
pub struct RollbackJournal {
    path: Option<PathBuf>,
    records: Mutex<BTreeMap<String, Applied>>,
}

impl RollbackJournal {
    /// A journal in `dir/rollback.json`, reloading the records a previous start left.
    pub fn durable(dir: &Path) -> Result<Self, String> {
        let path = dir.join("rollback.json");
        let records = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} does not read: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            path: Some(path),
            records: Mutex::new(records),
        })
    }

    fn write(&self, records: &BTreeMap<String, Applied>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(records).map_err(|e| e.to_string())?;
        sw_store::durable::replace(path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Applied>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `applied`, durably.
    pub fn record(&self, applied: Applied) -> Result<(), String> {
        let mut records = self.lock();
        records.insert(key(&applied.run, &applied.wave, &applied.target), applied);
        self.write(&records)
    }

    /// The record of `target` in `run`'s `wave`, left in place.
    pub fn get(&self, run: &str, wave: &str, target: &str) -> Option<Applied> {
        self.lock().get(&key(run, wave, target)).cloned()
    }

    /// Removes the record once its compensation succeeded.
    pub fn compensated(&self, run: &str, wave: &str, target: &str) -> Result<(), String> {
        let mut records = self.lock();
        records.remove(&key(run, wave, target));
        self.write(&records)
    }

    /// Keeps the record, noting why its compensation failed.
    pub fn compensation_failed(
        &self,
        run: &str,
        wave: &str,
        target: &str,
        why: &str,
    ) -> Result<(), String> {
        let mut records = self.lock();
        if let Some(record) = records.get_mut(&key(run, wave, target)) {
            record.failed_compensation = Some(why.to_owned());
        }
        self.write(&records)
    }

    /// Every record, for audit.
    pub fn list(&self) -> Vec<Applied> {
        self.lock().values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(run: &str, target: &str) -> Applied {
        Applied {
            run: run.into(),
            wave: "hosts_bundles".into(),
            target: target.into(),
            change: Change::Bundle,
            before_version: Some("1.1.0".into()),
            before_digest: None,
            after_version: "1.2.0".into(),
            after_digest: None,
            applied_at: super::super::fakes::t0(),
            failed_compensation: None,
        }
    }

    #[test]
    fn records_are_scoped_to_their_run_and_kept_until_compensated() {
        let dir = tempfile::tempdir().unwrap();
        let journal = RollbackJournal::durable(dir.path()).unwrap();
        journal.record(applied("op_1", "acme-core")).unwrap();
        journal.record(applied("op_2", "acme-core")).unwrap();
        assert!(journal.get("op_1", "hosts_bundles", "ACME-CORE").is_some());
        assert!(journal.get("op_1", "gateways", "acme-core").is_none());

        journal
            .compensation_failed("op_1", "hosts_bundles", "acme-core", "drain timed out")
            .unwrap();
        let reloaded = RollbackJournal::durable(dir.path()).unwrap();
        assert_eq!(
            reloaded
                .get("op_1", "hosts_bundles", "acme-core")
                .unwrap()
                .failed_compensation
                .as_deref(),
            Some("drain timed out"),
            "a failed compensation keeps its record across a restart"
        );
        reloaded
            .compensated("op_1", "hosts_bundles", "acme-core")
            .unwrap();
        let reloaded = RollbackJournal::durable(dir.path()).unwrap();
        assert!(reloaded.get("op_1", "hosts_bundles", "acme-core").is_none());
        assert!(
            reloaded.get("op_2", "hosts_bundles", "acme-core").is_some(),
            "another run's record is untouched"
        );
        assert_eq!(reloaded.list().len(), 1);
    }
}
