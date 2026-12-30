//! `release.quarantine.v1`: marks or clears a release version as quarantined and folds
//! `quarantine:<version>` rows into the `updates` View so `fleet.converge.v1` and peers
//! refuse deploying toxic releases (`SW_RELEASE_QUARANTINED`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::Clock;
use sw_kernel::describe::{Describe, Prerequisite};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    Receipt, SchemaDoc,
};

use super::{Verb, reason};
use crate::UpdatesError;

pub(crate) const INPUT_SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"required":["version","reason"],"properties":{"version":{"type":"string","minLength":1,"maxLength":128},"manifest_digest":{"type":"string","minLength":1,"maxLength":128},"reason":{"type":"string","minLength":1,"maxLength":512},"clear":{"type":"boolean"}}}"#;
pub(crate) const OUTPUT_SCHEMA: &str = r#"{"type":"object","properties":{"key":{"type":"string"},"version":{"type":"string"},"manifest_digest":{"type":"string"},"quarantined":{"type":"boolean"},"reason":{"type":"string"},"updated_at":{"type":"string"},"rows":{"type":"array"}}}"#;

/// A quarantined release entry tracked in memory and replicated via the `updates` View.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub reason: String,
    pub quarantined: bool,
    pub updated_at: Timestamp,
}

impl QuarantineEntry {
    /// Serializes this entry as its `quarantine:<version>` row in the `updates` View.
    pub(crate) fn view_row(&self) -> Value {
        json!({
            "key": format!("quarantine:{}", self.version),
            "kind": "quarantine",
            "version": self.version,
            "manifest_digest": self.manifest_digest,
            "quarantined": self.quarantined,
            "reason": self.reason,
            "updated_at": self.updated_at,
        })
    }
}

/// Shared quarantine registry read by `host.upgrade.v1` and `fleet.converge.v1`, kept in a
/// file when [`QuarantineStore::durable`] made it, so a quarantine outlives a restart.
#[derive(Debug, Default)]
pub struct QuarantineStore {
    entries: Mutex<BTreeMap<String, QuarantineEntry>>,
    path: Option<PathBuf>,
}

impl QuarantineStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A store kept in `path`, reloading the quarantines a previous start recorded.
    pub fn durable(path: PathBuf) -> Result<Self, String> {
        let entries = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} does not read: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Ok(Self {
            entries: Mutex::new(entries),
            path: Some(path),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, QuarantineEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self, entries: &BTreeMap<String, QuarantineEntry>) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(entries).map_err(|e| e.to_string())?;
        sw_store::durable::replace(path, &bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Records `entry`, and writes the store when it is durable. An error means the change
    /// did not reach the disk, which the caller must report: a quarantine still holds here
    /// until this daemon stops (refusing is the safe side), and a clear is not applied at all.
    pub fn try_set(&self, entry: QuarantineEntry) -> Result<(), String> {
        let mut entries = self.lock();
        let mut next = entries.clone();
        next.insert(entry.version.clone(), entry.clone());
        match self.write(&next) {
            Ok(()) => {
                *entries = next;
                Ok(())
            }
            Err(e) => {
                if entry.quarantined {
                    entries.insert(entry.version.clone(), entry);
                }
                Err(e)
            }
        }
    }

    /// Reads the durable store again and folds in every entry newer than the one held here,
    /// so a quarantine recorded on disk (by another start, or one this process lost track
    /// of) is honoured. An unreadable file is an error: the caller fails closed.
    pub fn reload(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let disk: BTreeMap<String, QuarantineEntry> = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| format!("{} does not read: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        let mut entries = self.lock();
        for (version, entry) in disk {
            let newer = entries
                .get(&version)
                .is_none_or(|held| held.updated_at < entry.updated_at);
            if newer {
                entries.insert(version, entry);
            }
        }
        Ok(())
    }

    pub fn active(&self, version: &str) -> Option<QuarantineEntry> {
        self.lock()
            .get(version)
            .filter(|entry| entry.quarantined)
            .cloned()
    }

    /// Returns an active quarantine matching either `version` or (when non-empty) `manifest_digest`,
    /// so a toxic release digest cannot slip past quarantine under a different version alias.
    pub fn active_for(
        &self,
        version: &str,
        manifest_digest: Option<&str>,
    ) -> Option<QuarantineEntry> {
        let entries = self.lock();
        if let Some(entry) = entries.get(version).filter(|entry| entry.quarantined) {
            return Some(entry.clone());
        }
        let target_digest = manifest_digest.map(str::trim).filter(|d| !d.is_empty())?;
        entries
            .values()
            .find(|entry| {
                entry.quarantined
                    && entry
                        .manifest_digest
                        .as_deref()
                        .is_some_and(|d| digests_match(d, target_digest))
            })
            .cloned()
    }

    pub fn list(&self) -> Vec<QuarantineEntry> {
        self.lock().values().cloned().collect()
    }
}

/// Case-insensitive trimmed comparison for release manifest digests (`sha256:...`).
pub(crate) fn digests_match(a: &str, b: &str) -> bool {
    let a = a.trim();
    let b = b.trim();
    !a.is_empty() && !b.is_empty() && a.eq_ignore_ascii_case(b)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseQuarantineInput {
    pub version: String,
    #[serde(default)]
    pub manifest_digest: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub clear: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseQuarantineOutput {
    pub key: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_digest: Option<String>,
    pub quarantined: bool,
    pub reason: String,
    pub updated_at: Timestamp,
    pub rows: Vec<Value>,
}

pub(crate) struct ReleaseQuarantine {
    pub(crate) store: Arc<QuarantineStore>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl Verb for ReleaseQuarantine {
    const NAME: &'static str = "release.quarantine.v1";
}

impl ReleaseQuarantine {
    fn execute_sync(&self, raw: &Value) -> Result<Receipt, EffectError> {
        let input: ReleaseQuarantineInput = serde_json::from_value(raw.clone()).map_err(|e| {
            EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                format!("invalid {} arguments: {e}", Self::NAME),
            )
        })?;
        let version = input.version.trim().to_owned();
        let reason_text = input.reason.trim().to_owned();
        if version.is_empty() || reason_text.is_empty() {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                "release.quarantine.v1 requires non-empty version and reason",
            ));
        }
        let quarantined = !input.clear.unwrap_or(false);
        let now = self.clock.now();
        let entry = QuarantineEntry {
            version: version.clone(),
            manifest_digest: input.manifest_digest.clone(),
            reason: reason_text.clone(),
            quarantined,
            updated_at: now,
        };
        // The Operation succeeds only once the quarantine is on disk: a success the next
        // start would forget is no quarantine at all.
        self.store.try_set(entry.clone()).map_err(|e| {
            EffectError::new(
                Code::Failed,
                crate::convergence::reason::SW_CONVERGE_STATE_UNWRITTEN,
                format!(
                    "release {version}'s quarantine was not written durably, so it would not outlive a restart: {e}"
                ),
            )
        })?;

        let key = format!("quarantine:{version}");
        let row = entry.view_row();
        let output_val = ReleaseQuarantineOutput {
            key,
            version: version.clone(),
            manifest_digest: input.manifest_digest,
            quarantined,
            reason: reason_text.clone(),
            updated_at: now,
            rows: vec![row],
        };
        let Value::Object(output) = serde_json::to_value(output_val).unwrap_or_default() else {
            return Err(EffectError::new(
                Code::Failed,
                reason::SW_UPDATES_ARGUMENTS,
                "failed to serialize quarantine output",
            ));
        };
        let summary = if quarantined {
            format!("Quarantined release {version}: {reason_text}.")
        } else {
            format!("Cleared quarantine for release {version}: {reason_text}.")
        };
        Ok(Receipt {
            provider: sw_core::DAEMON_PROVIDER.into(),
            native: json!({"version": version, "quarantined": quarantined}),
            output,
            summary,
            resource_generation: None,
        })
    }
}

impl Execute for ReleaseQuarantine {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move { self.execute_sync(call.arguments) })
    }
}

fn describe() -> Describe {
    Describe {
        summary: "Quarantine or unquarantine a release version in the updates View to block fleet convergence.".into(),
        use_when: Some(
            "Never directly: invoked after explicit operator approval on toxic-release evidence; read sw://views/updates.".into(),
        ),
        avoid_when: Some("The rollback came from a local host disk or ENOSPC fault rather than a toxic release.".into()),
        prerequisites: vec![Prerequisite {
            name: "rollback or fleet.converge.halted evidence identifies the release version".into(),
            detail: Some("Read sw://views/updates or sw://views/evidence before quarantining.".into()),
        }],
        example: Some(json!({
            "version": "v0.44.1",
            "reason": "Wave 1 gateway health check failed after upgrade",
            "clear": false
        })),
        arguments: sw_kernel::describe::arguments(&[
            ("version", "Release version string to quarantine or clear."),
            ("manifest_digest", "Optional sha256:<64-hex> manifest digest."),
            ("reason", "Operator or triage reason for quarantining this release."),
            ("clear", "When true, lift the quarantine for this version."),
        ]),
        cli: None,
    }
}

pub(crate) fn capability_name() -> Result<CapabilityName, UpdatesError> {
    CapabilityName::new(ReleaseQuarantine::NAME)
        .map_err(|e| UpdatesError::Failed(format!("release.quarantine.v1: {e}")))
}

pub(super) fn register(
    composer: &mut sw_core::Composer,
    store: Arc<QuarantineStore>,
    clock: Arc<dyn Clock>,
) -> Result<CapabilityName, UpdatesError> {
    let bad =
        |e: &dyn std::fmt::Display| UpdatesError::Failed(format!("release.quarantine.v1: {e}"));
    let name = capability_name()?;
    let mut decl = CapabilityDecl::new(
        name.clone(),
        SchemaDoc::parse(INPUT_SCHEMA).map_err(|e| bad(&e))?,
        SchemaDoc::parse(OUTPUT_SCHEMA).map_err(|e| bad(&e))?,
        Effect::IdempotentWrite(Arc::new(ReleaseQuarantine { store, clock })),
        sw_core::DAEMON_PROVIDER,
    );
    decl.timeout = SignedDuration::from_secs(10);
    decl.describe = describe();
    decl.publishes = vec![super::VIEW.into(), "operation".into()];
    composer.daemon_capability(decl);
    Ok(name)
}

#[cfg(test)]
mod tests {
    use sw_compute::ManualClock;

    use super::*;

    fn at(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn entry(version: &str, quarantined: bool, when: &str) -> QuarantineEntry {
        QuarantineEntry {
            version: version.into(),
            manifest_digest: None,
            reason: "halted".into(),
            quarantined,
            updated_at: at(when),
        }
    }

    #[test]
    fn a_quarantine_that_does_not_reach_the_disk_fails_the_operation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quarantine.json");
        #[allow(
            clippy::disallowed_methods,
            reason = "tests: the quarantine file is blocked by a directory"
        )]
        std::fs::create_dir_all(&path).unwrap();
        let store = Arc::new(QuarantineStore::durable(dir.path().join("q.json")).unwrap());
        let blocked = Arc::new(QuarantineStore {
            entries: Mutex::default(),
            path: Some(path),
        });
        let verb = ReleaseQuarantine {
            store: blocked.clone(),
            clock: Arc::new(ManualClock::new(at("2026-12-10T09:00:00Z"))),
        };
        let err = verb
            .execute_sync(&json!({"version": "v0.47.0", "reason": "toxic"}))
            .expect_err("an unwritten quarantine is not a success");
        assert_eq!(
            err.reason,
            crate::convergence::reason::SW_CONVERGE_STATE_UNWRITTEN
        );
        assert!(
            blocked.active("v0.47.0").is_some(),
            "it still refuses here until this daemon stops"
        );
        // A clear that does not reach the disk is not applied either.
        assert!(
            blocked
                .try_set(entry("v0.47.0", false, "2026-12-10T10:00:00Z"))
                .is_err()
        );
        assert!(blocked.active("v0.47.0").is_some());

        let verb = ReleaseQuarantine {
            store: store.clone(),
            clock: Arc::new(ManualClock::new(at("2026-12-10T09:00:00Z"))),
        };
        verb.execute_sync(&json!({"version": "v0.47.0", "reason": "toxic"}))
            .expect("written");
        assert!(
            QuarantineStore::durable(dir.path().join("q.json"))
                .unwrap()
                .active("v0.47.0")
                .is_some()
        );
    }

    #[test]
    fn a_reload_folds_in_newer_quarantines_from_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quarantine.json");
        let held = QuarantineStore::durable(path.clone()).unwrap();
        held.try_set(entry("v0.46.0", true, "2026-12-10T09:00:00Z"))
            .unwrap();
        // Another writer records a quarantine and clears an older one on disk.
        let other = QuarantineStore::durable(path).unwrap();
        other
            .try_set(entry("v0.47.0", true, "2026-12-10T09:30:00Z"))
            .unwrap();
        other
            .try_set(entry("v0.46.0", false, "2026-12-10T10:00:00Z"))
            .unwrap();
        assert!(held.active("v0.47.0").is_none());
        held.reload().unwrap();
        assert!(held.active("v0.47.0").is_some());
        assert!(held.active("v0.46.0").is_none(), "the newer clear wins");
    }

    #[test]
    fn active_for_matches_quarantined_manifest_digest_across_version_aliases() {
        let store = QuarantineStore::new();
        let digest = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        store
            .try_set(QuarantineEntry {
                version: "v0.47.0".into(),
                manifest_digest: Some(digest.into()),
                reason: "canary soak failed".into(),
                quarantined: true,
                updated_at: at("2026-12-27T17:00:00Z"),
            })
            .unwrap();
        assert!(store.active("v0.47.0-alias").is_none());
        let hit = store
            .active_for("v0.47.0-alias", Some(&digest.to_ascii_uppercase()))
            .expect("digest alias must be blocked");
        assert_eq!(hit.version, "v0.47.0");
        assert!(store.active_for("v0.47.0-alias", Some("")).is_none());
        assert!(
            store
                .active_for("v0.47.0-alias", Some("sha256:0000"))
                .is_none()
        );
        // Clearing the quarantine releases the digest block too.
        store
            .try_set(QuarantineEntry {
                version: "v0.47.0".into(),
                manifest_digest: Some(digest.into()),
                reason: "resolved".into(),
                quarantined: false,
                updated_at: at("2026-12-27T17:10:00Z"),
            })
            .unwrap();
        assert!(store.active_for("v0.47.0-alias", Some(digest)).is_none());
    }
}
