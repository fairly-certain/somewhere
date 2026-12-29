//! Immutable refresh manifests, remote observations, and freshness evaluation.

use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_machined_core::fs::{read_regular_bounded, sha256_hex, write_atomic};
use sw_machined_core::{CoreError, CoreResult};

use super::MAX_REFRESH_STATE_BYTES;
use crate::inputs::{BuildReceipt, Revision};
use crate::is_id32;

/// Provenance of the database carried into a refreshed generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseProvenance {
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loaded_at: Option<Timestamp>,
    pub captured_at: Timestamp,
    pub source_generation: String,
    pub engine: String,
    pub schema: String,
}

/// Immutable refresh evidence keyed by native generation ID (`baserefresh.Manifest`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshManifest {
    pub schema: u32,
    pub generation_id: String,
    pub parent: String,
    pub refreshed_at: Timestamp,
    pub repositories: Vec<Revision>,
    #[serde(default)]
    pub builds: Vec<BuildReceipt>,
    pub companion_sha256: String,
    pub provision_sha256: String,
    pub toolchain_sha256: String,
    pub sw_version: String,
    pub database: DatabaseProvenance,
    pub smoke_check: String,
}

impl RefreshManifest {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != 1
            || !is_id32(&self.generation_id)
            || !is_id32(&self.parent)
            || self.repositories.is_empty()
        {
            return Err(CoreError::invalid(
                "SW_REFRESH_MANIFEST_INVALID",
                "invalid retained refresh manifest",
            ));
        }
        Ok(())
    }

    pub fn digest(&self) -> CoreResult<String> {
        self.validate()?;
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }

    /// Saves immutable manifest bytes atomically; refuses overwriting different evidence.
    pub fn save_immutable(&self, path: &Path) -> CoreResult<()> {
        let digest = self.digest()?;
        if path.exists() {
            let raw = read_regular_bounded(path, MAX_REFRESH_STATE_BYTES)?;
            let existing: Self = crate::decode_single_json(&raw, "SW_REFRESH_MANIFEST_JSON")?;
            if existing.digest()? != digest {
                return Err(CoreError::invalid(
                    "SW_REFRESH_MANIFEST_CONFLICT",
                    "generation already has different immutable refresh evidence",
                ));
            }
            return Ok(());
        }
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        write_atomic(path, &bytes, 0o400, 0o700)
    }
}

/// Remote head freshness observation (`baserefresh.Observation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteObservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_successful_at: Option<Timestamp>,
    pub generation_id: String,
    pub manifest_sha256: String,
    pub checked_at: Timestamp,
    pub total_repositories: usize,
    pub changed: usize,
    pub unavailable: usize,
}

/// Summarized base refresh state and freshness verdict (`baserefresh.Summary`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshSummary {
    pub generation_id: String,
    pub source_kind: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl RemoteObservation {
    /// Evaluates freshness status at `now` against `expiry` without reading the host clock.
    pub fn evaluate_state(&self, now: Timestamp, expiry: Duration) -> &'static str {
        let secs = i64::try_from(expiry.as_secs()).unwrap_or(i64::MAX);
        let Ok(span) = jiff::Span::new().try_seconds(secs) else {
            return "not checked";
        };
        let Ok(expires_at) = self.checked_at.checked_add(span) else {
            return "not checked";
        };
        if now > expires_at {
            "not checked"
        } else if self.unavailable == self.total_repositories && self.total_repositories > 0 {
            "unavailable"
        } else if self.unavailable > 0 {
            "partially checked"
        } else if self.changed > 0 {
            "changes available"
        } else {
            "current"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn id(ch: char) -> String {
        ch.to_string().repeat(32)
    }

    fn digest(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    #[test]
    fn immutable_manifest_refuses_conflict_and_freshness_expires() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        let manifest = RefreshManifest {
            schema: 1,
            generation_id: id('1'),
            parent: id('2'),
            refreshed_at: ts("2026-12-29T10:00:00Z"),
            repositories: vec![Revision {
                path: "backends/api".to_owned(),
                branch: "main".to_owned(),
                commit: "a".repeat(40),
            }],
            builds: vec![],
            companion_sha256: digest('c'),
            provision_sha256: digest('d'),
            toolchain_sha256: digest('e'),
            sw_version: "0.2.0".to_owned(),
            database: DatabaseProvenance {
                policy: "selected".to_owned(),
                loaded_at: None,
                captured_at: ts("2026-12-29T09:00:00Z"),
                source_generation: id('2'),
                engine: "postgres".to_owned(),
                schema: "v1".to_owned(),
            },
            smoke_check: "ok".to_owned(),
        };
        manifest.save_immutable(&path).unwrap();
        manifest.save_immutable(&path).unwrap();

        let mut modified = manifest;
        modified.smoke_check = "changed".to_owned();
        assert!(modified.save_immutable(&path).is_err());

        let obs = RemoteObservation {
            last_successful_at: Some(ts("2026-12-29T10:00:00Z")),
            generation_id: id('1'),
            manifest_sha256: digest('1'),
            checked_at: ts("2026-12-29T10:00:00Z"),
            total_repositories: 3,
            changed: 1,
            unavailable: 0,
        };
        assert_eq!(
            obs.evaluate_state(ts("2026-12-29T10:30:00Z"), Duration::from_secs(3600)),
            "changes available"
        );
        assert_eq!(
            obs.evaluate_state(ts("2026-12-29T12:00:00Z"), Duration::from_secs(3600)),
            "not checked"
        );
    }
}
