//! Version coexistence sidecar (`<file>.writer.json`) and retired-key handling
//! matching `clients/cli/pkg/config/writer.go`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{CliError, CliResult};
use crate::fs::write_atomic;
use crate::version;

/// Key skipped while loading a configuration file (either retired or written by another build).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedKey {
    /// Dotted key path.
    pub key: String,
    /// File path that contained the key.
    pub file: String,
    /// Optional 1-indexed line number (0 when unknown).
    pub line: usize,
    /// Build string recorded as writing the key (or `"an earlier build"` for retired keys).
    pub written_by: String,
    /// Minimum build needed to recognize the key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub needed: String,
    /// Replacement note for retired keys.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub retired: String,
}

impl SkippedKey {
    /// Converts this skipped key into its typed `CliError` warning (`SW_CONFIG_KEY_RETIRED`
    /// or `SW_CONFIG_KEY_UNKNOWN`).
    pub fn to_error(&self) -> CliError {
        if !self.retired.is_empty() {
            return CliError::new(
                "SW_CONFIG_KEY_RETIRED",
                format!(
                    "configuration {}: key {} (line {}) is retired and skipped: {}",
                    self.file, self.key, self.line, self.retired
                ),
            )
            .with_hint("Remove it from the file; the rest of the configuration applies.");
        }
        let needed = if self.needed.is_empty() {
            "the build that wrote it"
        } else {
            &self.needed
        };
        CliError::new(
            "SW_CONFIG_KEY_UNKNOWN",
            format!(
                "configuration {}: key {} (line {}) was written by {}, which this build ({}) does not know; it is skipped",
                self.file,
                self.key,
                self.line,
                self.written_by,
                this_build()
            ),
        )
        .with_hint(format!(
            "The rest of the configuration applies. Use {needed} or newer to use this key."
        ))
    }
}

/// Retired configuration keys skipped with `SW_CONFIG_KEY_RETIRED`.
pub fn retired_key_reason(key: &str) -> Option<&'static str> {
    match key {
        "fleet.hosts" => Some(
            "the SSH fleet collection is deleted; enroll each host's daemon with sw daemon enroll, and sw fleet lists the enrolled daemons' machines",
        ),
        "fleet.tailnet" => Some(
            "swd reaches the tailnet through the host's tailscaled only; the Go daemon's embedded tsnet node is deleted",
        ),
        "fleet.memory_limit_mib" => Some(
            "it tuned the Go daemon's runtime, which is deleted; the Rust swd has no Go runtime to limit",
        ),
        "fleet.gc_percent" => Some(
            "it tuned the Go daemon's collector, which is deleted; the Rust swd has no Go runtime to tune",
        ),
        _ => None,
    }
}

/// Sidecar record stored at `<config_path>.writer.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterRecord {
    /// Build that last wrote the file.
    #[serde(default)]
    pub written_by: String,
    /// Per-leaf-key build string.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub keys: BTreeMap<String, String>,
}

impl WriterRecord {
    /// Looks up the build recorded for `key` (or any parent prefix), falling back to `written_by`.
    pub fn writer_of(&self, key: &str) -> (&str, &str) {
        let mut prefix = key;
        while !prefix.is_empty() {
            if let Some(build) = self.keys.get(prefix) {
                return (build.as_str(), build.as_str());
            }
            match prefix.rfind('.') {
                Some(idx) => prefix = &prefix[..idx],
                None => break,
            }
        }
        (self.written_by.as_str(), "")
    }
}

/// Sidecar path for a configuration file (`<path>.writer.json`).
pub fn writer_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".writer.json");
    PathBuf::from(s)
}

/// Current build string recorded in writer sidecars.
pub fn this_build() -> String {
    let info = version::current();
    format!("{} {}", info.version, info.commit)
        .trim()
        .to_owned()
}

/// Reads `<path>.writer.json`, returning an empty record if missing or unreadable.
pub fn read_writer(path: &Path) -> WriterRecord {
    fs::read(writer_path(path))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Updates `<path>.writer.json` after an edit, recording `this_build()` for changed/added leaves.
pub fn record_writer(
    path: &Path,
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> CliResult<()> {
    let mut record = read_writer(path);
    let build = this_build();
    record.written_by.clone_from(&build);
    for (key, value) in after {
        if before.get(key) != Some(value) {
            record.keys.insert(key.clone(), build.clone());
        }
    }
    record.keys.retain(|k, _| after.contains_key(k));
    let mut data = serde_json::to_vec_pretty(&record)
        .map_err(|e| CliError::new("SW_CONFIG_WRITE_FAILED", e.to_string()))?;
    data.push(b'\n');
    write_atomic(&writer_path(path), &data, 0o600, 0o700).map_err(|e| {
        CliError::new(
            "SW_CONFIG_WRITE_FAILED",
            format!(
                "configuration {} was written and its writer record was not: {e}",
                path.display()
            ),
        )
    })
}

/// Flattens a JSON object tree into dotted leaf key -> canonical JSON text.
pub(crate) fn leaves(doc: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Value::Object(map) = doc {
        collect_leaves(map, "", &mut out);
    }
    out
}

fn collect_leaves(map: &Map<String, Value>, prefix: &str, out: &mut BTreeMap<String, String>) {
    for (k, v) in map {
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        if let Value::Object(child) = v {
            collect_leaves(child, &key, out);
        } else {
            out.insert(
                key,
                serde_json::to_string(v).unwrap_or_else(|_| v.to_string()),
            );
        }
    }
}
