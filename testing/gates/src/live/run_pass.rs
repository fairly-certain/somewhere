//! Pass-record persistence, Go-nil slice decoding, and host-width calculation for live kill gates.

use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::write_atomic;

use crate::live::run::{KillPassKey, default_zero_timestamp, zero_timestamp};
use crate::live::timings::KillRow;

/// Deserializes a JSON `null` or array into a `Vec<T>`, matching Go's nil slice encoding.
pub(crate) fn null_as_empty_vec<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(de)?.unwrap_or_default())
}

/// One scenario's persisted pass record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillPass {
    pub key: KillPassKey,
    pub run: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    #[serde(default = "default_zero_timestamp")]
    pub at: Timestamp,
    #[serde(default)]
    pub parallel: usize,
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    pub rows: Vec<KillRow>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
}

impl Default for KillPass {
    fn default() -> Self {
        Self {
            key: KillPassKey::default(),
            run: String::new(),
            commit: String::new(),
            at: zero_timestamp(),
            parallel: 0,
            rows: Vec::new(),
            notes: String::new(),
        }
    }
}

/// Returns the pass-record JSON path for `scenario` inside `dir`.
pub fn pass_path(dir: &Path, scenario: &str) -> PathBuf {
    dir.join(format!("{scenario}.json"))
}

/// Returns a reusable pass record in `dir` matching `key`, or `None` and the reason why.
pub fn resume_from(
    dir: &Path,
    key: &KillPassKey,
    fresh_env: &str,
    fresh: bool,
) -> (Option<KillPass>, String) {
    if fresh {
        return (
            None,
            format!("runs now: {fresh_env}=1 ignores every pass record"),
        );
    }
    let data = match std::fs::read(pass_path(dir, &key.scenario)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (None, "runs now: no pass record".to_owned());
        }
        Err(e) => {
            return (
                None,
                format!("runs now: its pass record cannot be read: {e}"),
            );
        }
    };
    let pass: KillPass = match serde_json::from_slice(&data) {
        Ok(p) => p,
        Err(e) => {
            return (
                None,
                format!("runs now: its pass record does not decode: {e}"),
            );
        }
    };
    let part = pass.key.differs(key);
    if !part.is_empty() {
        return (
            None,
            format!(
                "runs now: its pass record from run {} tested another {part}",
                pass.run
            ),
        );
    }
    if pass.rows.is_empty() {
        return (
            None,
            format!(
                "runs now: its pass record from run {} holds no rows",
                pass.run
            ),
        );
    }
    if pass.rows.iter().any(|r| r.verdict != "pass") {
        return (
            None,
            format!(
                "runs now: its record from run {} holds a failed row",
                pass.run
            ),
        );
    }
    let why = format!(
        "carried over from run {} (commit {}): the same {} passed all {} kills; not run now",
        pass.run,
        pass.commit,
        key.named(),
        pass.rows.len(),
    );
    (Some(pass), why)
}

/// Atomically writes `pass` into `dir` (`0o600` file, `0o750` directory).
pub fn write_pass(dir: &Path, pass: &KillPass) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(pass).map_err(|e| format!("encode pass: {e}"))?;
    write_atomic(&pass_path(dir, &pass.key.scenario), &data, 0o600, 0o750)
        .map_err(|e| format!("write pass: {e}"))
}

/// Reads the pass record named `name` from `dir`, or `Ok(None)` if missing.
pub fn read_pass(dir: &Path, name: &str) -> Result<Option<KillPass>, String> {
    let data = match std::fs::read(pass_path(dir, name)) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("the record {name}: {e}")),
    };
    let pass = serde_json::from_slice(&data).map_err(|e| format!("the record {name}: {e}"))?;
    Ok(Some(pass))
}

/// Removes `scenario`'s pass record from `dir`; a missing record is not an error.
pub fn forget_pass(dir: &Path, scenario: &str) -> Result<(), String> {
    match std::fs::remove_file(pass_path(dir, scenario)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove pass {scenario}: {e}")),
    }
}

/// Host-based concurrency rule for a live kill gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WidthRule {
    pub env: String,
    pub memory: u64,
    pub disk: u64,
    pub headroom: u64,
    pub most: usize,
}

impl WidthRule {
    /// Computes how many scenarios run concurrently and why.
    pub fn width(
        &self,
        env: &str,
        cpus: usize,
        available: u64,
        free: u64,
    ) -> Result<(usize, String), String> {
        if !env.is_empty() {
            let n = env
                .parse::<usize>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| {
                    format!(
                        "{}={env:?}: give a whole number of scenarios to run at once, 1 or more",
                        self.env
                    )
                })?;
            return Ok((n, format!("{n} at once, as {} sets", self.env)));
        }
        let mut n = cpus / 4;
        let mut why = format!("one for every four of {cpus} CPUs");
        if available > 0 && self.memory > 0 {
            let by_mem = usize::try_from(available / self.memory).unwrap_or(usize::MAX);
            if by_mem < n {
                n = by_mem;
                why = format!(
                    "as many as {} MiB of available memory holds at {} MiB each",
                    available >> 20,
                    self.memory >> 20,
                );
            }
        }
        if free > 0 && self.disk > 0 {
            let room = free.saturating_sub(self.headroom);
            let by_disk = usize::try_from(room / self.disk).unwrap_or(usize::MAX);
            if by_disk < n {
                n = by_disk;
                why = format!(
                    "as many as {} GiB free holds at {} GiB each above {} GiB kept free",
                    free >> 30,
                    self.disk >> 30,
                    self.headroom >> 30,
                );
            }
        }
        if n > self.most {
            n = self.most;
            why = format!("the default's ceiling of {}", self.most);
        }
        if n < 1 {
            n = 1;
        }
        Ok((
            n,
            format!(
                "{n} at once by default: {why}; {}=1 runs one at a time",
                self.env
            ),
        ))
    }
}

/// Reads `MemAvailable` from `/proc/meminfo` in bytes, returning `0` when unavailable.
pub fn mem_available() -> u64 {
    let Ok(data) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in data.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:")
            && let Ok(kb) = rest.trim().trim_end_matches(" kB").trim().parse::<u64>()
        {
            return kb << 10;
        }
    }
    0
}

/// Returns `true` when the scenario test did not fail and every row passed.
pub fn all_passed(failed: bool, rows: &[KillRow]) -> bool {
    !failed && rows.iter().all(|r| r.verdict == "pass")
}
