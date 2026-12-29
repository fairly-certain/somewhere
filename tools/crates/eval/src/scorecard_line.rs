//! Scorecard JSONL line encoding, stamping, and append helpers matching Go `internal/scorecard`.

use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sw_tools_core::atomic::append_line;
use sw_tools_core::process::{CommandSpec, run_stdout};
use sw_tools_core::time::now_utc;

use crate::EvalError;

const ENV_COMMIT: &str = "SOMEWHERE_SCORECARD_COMMIT";
const ENV_ATTEMPT: &str = "SOMEWHERE_SCORECARD_ATTEMPT";
const ENV_RUNNER: &str = "SOMEWHERE_SCORECARD_RUNNER";

/// One measurement line in a JSONL scorecard.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScorecardLine {
    /// Stable metric identifier.
    pub metric: String,
    /// Numeric value.
    pub value: f64,
    /// Unit (`ms`, `bytes`, `ratio`, `count`, `tokens`, `usd`).
    pub unit: String,
    /// Statistic (`mean`, `value`, `p50`, `p95`, `max`).
    pub stat: String,
    /// Sample count.
    pub n: usize,
    /// Run kind (`eval-scripted`, `eval-model`, etc.).
    pub run: String,
    /// Commit SHA from environment.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    /// Hostname.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// Operating system name matching Go's `runtime.GOOS`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    /// Store filesystem type, if applicable.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stores: String,
    /// Attempt counter (omitted when zero).
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub attempt: i32,
    /// Declared runner label.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runner: String,
    /// CPU quota in CPUs (omitted when zero).
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub cpu_quota: f64,
    /// RFC 3339 UTC timestamp.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub at: String,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

/// Maps Rust's OS constant to Go's `runtime.GOOS` naming (specifically `"macos"` -> `"darwin"`).
pub fn go_os_name(rust_os: &str) -> &str {
    match rust_os {
        "macos" => "darwin",
        other => other,
    }
}

fn process_hostname() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    run_stdout(&CommandSpec::new("hostname")).unwrap_or_default()
}

fn cpu_quota() -> f64 {
    #[cfg(target_os = "linux")]
    {
        let Ok(membership) = std::fs::read_to_string("/proc/self/cgroup") else {
            return 0.0;
        };
        cgroup_quota(Path::new("/sys/fs/cgroup"), &membership)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

fn process_quota() -> f64 {
    static QUOTA: OnceLock<f64> = OnceLock::new();
    *QUOTA.get_or_init(cpu_quota)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn cgroup_quota(root: &Path, membership: &str) -> f64 {
    let mut rel_path = "";
    for line in membership.split('\n') {
        if let Some(rest) = line.strip_prefix("0::") {
            rel_path = rest;
        }
    }
    if rel_path.is_empty() {
        return 0.0;
    }
    let cleaned = clean_cgroup_rel(rel_path);
    let mut cur = if cleaned.is_empty() {
        root.to_path_buf()
    } else {
        root.join(cleaned)
    };
    let mut tightest = 0.0_f64;
    while cur.starts_with(root) {
        let q = cpu_max(&cur.join("cpu.max"));
        if q > 0.0 && (tightest == 0.0 || q < tightest) {
            tightest = q;
        }
        if cur == root {
            break;
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent.to_path_buf();
    }
    tightest
}

#[cfg(any(target_os = "linux", test))]
fn clean_cgroup_rel(raw: &str) -> std::path::PathBuf {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.trim().split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = std::path::PathBuf::new();
    for part in parts {
        out.push(part);
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn cpu_max(path: &Path) -> f64 {
    let Ok(data) = std::fs::read_to_string(path) else {
        return 0.0;
    };
    let mut fields = data.split_whitespace();
    let (Some(quota_str), Some(period_str), None) = (fields.next(), fields.next(), fields.next())
    else {
        return 0.0;
    };
    let Ok(quota) = quota_str.parse::<f64>() else {
        return 0.0;
    };
    let Ok(period) = period_str.parse::<f64>() else {
        return 0.0;
    };
    if !quota.is_finite() || !period.is_finite() || period <= 0.0 {
        return 0.0;
    }
    quota / period
}

/// Stamps `line` with host, Go-compatible OS, commit, attempt, runner, CPU quota, and UTC time.
pub fn stamp(mut line: ScorecardLine) -> ScorecardLine {
    if line.host.is_empty() {
        line.host = process_hostname();
    }
    if line.os.is_empty() {
        line.os = go_os_name(std::env::consts::OS).to_owned();
    }
    if line.commit.is_empty() {
        line.commit = std::env::var(ENV_COMMIT).unwrap_or_default();
    }
    if line.attempt == 0
        && let Ok(raw) = std::env::var(ENV_ATTEMPT)
    {
        line.attempt = raw.parse().unwrap_or(0);
    }
    if line.runner.is_empty() {
        line.runner = std::env::var(ENV_RUNNER).unwrap_or_default();
    }
    if line.cpu_quota == 0.0 {
        line.cpu_quota = process_quota();
    }
    if line.at.is_empty() {
        line.at = now_utc().to_string();
    }
    line
}

/// Appends stamped scorecard lines to `path`.
pub fn append_lines(path: &Path, lines: &[ScorecardLine]) -> Result<(), EvalError> {
    if lines.is_empty() {
        return Ok(());
    }
    let mut buf = Vec::new();
    for line in lines {
        let encoded = serde_json::to_vec(line)
            .map_err(|e| EvalError::Message(format!("encode scorecard line: {e}")))?;
        buf.extend_from_slice(&encoded);
        buf.push(b'\n');
    }
    append_line(path, &buf, 0o600, 0o700)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_os_name_maps_macos_to_darwin() {
        assert_eq!(go_os_name("macos"), "darwin");
        assert_eq!(go_os_name("linux"), "linux");
        assert_eq!(go_os_name("windows"), "windows");
    }

    #[test]
    fn stamp_populates_host_os_and_at() {
        let line = stamp(ScorecardLine {
            metric: "eval.correct".to_owned(),
            value: 1.0,
            unit: "ratio".to_owned(),
            stat: "mean".to_owned(),
            n: 1,
            run: "eval-scripted".to_owned(),
            ..Default::default()
        });
        assert!(!line.host.is_empty(), "host must be populated");
        assert_eq!(line.os, go_os_name(std::env::consts::OS));
        assert!(!line.at.is_empty());
    }

    #[test]
    fn cgroup_quota_reads_tightest_ancestor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let write = |rel: &str, content: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(&p).expect("mkdir");
            std::fs::write(p.join("cpu.max"), format!("{content}\n")).expect("write");
        };
        write("user.slice", "max 100000");
        write("user.slice/app.slice", "800000 100000");
        write("user.slice/app.slice/runner.service", "400000 100000");
        write(
            "user.slice/app.slice/runner.service/job.scope",
            "max 100000",
        );

        assert!(
            (cgroup_quota(root, "0::/user.slice/app.slice/runner.service/job.scope\n") - 4.0).abs()
                < f64::EPSILON
        );
        assert!((cgroup_quota(root, "0::/user.slice/app.slice\n") - 8.0).abs() < f64::EPSILON);
        assert_eq!(cgroup_quota(root, "0::/user.slice\n"), 0.0);
        assert_eq!(cgroup_quota(root, ""), 0.0);
    }
}
