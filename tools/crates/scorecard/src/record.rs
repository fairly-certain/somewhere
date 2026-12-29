//! Scorecard measurement lines, run-kind constants, stamping, JSONL I/O, and verdicts.

use std::fmt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic;
use sw_tools_core::time::now_utc;

use crate::ScorecardError;
use crate::known::KnownFailure;
use crate::quota::cpu_quota;
use crate::thresholds::Threshold;

/// Full measurement run kind.
pub const RUN_FULL: &str = "full";
/// Quick gate measurement run kind.
pub const RUN_QUICK: &str = "quick";
/// Evaluation measurement run kind.
pub const RUN_EVAL: &str = "eval";
/// Development loop measures run kind.
pub const RUN_DEV_LOOP: &str = "dev-loop";
/// Weekly full mutation report run kind.
pub const RUN_MUTANTS: &str = "mutants";
/// Subset mutation trial run kind (no threshold enforced).
pub const RUN_MUTANTS_TRIAL: &str = "mutants-trial";
/// Rust-measured sweeps and scale invariants run kind.
pub const RUN_RUST: &str = "rust";

/// Compute-brief byte-budget metric for the 150-provider scale fixture.
pub const METRIC_COMPUTE_BRIEF_BYTES_150_PROVIDERS: &str = "compute_brief_bytes_150_providers";
/// Compute-brief byte-budget metric for the default fixture.
pub const METRIC_COMPUTE_BRIEF_BYTES_DEFAULT: &str = "compute_brief_bytes_default";

/// Environment variable naming the JSONL file to append measurements to.
pub const ENV_PATH: &str = "SOMEWHERE_SCORECARD";
/// Environment variable naming the commit measured.
pub const ENV_COMMIT: &str = "SOMEWHERE_SCORECARD_COMMIT";
/// Environment variable naming the quick-gate attempt number (from 1).
pub const ENV_ATTEMPT: &str = "SOMEWHERE_SCORECARD_ATTEMPT";
/// Environment variable naming the declared runner.
pub const ENV_RUNNER: &str = "SOMEWHERE_SCORECARD_RUNNER";

/// Declared runner name for the CPU-throttled self-hosted Linux runner (F174).
pub const RUNNER_THROTTLED: &str = "throttled";

const RUNNERS: &[&str] = &[RUNNER_THROTTLED];
const RAM_DISKS: &[&str] = &["tmpfs", "ramfs"];

/// Go's zero `time.Time` (`0001-01-01T00:00:00Z`).
pub(crate) fn zero_timestamp() -> Timestamp {
    Timestamp::from_second(-62_135_596_800).unwrap_or(Timestamp::UNIX_EPOCH)
}

fn is_zero_timestamp(ts: &Timestamp) -> bool {
    *ts == zero_timestamp()
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// One measurement of one metric in one run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Line {
    /// Stable metric identifier, such as `p7.transport.intent_acceptance`.
    pub metric: String,
    /// Measured value.
    pub value: f64,
    /// Unit of `value`: `ms`, `MiB`, `percent`, `ratio`, `count`, `bytes`, or `s`.
    pub unit: String,
    /// Statistic name: `p50`, `p95`, `max`, `mean`, or `value`.
    pub stat: String,
    /// Number of samples behind `value`.
    pub n: i64,
    /// Run kind: `full`, `quick`, `eval`, `dev-loop`, etc.
    pub run: String,
    /// Git commit SHA (or short prefix).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit: String,
    /// Host name (record only; not used to choose a host limit).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// Operating system as Go's `runtime.GOOS` names it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub os: String,
    /// Filesystem type of the measured daemons' stores (e.g. `ext4`, `apfs`, `tmpfs`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stores: String,
    /// Quick-gate attempt number (1-indexed; 0 for single-run measurements).
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub attempt: i64,
    /// Declared runner name (e.g. `throttled`), empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runner: String,
    /// CPU quota in CPUs from the process's cgroup (`0.0` for none).
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub cpu_quota: f64,
    /// Measurement timestamp in UTC.
    #[serde(default = "zero_timestamp")]
    pub at: Timestamp,
}

impl Default for Line {
    fn default() -> Self {
        Self {
            metric: String::new(),
            value: 0.0,
            unit: String::new(),
            stat: String::new(),
            n: 0,
            run: String::new(),
            commit: String::new(),
            host: String::new(),
            os: String::new(),
            stores: String::new(),
            attempt: 0,
            runner: String::new(),
            cpu_quota: 0.0,
            at: zero_timestamp(),
        }
    }
}

/// How a line's declared runner and CPU quota agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Throttle {
    /// Neither a declared runner nor a CPU quota.
    Unthrottled,
    /// Declares a runner and ran under a CPU quota.
    Throttled,
    /// Ran under a CPU quota without declaring a runner.
    QuotaUndeclared,
    /// Declares a runner but ran under no CPU quota.
    RunnerWithoutQuota,
}

impl Line {
    /// Returns whether this line is judged on the best of its key's runs rather than the newest.
    pub fn best_of_runs(&self) -> bool {
        (self.run == RUN_QUICK || self.run == RUN_DEV_LOOP) && self.unit == "ms"
    }

    /// Returns whether this line is a latency whose stores were on a RAM disk.
    pub fn on_ram_disk(&self) -> bool {
        self.unit == "ms" && RAM_DISKS.contains(&self.stores.as_str())
    }

    /// Returns how this line's declared runner and CPU quota agree.
    pub fn throttle(&self) -> Throttle {
        match (!self.runner.is_empty(), self.cpu_quota > 0.0) {
            (true, true) => Throttle::Throttled,
            (false, true) => Throttle::QuotaUndeclared,
            (true, false) => Throttle::RunnerWithoutQuota,
            (false, false) => Throttle::Unthrottled,
        }
    }

    /// Returns the host key this line is held to, falling back to `fallback` when `os` is empty.
    pub fn host_of(&self, fallback: &str) -> String {
        let host = if self.os.is_empty() {
            fallback
        } else {
            self.os.as_str()
        };
        if self.throttle() == Throttle::Throttled {
            format!("{host}/{}", self.runner)
        } else {
            host.to_owned()
        }
    }

    /// Returns the threshold key `metric@run`.
    pub fn key(&self) -> String {
        format!("{}@{}", self.metric, self.run)
    }

    pub(crate) fn validate(&self) -> Result<(), ScorecardError> {
        if self.metric.is_empty()
            || self
                .metric
                .chars()
                .any(|c| matches!(c, '@' | ' ' | '\t' | '\n'))
        {
            return Err(ScorecardError::Message(format!(
                "scorecard: metric {:?} must be a non-empty identifier without @ or spaces",
                self.metric
            )));
        }
        if self.run.is_empty() {
            return Err(ScorecardError::Message(format!(
                "scorecard: {} has no run kind",
                self.metric
            )));
        }
        if !self.value.is_finite() {
            return Err(ScorecardError::Message(format!(
                "scorecard: {} has no finite value",
                self.metric
            )));
        }
        if !self.runner.is_empty() && !RUNNERS.contains(&self.runner.as_str()) {
            return Err(ScorecardError::Message(format!(
                "scorecard: {} declares the runner {:?}, none of {} ({ENV_RUNNER})",
                self.metric,
                self.runner,
                RUNNERS.join(", ")
            )));
        }
        Ok(())
    }
}

/// Direction that improves a metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Better {
    /// Lower values are better.
    Lower,
    /// Higher values are better.
    Higher,
}

impl fmt::Display for Better {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lower => f.write_str("lower"),
            Self::Higher => f.write_str("higher"),
        }
    }
}

/// Outcome of a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Within threshold (including noise band).
    Pass,
    /// Failed check.
    Fail,
    /// No threshold recorded for this key.
    Untracked,
    /// Past limit but held by an open known failure.
    Known,
}

impl Status {
    /// Wire/display word matching Go's `Status`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Untracked => "untracked",
            Self::Known => "known",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason a verdict failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// Value is past its limit by more than its noise band.
    PastLimit,
    /// Latency was measured with stores on a RAM disk (F173).
    OnRAMDisk,
    /// Known-failure entry now meets its bare limit and must be removed.
    MeetsLimit,
    /// Known-failure line is worse than its entry's `at_most`.
    WorseThanKnown,
}

impl Cause {
    /// Human description matching Go's `Cause`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PastLimit => "past its limit",
            Self::OnRAMDisk => "measured on a RAM disk",
            Self::MeetsLimit => "meets its limit, so its known-failure entry must go",
            Self::WorseThanKnown => "worse than its known failure",
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verdict for one metric key after checking against thresholds (and optionally known failures).
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// The judged line (newest, or best of quick/dev-loop latency runs).
    pub line: Line,
    /// Effective threshold applied (with `hosts` cleared).
    pub threshold: Threshold,
    /// Name of the host whose own limit applied, or empty for the shared limit.
    pub host: String,
    /// Outcome status.
    pub status: Status,
    /// Failure cause when `status == Status::Fail`.
    pub cause: Option<Cause>,
    /// All measured values in file order when judged as best of more than one run.
    pub runs: Vec<f64>,
    /// Known failure holding or failing this line, if any.
    pub known: Option<KnownFailure>,
}

/// One limit moved by [`crate::ratchet`].
#[derive(Debug, Clone, PartialEq)]
pub struct Change {
    /// Threshold key (`metric@run`).
    pub key: String,
    /// Host whose own limit moved, or empty for the shared limit.
    pub host: String,
    /// Previous limit.
    pub from: f64,
    /// New tightened limit.
    pub to: f64,
}

/// Returns the operating system name as Go's `runtime.GOOS` reports it.
pub(crate) fn go_os() -> &'static str {
    match std::env::consts::OS {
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
    sw_tools_core::process::run_stdout(&sw_tools_core::process::CommandSpec::new("hostname"))
        .unwrap_or_default()
}

fn process_quota() -> f64 {
    static QUOTA: OnceLock<f64> = OnceLock::new();
    *QUOTA.get_or_init(cpu_quota)
}

/// Nearest-rank `q` quantile of `samples`, or `Duration::ZERO` when empty.
pub fn quantile(samples: &[Duration], q: f64) -> Duration {
    if samples.is_empty() {
        return Duration::ZERO;
    }
    let mut sorted = samples.to_vec();
    sorted.sort();
    let raw = (q * sorted.len() as f64 + 0.999_999).floor() as isize - 1;
    let max_idx = sorted.len().saturating_sub(1);
    let idx = raw.clamp(0, max_idx as isize) as usize;
    sorted[idx]
}

/// Builds a stamped p95 latency [`Line`] in milliseconds.
pub fn latency(metric: &str, run: &str, samples: &[Duration]) -> Line {
    let p95 = quantile(samples, 0.95);
    stamp(Line {
        metric: metric.to_owned(),
        run: run.to_owned(),
        value: (p95.as_micros() as f64) / 1000.0,
        unit: "ms".to_owned(),
        stat: "p95".to_owned(),
        n: samples.len() as i64,
        ..Line::default()
    })
}

/// Populates default host, OS, commit, attempt, runner, CPU quota, and UTC timestamp on `line`.
pub fn stamp(mut line: Line) -> Line {
    if line.host.is_empty() {
        line.host = process_hostname();
    }
    if line.os.is_empty() {
        line.os = go_os().to_owned();
    }
    if line.commit.is_empty()
        && let Ok(v) = std::env::var(ENV_COMMIT)
    {
        line.commit = v;
    }
    if line.attempt == 0
        && let Ok(v) = std::env::var(ENV_ATTEMPT)
        && let Ok(n) = v.parse::<i64>()
    {
        line.attempt = n;
    }
    if line.runner.is_empty()
        && let Ok(v) = std::env::var(ENV_RUNNER)
    {
        line.runner = v;
    }
    if line.cpu_quota == 0.0 {
        line.cpu_quota = process_quota();
    }
    if is_zero_timestamp(&line.at) {
        line.at = now_utc();
    }
    line
}

/// Appends validated JSONL lines to `path`. An empty path or empty slice writes nothing.
pub fn append_lines(path: &Path, lines: &[Line]) -> Result<(), ScorecardError> {
    if path.as_os_str().is_empty() || lines.is_empty() {
        return Ok(());
    }
    let mut buf = Vec::new();
    for line in lines {
        line.validate()?;
        let encoded = encode_line_json(line)?;
        buf.extend_from_slice(encoded.as_bytes());
        buf.push(b'\n');
    }
    atomic::append_line(path, &buf, 0o600, 0o755)?;
    Ok(())
}

/// Appends lines to the scorecard file named by `SOMEWHERE_SCORECARD`, if set.
pub fn record(lines: &[Line]) -> Result<(), ScorecardError> {
    let Ok(path) = std::env::var(ENV_PATH) else {
        return Ok(());
    };
    append_lines(Path::new(&path), lines)
}

/// Reads and validates every JSONL line from `path` in file order.
pub fn read_lines(path: &Path) -> Result<Vec<Line>, ScorecardError> {
    let data = std::fs::read_to_string(path).map_err(|e| ScorecardError::io(path, e))?;
    let mut out = Vec::new();
    for (idx, raw) in data.lines().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lineno = idx + 1;
        let line: Line = serde_json::from_str(trimmed)
            .map_err(|e| ScorecardError::Message(format!("{}:{lineno}: {e}", path.display())))?;
        line.validate()
            .map_err(|e| ScorecardError::Message(format!("{}:{lineno}: {e}", path.display())))?;
        out.push(line);
    }
    Ok(out)
}

/// Notes lines that ran under a CPU quota without declaring a runner, or declared a runner
/// without running under a quota (F174).
pub fn throttle_notes(lines: &[Line]) -> Vec<String> {
    let mut undeclared: Vec<&Line> = Vec::new();
    let mut unquoted: Vec<&Line> = Vec::new();
    for l in lines {
        match l.throttle() {
            Throttle::QuotaUndeclared => undeclared.push(l),
            Throttle::RunnerWithoutQuota => unquoted.push(l),
            Throttle::Unthrottled | Throttle::Throttled => {}
        }
    }
    let mut notes = Vec::new();
    if let Some(first) = undeclared.first() {
        notes.push(format!(
            "{} line(s) ran under a CPU quota of {} CPUs and declare no runner ({ENV_RUNNER}); they are held to the unthrottled limits",
            undeclared.len(),
            fmt_g(first.cpu_quota)
        ));
    }
    if let Some(first) = unquoted.first() {
        notes.push(format!(
            "{} line(s) declare the {} runner but ran under no CPU quota; they are held to the unthrottled limits",
            unquoted.len(),
            first.runner
        ));
    }
    notes
}

/// Formats a floating-point number like Go's `fmt` `%g` (shortest exact representation,
/// switching to scientific notation outside `[1e-4, 1e6)`).
pub(crate) fn fmt_g(v: f64) -> String {
    fmt_g_full(v)
}

/// Formats a floating-point number like Go's `strconv.FormatFloat(v, 'g', -1, 64)`.
pub(crate) fn fmt_g_full(v: f64) -> String {
    if v == 0.0 {
        return "0".to_owned();
    }
    if v.is_nan() {
        return "NaN".to_owned();
    }
    if v.is_infinite() {
        return if v.is_sign_positive() {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        };
    }
    let abs = v.abs();
    let exp = abs.log10().floor() as i32;
    if (-4..6).contains(&exp) {
        let s = format!("{v}");
        trim_trailing_zeros(&s).to_owned()
    } else {
        let sign = if v.is_sign_negative() { "-" } else { "" };
        let sci = format!("{abs:e}");
        let (m, e) = sci.split_once('e').unwrap_or((&sci, "0"));
        let m = trim_trailing_zeros(m);
        let ev = e.parse::<i32>().unwrap_or(0);
        format!("{sign}{m}e{ev:+03}")
    }
}

/// Formats a float for JSON matching Go's `encoding/json` (integers without `.0`).
pub(crate) fn fmt_json_f64(v: f64) -> String {
    if v == 0.0 {
        return "0".to_owned();
    }
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e15 {
        return format!("{v:.0}");
    }
    format!("{v}")
}

fn trim_trailing_zeros(s: &str) -> &str {
    if !s.contains('.') {
        return s;
    }
    let s = s.trim_end_matches('0');
    s.strip_suffix('.').unwrap_or(s)
}

fn encode_line_json(line: &Line) -> Result<String, ScorecardError> {
    let mut parts = Vec::with_capacity(14);
    let push_str = |parts: &mut Vec<String>, k: &str, v: &str| -> Result<(), ScorecardError> {
        let enc = serde_json::to_string(v)
            .map_err(|e| ScorecardError::Message(format!("encode {k}: {e}")))?;
        parts.push(format!("\"{k}\":{enc}"));
        Ok(())
    };
    push_str(&mut parts, "metric", &line.metric)?;
    parts.push(format!("\"value\":{}", fmt_json_f64(line.value)));
    push_str(&mut parts, "unit", &line.unit)?;
    push_str(&mut parts, "stat", &line.stat)?;
    parts.push(format!("\"n\":{}", line.n));
    push_str(&mut parts, "run", &line.run)?;
    if !line.commit.is_empty() {
        push_str(&mut parts, "commit", &line.commit)?;
    }
    if !line.host.is_empty() {
        push_str(&mut parts, "host", &line.host)?;
    }
    if !line.os.is_empty() {
        push_str(&mut parts, "os", &line.os)?;
    }
    if !line.stores.is_empty() {
        push_str(&mut parts, "stores", &line.stores)?;
    }
    if line.attempt != 0 {
        parts.push(format!("\"attempt\":{}", line.attempt));
    }
    if !line.runner.is_empty() {
        push_str(&mut parts, "runner", &line.runner)?;
    }
    if line.cpu_quota != 0.0 {
        parts.push(format!("\"cpu_quota\":{}", fmt_json_f64(line.cpu_quota)));
    }
    let at_str = serde_json::to_string(&line.at)
        .map_err(|e| ScorecardError::Message(format!("encode at: {e}")))?;
    parts.push(format!("\"at\":{at_str}"));
    Ok(format!("{{{}}}", parts.join(",")))
}
