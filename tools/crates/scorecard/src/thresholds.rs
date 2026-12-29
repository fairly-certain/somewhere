//! Threshold loading, validation, host-specific overrides, and stable serialization.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sw_tools_core::atomic;

use crate::ScorecardError;
use crate::record::{Better, RUNNER_THROTTLED, fmt_g, fmt_json_f64};

/// Known host names accepted in [`Threshold::hosts`].
pub const KNOWN_HOSTS: &[&str] = &["darwin", "linux", "linux/throttled"];

static FINDING_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^F[0-9]+$").unwrap_or_else(|_| unreachable!()));

/// Returns whether `name` matches the finding identifier format `F<number>`.
pub(crate) fn is_finding_name(name: &str) -> bool {
    FINDING_NAME.is_match(name)
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

/// Threshold limits keyed by `Line::key()` (`metric@run`).
pub type Thresholds = BTreeMap<String, Threshold>;

/// A metric's limit, direction, noise band, optional ratchet floor, design target, and
/// host-specific overrides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    /// Numeric limit value.
    pub limit: f64,
    /// Unit name (`ms`, `count`, `ratio`, `percent`, `bytes`, `s`, etc.).
    #[serde(default)]
    pub unit: String,
    /// Direction that improves the metric.
    pub better: Better,
    /// Fractional noise band in `[0, 1)`.
    #[serde(default)]
    pub noise: f64,
    /// Tightest limit a ratchet may set (`0.0` for none).
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub floor: f64,
    /// Reason why this limit was last set or loosened.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// Plan design target (`0.0` for none).
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub target: f64,
    /// Host-specific limit overrides keyed by OS (or `linux/throttled`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hosts: BTreeMap<String, HostLimit>,
}

/// A metric's own limit on one host or throttled runner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLimit {
    /// Host-specific limit value.
    pub limit: f64,
    /// Fractional noise band in `[0, 1)`.
    #[serde(default)]
    pub noise: f64,
    /// Optional ratchet floor overriding the shared floor when non-zero.
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub floor: f64,
    /// Reason why this host differs from the shared limit.
    pub reason: String,
    /// Open finding name (e.g. `F165`) recording why this host differs.
    pub finding: String,
}

impl Threshold {
    /// Returns the effective threshold for `host` (with `hosts` cleared) and the name of
    /// the host whose own limit applied, or an empty string for the shared limit.
    pub fn for_host(&self, host: &str) -> (Threshold, String) {
        let mut name = host;
        let mut own = self.hosts.get(name);
        if let Some((os, _runner)) = host.split_once('/')
            && own.is_none()
        {
            name = os;
            own = self.hosts.get(name);
        }
        let mut out = self.clone();
        out.hosts.clear();
        let Some(host_limit) = own else {
            return (out, String::new());
        };
        out.limit = host_limit.limit;
        out.noise = host_limit.noise;
        out.reason = host_limit.reason.clone();
        if host_limit.floor != 0.0 {
            out.floor = host_limit.floor;
        }
        (out, name.to_owned())
    }

    fn validate_hosts(&self) -> Result<(), ScorecardError> {
        let allowed = KNOWN_HOSTS.join(", ");
        let _ = RUNNER_THROTTLED;
        for (host, own) in &self.hosts {
            if !KNOWN_HOSTS.contains(&host.as_str()) {
                return Err(ScorecardError::Message(format!(
                    "host {host:?} is none of {allowed}"
                )));
            }
            if own.noise < 0.0 || own.noise >= 1.0 || own.noise.is_nan() {
                return Err(ScorecardError::Message(format!(
                    "{host}: noise must be a fraction from 0 to below 1"
                )));
            }
            if !own.limit.is_finite() {
                return Err(ScorecardError::Message(format!(
                    "{host}: the limit is not finite"
                )));
            }
            if own.reason.trim().is_empty() {
                return Err(ScorecardError::Message(format!(
                    "{host}: a host's own limit needs a reason"
                )));
            }
            if !is_finding_name(&own.finding) {
                return Err(ScorecardError::Message(format!(
                    "{host}: a host's own limit names its finding as F and a number, not {:?}",
                    own.finding
                )));
            }
            if self.target == 0.0 {
                continue;
            }
            let (edge, looser) = match self.better {
                Better::Lower => {
                    let e = own.limit * (1.0 + own.noise);
                    (e, e > self.target)
                }
                Better::Higher => {
                    let e = own.limit * (1.0 - own.noise);
                    (e, e < self.target)
                }
            };
            if looser {
                return Err(ScorecardError::Message(format!(
                    "{host}: the limit {} within {}% passes {}, looser than the design target {}",
                    fmt_g(own.limit),
                    fmt_g(own.noise * 100.0),
                    fmt_g(edge),
                    fmt_g(self.target)
                )));
            }
        }
        Ok(())
    }
}

/// Returns how far `value` is past `t.limit` in the bad direction, as a fraction of
/// `|t.limit|`. A value on the good side gives a negative number.
pub(crate) fn worse_by(t: &Threshold, value: f64) -> f64 {
    if t.limit == 0.0 {
        return match (t.better, value) {
            (Better::Lower, v) if v > 0.0 => f64::INFINITY,
            (Better::Higher, v) if v < 0.0 => f64::INFINITY,
            _ => -1.0,
        };
    }
    let diff = match t.better {
        Better::Lower => value - t.limit,
        Better::Higher => t.limit - value,
    };
    diff / t.limit.abs()
}

/// Loads and validates the thresholds JSON file at `path`.
pub fn load_thresholds(path: &Path) -> Result<Thresholds, ScorecardError> {
    let data = std::fs::read_to_string(path).map_err(|e| ScorecardError::io(path, e))?;
    let th: Thresholds = serde_json::from_str(&data)
        .map_err(|e| ScorecardError::Message(format!("{}: {e}", path.display())))?;
    for (key, t) in &th {
        if t.noise < 0.0 || t.noise >= 1.0 || t.noise.is_nan() {
            return Err(ScorecardError::Message(format!(
                "{}: {key}: noise must be a fraction from 0 to below 1",
                path.display()
            )));
        }
        if !key.contains('@') {
            return Err(ScorecardError::Message(format!(
                "{}: {key}: a key is metric@run",
                path.display()
            )));
        }
        t.validate_hosts()
            .map_err(|e| ScorecardError::Message(format!("{}: {key}: {e}", path.display())))?;
    }
    Ok(th)
}

/// Writes `th` to `path` atomically in sorted key order, matching Go's formatting.
pub fn write_thresholds(path: &Path, th: &Thresholds) -> Result<(), ScorecardError> {
    let mut out = String::from("{\n");
    let total = th.len();
    for (idx, (key, value)) in th.iter().enumerate() {
        let key_json = serde_json::to_string(key)
            .map_err(|e| ScorecardError::Message(format!("encode key {key}: {e}")))?;
        let val_json = encode_threshold_json(value)?;
        out.push_str("  ");
        out.push_str(&key_json);
        out.push_str(": ");
        out.push_str(&val_json);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("}\n");
    atomic::write_atomic(path, out.as_bytes(), 0o644, 0o755)?;
    Ok(())
}

fn encode_threshold_json(t: &Threshold) -> Result<String, ScorecardError> {
    let mut parts = Vec::with_capacity(8);
    let push_str = |parts: &mut Vec<String>, k: &str, v: &str| -> Result<(), ScorecardError> {
        let enc = serde_json::to_string(v)
            .map_err(|e| ScorecardError::Message(format!("encode {k}: {e}")))?;
        parts.push(format!("\"{k}\":{enc}"));
        Ok(())
    };
    parts.push(format!("\"limit\":{}", fmt_json_f64(t.limit)));
    push_str(&mut parts, "unit", &t.unit)?;
    push_str(&mut parts, "better", &t.better.to_string())?;
    parts.push(format!("\"noise\":{}", fmt_json_f64(t.noise)));
    if t.floor != 0.0 {
        parts.push(format!("\"floor\":{}", fmt_json_f64(t.floor)));
    }
    if !t.reason.is_empty() {
        push_str(&mut parts, "reason", &t.reason)?;
    }
    if t.target != 0.0 {
        parts.push(format!("\"target\":{}", fmt_json_f64(t.target)));
    }
    if !t.hosts.is_empty() {
        let mut host_entries = Vec::with_capacity(t.hosts.len());
        for (h, own) in &t.hosts {
            let hk = serde_json::to_string(h)
                .map_err(|e| ScorecardError::Message(format!("encode host {h}: {e}")))?;
            let hv = encode_host_limit_json(own)?;
            host_entries.push(format!("{hk}:{hv}"));
        }
        parts.push(format!("\"hosts\":{{{}}}", host_entries.join(",")));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

fn encode_host_limit_json(own: &HostLimit) -> Result<String, ScorecardError> {
    let mut parts = Vec::with_capacity(5);
    parts.push(format!("\"limit\":{}", fmt_json_f64(own.limit)));
    parts.push(format!("\"noise\":{}", fmt_json_f64(own.noise)));
    if own.floor != 0.0 {
        parts.push(format!("\"floor\":{}", fmt_json_f64(own.floor)));
    }
    let reason = serde_json::to_string(&own.reason)
        .map_err(|e| ScorecardError::Message(format!("encode reason: {e}")))?;
    parts.push(format!("\"reason\":{reason}"));
    let finding = serde_json::to_string(&own.finding)
        .map_err(|e| ScorecardError::Message(format!("encode finding: {e}")))?;
    parts.push(format!("\"finding\":{finding}"));
    Ok(format!("{{{}}}", parts.join(",")))
}
