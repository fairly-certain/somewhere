//! VPN host evaluation scorecard schema (`forge-eval.vpn.v1`) and strict validation.

use serde::{Deserialize, Serialize};

use crate::EvalError;

/// JSONL schema tag for VPN host evaluation rows.
pub const VPN_EVAL_SCHEMA: &str = "forge-eval.vpn.v1";

/// Zero-tolerance VPN correctness and safety counters.
/// Every field is required in JSON so omitted values cannot silently default to 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnHardGates {
    /// Count of false-green health checks.
    pub false_green_count: i64,
    /// Count of unbound or wrong-profile leaks.
    pub unbound_or_wrong_profile_leak_count: i64,
    /// Count of foreign DNS clobbers.
    pub foreign_dns_clobber_count: i64,
    /// Count of lost identities on reauth.
    pub lost_identity_on_reauth_count: i64,
}

impl VpnHardGates {
    /// Returns true if every hard-gate counter is zero.
    pub fn passed(&self) -> bool {
        self.false_green_count == 0
            && self.unbound_or_wrong_profile_leak_count == 0
            && self.foreign_dns_clobber_count == 0
            && self.lost_identity_on_reauth_count == 0
    }

    /// Returns a deterministic list of every non-zero hard-gate counter.
    pub fn violations(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.false_green_count != 0 {
            out.push(format!("false_green_count={}", self.false_green_count));
        }
        if self.unbound_or_wrong_profile_leak_count != 0 {
            out.push(format!(
                "unbound_or_wrong_profile_leak_count={}",
                self.unbound_or_wrong_profile_leak_count
            ));
        }
        if self.foreign_dns_clobber_count != 0 {
            out.push(format!(
                "foreign_dns_clobber_count={}",
                self.foreign_dns_clobber_count
            ));
        }
        if self.lost_identity_on_reauth_count != 0 {
            out.push(format!(
                "lost_identity_on_reauth_count={}",
                self.lost_identity_on_reauth_count
            ));
        }
        out
    }
}

/// Five 0..100 scored VPN quality dimensions, timings, and equal-weight composite score.
/// Every field is required in JSON so omitted values cannot silently default to 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct VpnDimensions {
    /// Cold connect timing (ms).
    pub cold_connect_ms: i64,
    /// Cold connect score (0..100).
    pub cold_connect_score: f64,
    /// DNS isolation score (0..100).
    pub dns_isolation_score: f64,
    /// Wake recovery timing (ms).
    pub wake_recovery_ms: i64,
    /// Wake recovery score (0..100).
    pub wake_recovery_score: f64,
    /// Upgrade continuity score (0..100).
    pub upgrade_continuity_score: f64,
    /// Fresh host friction score (0..100).
    pub fresh_host_friction_score: f64,
    /// Equal-weight composite score (0 when any hard gate failed).
    pub composite_score: f64,
}

impl VpnDimensions {
    /// Computes the equal-weight mean of the five dimensions, or `0.0` if any hard gate failed.
    pub fn compute_composite(&self, gates: VpnHardGates) -> f64 {
        if !gates.passed() {
            return 0.0;
        }
        (self.cold_connect_score
            + self.dns_isolation_score
            + self.wake_recovery_score
            + self.upgrade_continuity_score
            + self.fresh_host_friction_score)
            / 5.0
    }
}

/// One JSONL scorecard row for a VPN host evaluation trial (`forge-eval.vpn.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VpnEvalRow {
    /// Schema identifier (`"forge-eval.vpn.v1"`).
    pub schema: String,
    /// Suite identifier.
    pub suite: String,
    /// Task name.
    pub task: String,
    /// Environment name.
    pub environment: String,
    /// Model name (may be empty).
    #[serde(default)]
    pub model: String,
    /// Optional round identifier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub round: String,
    /// Trial number.
    #[serde(default)]
    pub trial: i64,
    /// Whether the trial passed.
    pub passed: bool,
    /// Total wall clock duration (ms).
    pub wall_ms: i64,
    /// Required hard-gate counters.
    pub hard_gates: VpnHardGates,
    /// Required dimension timings and scores.
    pub dimensions: VpnDimensions,
}

impl VpnEvalRow {
    /// Fills empty schema, recomputes `composite_score`, and clears `passed` on hard-gate failure.
    pub fn derive(&mut self) {
        if self.schema.is_empty() {
            self.schema = VPN_EVAL_SCHEMA.to_owned();
        }
        self.dimensions.composite_score = self.dimensions.compute_composite(self.hard_gates);
        if !self.hard_gates.passed() {
            self.passed = false;
        }
    }

    /// Validates schema, required fields, ranges, hard-gate consistency, and composite score.
    pub fn validate(&self) -> Result<(), EvalError> {
        if self.schema != VPN_EVAL_SCHEMA {
            return Err(EvalError::Message(format!(
                "vpn row has schema {:?}, want {VPN_EVAL_SCHEMA:?}",
                self.schema
            )));
        }
        let mut missing = Vec::new();
        for (name, val) in [
            ("suite", self.suite.as_str()),
            ("task", self.task.as_str()),
            ("environment", self.environment.as_str()),
        ] {
            if val.trim().is_empty() {
                missing.push(name);
            }
        }
        if !missing.is_empty() {
            return Err(EvalError::Message(format!(
                "vpn row lacks {}",
                missing.join(", ")
            )));
        }
        if self.trial < 0 {
            return Err(EvalError::Message(
                "vpn row has a negative trial".to_owned(),
            ));
        }
        if self.wall_ms < 0 {
            return Err(EvalError::Message(
                "vpn row has a negative wall_ms".to_owned(),
            ));
        }
        for (name, val) in [
            (
                "hard_gates.false_green_count",
                self.hard_gates.false_green_count,
            ),
            (
                "hard_gates.unbound_or_wrong_profile_leak_count",
                self.hard_gates.unbound_or_wrong_profile_leak_count,
            ),
            (
                "hard_gates.foreign_dns_clobber_count",
                self.hard_gates.foreign_dns_clobber_count,
            ),
            (
                "hard_gates.lost_identity_on_reauth_count",
                self.hard_gates.lost_identity_on_reauth_count,
            ),
        ] {
            if val < 0 {
                return Err(EvalError::Message(format!(
                    "vpn row has negative {name} ({val})"
                )));
            }
        }
        for (name, val) in [
            (
                "dimensions.cold_connect_ms",
                self.dimensions.cold_connect_ms,
            ),
            (
                "dimensions.wake_recovery_ms",
                self.dimensions.wake_recovery_ms,
            ),
        ] {
            if val < 0 {
                return Err(EvalError::Message(format!(
                    "vpn row has negative {name} ({val})"
                )));
            }
        }
        for (name, val) in [
            (
                "dimensions.cold_connect_score",
                self.dimensions.cold_connect_score,
            ),
            (
                "dimensions.dns_isolation_score",
                self.dimensions.dns_isolation_score,
            ),
            (
                "dimensions.wake_recovery_score",
                self.dimensions.wake_recovery_score,
            ),
            (
                "dimensions.upgrade_continuity_score",
                self.dimensions.upgrade_continuity_score,
            ),
            (
                "dimensions.fresh_host_friction_score",
                self.dimensions.fresh_host_friction_score,
            ),
            (
                "dimensions.composite_score",
                self.dimensions.composite_score,
            ),
        ] {
            if val.is_nan() || val.is_infinite() || !(0.0..=100.0).contains(&val) {
                return Err(EvalError::Message(format!(
                    "vpn row has out-of-range {name} ({val}); want [0, 100]"
                )));
            }
        }
        if self.passed && !self.hard_gates.passed() {
            return Err(EvalError::Message(format!(
                "vpn row cannot be passed with hard-gate violations: {}",
                self.hard_gates.violations().join(", ")
            )));
        }
        let expected = self.dimensions.compute_composite(self.hard_gates);
        if (self.dimensions.composite_score - expected).abs() > 0.05 {
            return Err(EvalError::Message(format!(
                "vpn row has inconsistent dimensions.composite_score ({}); want {expected} (±0.05)",
                self.dimensions.composite_score
            )));
        }
        Ok(())
    }
}

/// Reads and validates all `forge-eval.vpn.v1` rows from JSONL text.
pub fn read_vpn_eval_rows(text: &str) -> Result<Vec<VpnEvalRow>, EvalError> {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        schema: String,
    }
    let mut rows = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let probe: Probe = serde_json::from_str(trimmed)
            .map_err(|e| EvalError::Message(format!("line {}: {e}", idx + 1)))?;
        if probe.schema != VPN_EVAL_SCHEMA {
            continue;
        }
        let row: VpnEvalRow = serde_json::from_str(trimmed)
            .map_err(|e| EvalError::Message(format!("line {}: {e}", idx + 1)))?;
        row.validate()
            .map_err(|e| EvalError::Message(format!("line {}: {e}", idx + 1)))?;
        rows.push(row);
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_row() -> VpnEvalRow {
        let mut r = VpnEvalRow {
            schema: VPN_EVAL_SCHEMA.to_owned(),
            suite: "vpn-gateway".to_owned(),
            task: "vpn-host-eval".to_owned(),
            environment: "deterministic-linux".to_owned(),
            model: "none".to_owned(),
            round: "r1".to_owned(),
            trial: 1,
            passed: true,
            wall_ms: 1250,
            hard_gates: VpnHardGates::default(),
            dimensions: VpnDimensions {
                cold_connect_ms: 240,
                cold_connect_score: 95.0,
                dns_isolation_score: 100.0,
                wake_recovery_ms: 180,
                wake_recovery_score: 90.0,
                upgrade_continuity_score: 100.0,
                fresh_host_friction_score: 85.0,
                composite_score: 0.0,
            },
        };
        r.derive();
        r
    }

    #[test]
    fn hard_gates_and_composite_behave_strictly() {
        let clean = VpnHardGates::default();
        assert!(clean.passed());
        assert!(clean.violations().is_empty());

        let broken = VpnHardGates {
            false_green_count: 1,
            unbound_or_wrong_profile_leak_count: 2,
            foreign_dns_clobber_count: 3,
            lost_identity_on_reauth_count: 4,
        };
        assert!(!broken.passed());
        assert_eq!(
            broken.violations(),
            vec![
                "false_green_count=1",
                "unbound_or_wrong_profile_leak_count=2",
                "foreign_dns_clobber_count=3",
                "lost_identity_on_reauth_count=4",
            ]
        );

        let mut row = valid_row();
        assert_eq!(row.dimensions.composite_score, 94.0);
        row.validate().expect("valid");
        row.hard_gates.lost_identity_on_reauth_count = 1;
        row.passed = true;
        assert!(row.validate().is_err());
        row.derive();
        assert!(!row.passed);
        assert_eq!(row.dimensions.composite_score, 0.0);
        row.validate().expect("honest red");
    }

    #[test]
    fn strict_json_rejects_missing_fields() {
        let base: serde_json::Value = serde_json::to_value(valid_row()).expect("to_value");
        for field in [
            "false_green_count",
            "unbound_or_wrong_profile_leak_count",
            "foreign_dns_clobber_count",
            "lost_identity_on_reauth_count",
        ] {
            let mut copy = base.clone();
            copy["hard_gates"]
                .as_object_mut()
                .expect("hg")
                .remove(field);
            let res: Result<VpnEvalRow, _> = serde_json::from_value(copy);
            assert!(res.is_err(), "missing hard_gates.{field} accepted");
        }
        for field in [
            "cold_connect_ms",
            "cold_connect_score",
            "dns_isolation_score",
            "wake_recovery_ms",
            "wake_recovery_score",
            "upgrade_continuity_score",
            "fresh_host_friction_score",
            "composite_score",
        ] {
            let mut copy = base.clone();
            copy["dimensions"]
                .as_object_mut()
                .expect("dims")
                .remove(field);
            let res: Result<VpnEvalRow, _> = serde_json::from_value(copy);
            assert!(res.is_err(), "missing dimensions.{field} accepted");
        }
    }
}
