//! Shared person-level and delegation compute allowance policy, USD-to-micro-USD conversion,
//! UTC spend bucketing, and active-sandbox row classification.
//!
//! All integer arithmetic in this module is checked or saturating (`#[deny(clippy::arithmetic_side_effects)]`).
#![deny(clippy::arithmetic_side_effects)]

use jiff::Timestamp;
use serde_json::Value;
use sw_kernel_types::{ComputeAllowance, Delegation};

/// Machine lifecycle states that do not count as active sandboxes for concurrency limits.
pub const AT_REST_STATES: &[&str] = &["stopped", "suspended", "defined", "snapshot", "destroyed"];

/// Default lease duration in minutes when neither the request nor `compute_allowance` specifies
/// one (`15` minutes = `0.25` hours).
pub const DEFAULT_LEASE_MINUTES: u32 = 15;

/// Exact IEEE-754 representation of `2^64` (`u64::MAX + 1`). Any finite `f64 >= U64_UPPER_BOUND_F64`
/// overflows `u64` (note that `u64::MAX as f64` rounds up to this exact value).
const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0;

/// Person-level default compute allowance policy wired from `placement.allowance` in config.
///
/// Tracks `max_usd_per_run`, `max_usd_per_day`, and hard `max_lease_seconds` separately and
/// intersects with any delegation [`ComputeAllowance`] so neither a delegation nor caller-supplied
/// fields can exceed the person's configured bounds.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PersonAllowancePolicy {
    pub allow_billing_models: Vec<String>,
    pub max_usd_per_run: Option<f64>,
    pub max_usd_per_day: Option<f64>,
    pub max_concurrent_sandboxes: Option<u32>,
    pub max_lease_seconds: Option<u64>,
}

impl From<ComputeAllowance> for PersonAllowancePolicy {
    fn from(a: ComputeAllowance) -> Self {
        Self {
            allow_billing_models: a.allow_billing_models,
            max_usd_per_run: a.payg_max_usd_per_run,
            max_usd_per_day: None,
            max_concurrent_sandboxes: a.max_concurrent_sandboxes,
            max_lease_seconds: a
                .default_lease_minutes
                .map(|m| u64::from(m).saturating_mul(60)),
        }
    }
}

/// Effective allowance produced by intersecting an optional [`PersonAllowancePolicy`] with an
/// optional delegation [`ComputeAllowance`].
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveAllowance {
    pub allow_billing_models: Vec<String>,
    pub max_usd_per_run: Option<f64>,
    pub max_usd_per_day: Option<f64>,
    pub max_concurrent_sandboxes: Option<u32>,
    pub default_lease_seconds: Option<u64>,
    pub max_lease_seconds: Option<u64>,
    pub require_residency: Option<String>,
}

/// Failure returned when allowance policy intersection or spend conversion fails closed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct AllowanceError {
    pub message: String,
}

impl AllowanceError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Formats `ts` as a UTC `YYYY-MM-DD` date string for durable daily spend bucketing.
pub fn utc_date_string(ts: Timestamp) -> String {
    ts.to_zoned(jiff::tz::TimeZone::UTC).date().to_string()
}

fn usd_to_micro_usd_checked(usd: f64, label: &str, round_up: bool) -> Result<u64, AllowanceError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(AllowanceError::new(format!(
            "invalid non-finite or negative {label} ({usd:?}); failing closed"
        )));
    }
    let raw = usd * 1_000_000.0;
    let scaled = if round_up { raw.ceil() } else { raw.round() };
    if !scaled.is_finite() || scaled < 0.0 || scaled >= U64_UPPER_BOUND_F64 {
        let kind = if round_up {
            "micro-USD"
        } else {
            "micro-USD cap"
        };
        return Err(AllowanceError::new(format!(
            "overflow computing {kind} for {label} ({usd:?}); failing closed"
        )));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(scaled as u64)
}

/// Converts a finite non-negative USD amount into integer micro-USD rounded up so reservations
/// never under-count fractional cents. Fails closed on non-finite, negative, or overflowing inputs.
pub fn usd_to_micro_usd_ceil_checked(usd: f64, label: &str) -> Result<u64, AllowanceError> {
    usd_to_micro_usd_checked(usd, label, true)
}

/// Converts a finite non-negative USD cap into integer micro-USD rounded to the nearest micro-USD.
/// Fails closed on non-finite, negative, or overflowing inputs.
pub fn usd_to_micro_usd_cap_checked(usd: f64, label: &str) -> Result<u64, AllowanceError> {
    usd_to_micro_usd_checked(usd, label, false)
}

/// Computes estimated PAYG USD cost for one run across `shards` over `lease_seconds`, failing
/// closed on non-finite or negative rates or non-finite products.
pub fn estimated_payg_run_usd_checked(
    per_hour: f64,
    lease_seconds: u64,
    shards: u32,
) -> Result<(f64, u64), AllowanceError> {
    if !per_hour.is_finite() || per_hour < 0.0 {
        return Err(AllowanceError::new(format!(
            "invalid provider hourly rate per_hour={per_hour:?}; failing closed"
        )));
    }
    let lease_secs = lease_seconds.max(1);
    let max_lease_hours = (lease_secs as f64) / 3600.0;
    let estimated = per_hour * max_lease_hours * f64::from(shards.max(1));
    if !estimated.is_finite() || estimated < 0.0 {
        return Err(AllowanceError::new(format!(
            "non-finite or negative estimated PAYG run cost ({estimated:?}); failing closed"
        )));
    }
    Ok((estimated, lease_secs))
}

fn validate_usd_cap(value: f64, label: &str) -> Result<f64, AllowanceError> {
    if !value.is_finite() || value < 0.0 {
        return Err(AllowanceError::new(format!(
            "invalid non-finite or negative {label}; failing closed"
        )));
    }
    Ok(value)
}

/// Intersects an optional person-level [`PersonAllowancePolicy`] with an optional delegation
/// [`ComputeAllowance`] so a delegation can never exceed the person's configured bounds.
pub fn intersect_policies(
    person: Option<&PersonAllowancePolicy>,
    delegation: Option<&Delegation>,
) -> Result<Option<EffectiveAllowance>, AllowanceError> {
    let del = delegation.and_then(|d| d.compute_allowance.as_ref());
    if person.is_none() && del.is_none() {
        return Ok(None);
    }
    let allow_billing_models = match (
        person.map(|p| p.allow_billing_models.as_slice()),
        del.map(|d| d.allow_billing_models.as_slice()),
    ) {
        (Some(p), Some(d)) if !p.is_empty() && !d.is_empty() => {
            let intersected: Vec<String> = d
                .iter()
                .filter(|m| p.iter().any(|pm| pm == *m))
                .cloned()
                .collect();
            if intersected.is_empty() {
                return Err(AllowanceError::new(format!(
                    "delegation allow_billing_models {d:?} has no overlap with person default {p:?}"
                )));
            }
            intersected
        }
        (Some(p), _) if !p.is_empty() => p.to_vec(),
        (_, Some(d)) if !d.is_empty() => d.to_vec(),
        _ => Vec::new(),
    };
    let max_usd_per_run = match (
        person.and_then(|p| p.max_usd_per_run),
        del.and_then(|d| d.payg_max_usd_per_run),
    ) {
        (Some(a), Some(b)) => {
            let a = validate_usd_cap(a, "max_usd_per_run")?;
            let b = validate_usd_cap(b, "max_usd_per_run")?;
            Some(a.min(b))
        }
        (Some(v), None) | (None, Some(v)) => Some(validate_usd_cap(v, "max_usd_per_run")?),
        (None, None) => None,
    };
    let max_usd_per_day = match person.and_then(|p| p.max_usd_per_day) {
        Some(v) => Some(validate_usd_cap(v, "max_usd_per_day")?),
        None => None,
    };
    let max_concurrent_sandboxes = match (
        person.and_then(|p| p.max_concurrent_sandboxes),
        del.and_then(|d| d.max_concurrent_sandboxes),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let max_lease_seconds = person.and_then(|p| p.max_lease_seconds);
    let del_lease_seconds = del
        .and_then(|d| d.default_lease_minutes)
        .map(|m| u64::from(m).saturating_mul(60));
    let default_lease_seconds = match (max_lease_seconds, del_lease_seconds) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let require_residency = del.and_then(|d| d.require_residency.clone());
    Ok(Some(EffectiveAllowance {
        allow_billing_models,
        max_usd_per_run,
        max_usd_per_day,
        max_concurrent_sandboxes,
        default_lease_seconds,
        max_lease_seconds,
        require_residency,
    }))
}

/// Computes the effective allowance from an optional delegation and an optional person-level
/// policy (argument order matching `sw_family_compute::allowance::effective_allowance`).
pub fn effective_allowance(
    delegation: Option<&Delegation>,
    person_policy: Option<&PersonAllowancePolicy>,
) -> Result<Option<EffectiveAllowance>, AllowanceError> {
    intersect_policies(person_policy, delegation)
}

/// Returns `true` when a `machines` View row represents an active (non-at-rest) sandbox.
pub fn is_active_sandbox_row(row: &Value) -> bool {
    let current = row.get("current").unwrap_or(row);
    if current.is_null() {
        return false;
    }
    let state = current
        .get("observed")
        .and_then(Value::as_str)
        .or_else(|| current.pointer("/fleet/state").and_then(Value::as_str))
        .or_else(|| current.get("state").and_then(Value::as_str));
    !matches!(state, Some(s) if AT_REST_STATES.contains(&s))
}

/// Counts active (non-at-rest) sandboxes in a slice of `machines` View rows.
pub fn count_active_sandbox_rows(rows: &[Value]) -> usize {
    rows.iter().filter(|row| is_active_sandbox_row(row)).count()
}

/// Sums daily micro-USD spend values using saturating addition.
pub fn sum_daily_spend_micro_usd(values: impl IntoIterator<Item = u64>) -> u64 {
    values.into_iter().fold(0u64, u64::saturating_add)
}

/// Shared PAYG allowance boundary vector evaluated by both `sw-family-compute` and
/// `sw-family-machines` so cross-family allowance equivalence is proven against one table.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PaygBoundaryVector {
    pub label: &'static str,
    pub per_hour: f64,
    pub lease_seconds: u64,
    pub shards: u32,
    pub max_usd_per_run: Option<f64>,
    pub max_usd_per_day: Option<f64>,
    pub prior_daily_micro_usd: u64,
    pub expect_allow: bool,
}

/// Canonical boundary vectors covering zero cap, NaN/Inf/negative rates and caps,
/// `u64::MAX` saturation, half-down/half-up rounding, exact cap boundary, and cap + 1 micro-USD.
pub const PAYG_BOUNDARY_VECTORS: &[PaygBoundaryVector] = &[
    PaygBoundaryVector {
        label: "zero_run_cap_refuses_zero_rate",
        per_hour: 0.0,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(0.0),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "zero_day_cap_refuses_positive_rate",
        per_hour: 0.10,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: None,
        max_usd_per_day: Some(0.0),
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "nan_rate_fails_closed",
        per_hour: f64::NAN,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(10.0),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "pos_inf_rate_fails_closed",
        per_hour: f64::INFINITY,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(10.0),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "neg_inf_rate_fails_closed",
        per_hour: f64::NEG_INFINITY,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(10.0),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "negative_rate_fails_closed",
        per_hour: -0.01,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(10.0),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "nan_cap_fails_closed",
        per_hour: 0.10,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(f64::NAN),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "inf_cap_fails_closed",
        per_hour: 0.10,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(f64::INFINITY),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "negative_day_cap_fails_closed",
        per_hour: 0.10,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: None,
        max_usd_per_day: Some(-1.0),
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "f64_max_cap_overflow_fails_closed",
        per_hour: 0.0,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(f64::MAX),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "prior_daily_u64_max_saturation_refuses",
        per_hour: 0.000_010,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(10.0),
        max_usd_per_day: Some(10.0),
        prior_daily_micro_usd: u64::MAX - 5,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "rounding_half_down_cap_allows_zero_cost",
        per_hour: 0.0,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(0.000_000_4),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: true,
    },
    PaygBoundaryVector {
        label: "rounding_half_down_cap_refuses_ceil_one_micro",
        per_hour: 0.000_000_1,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(0.000_000_4),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "rounding_half_up_cap_allows_ceil_one_micro",
        per_hour: 0.000_000_1,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(0.000_000_5),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: true,
    },
    PaygBoundaryVector {
        label: "exact_run_cap_boundary_allows",
        per_hour: 1.0,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(1.0),
        max_usd_per_day: Some(1.0),
        prior_daily_micro_usd: 0,
        expect_allow: true,
    },
    PaygBoundaryVector {
        label: "run_cap_plus_one_micro_refuses",
        per_hour: 1.000_001,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(1.0),
        max_usd_per_day: None,
        prior_daily_micro_usd: 0,
        expect_allow: false,
    },
    PaygBoundaryVector {
        label: "exact_day_cap_boundary_allows",
        per_hour: 1.0,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(5.0),
        max_usd_per_day: Some(5.0),
        prior_daily_micro_usd: 4_000_000,
        expect_allow: true,
    },
    PaygBoundaryVector {
        label: "day_cap_plus_one_micro_refuses",
        per_hour: 1.0,
        lease_seconds: 3600,
        shards: 1,
        max_usd_per_run: Some(5.0),
        max_usd_per_day: Some(5.0),
        prior_daily_micro_usd: 4_000_001,
        expect_allow: false,
    },
];

/// Sums `daily_spend_micro_usd[bucket_key]` across a page of `placements` View rows using
/// saturating addition.
pub fn daily_spend_from_placements_rows(rows: &[Value], bucket_key: &str) -> u64 {
    sum_daily_spend_micro_usd(rows.iter().filter_map(|row| {
        row.get("current")
            .unwrap_or(row)
            .get("daily_spend_micro_usd")
            .and_then(|m| m.get(bucket_key))
            .and_then(Value::as_u64)
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_kernel_types::DecisionId;

    use super::*;

    fn delegation_with(allowance: ComputeAllowance) -> Delegation {
        Delegation {
            for_person: "alice@host".parse().expect("principal"),
            ceiling: "offload".into(),
            expires: Timestamp::UNIX_EPOCH,
            granted_by: DecisionId::from_parts(Timestamp::UNIX_EPOCH, 1),
            proxy: None,
            compute_allowance: Some(allowance),
        }
    }

    #[test]
    fn utc_date_string_formats_utc_day_across_midnight_boundary() {
        let before: Timestamp = "2026-12-30T23:59:59Z".parse().expect("ts");
        let after: Timestamp = "2026-12-31T00:00:00Z".parse().expect("ts");
        assert_eq!(utc_date_string(before), "2026-12-30");
        assert_eq!(utc_date_string(after), "2026-12-31");
    }

    #[test]
    fn usd_to_micro_usd_rounds_and_rejects_nan_inf_negative_and_overflow() {
        assert_eq!(usd_to_micro_usd_ceil_checked(0.0, "zero").unwrap(), 0);
        assert_eq!(usd_to_micro_usd_cap_checked(0.0, "zero").unwrap(), 0);
        assert_eq!(
            usd_to_micro_usd_ceil_checked(0.000_000_1, "tiny").unwrap(),
            1
        );
        assert_eq!(
            usd_to_micro_usd_cap_checked(0.000_000_4, "tiny").unwrap(),
            0
        );
        assert_eq!(
            usd_to_micro_usd_cap_checked(0.000_000_6, "tiny").unwrap(),
            1
        );
        assert_eq!(
            usd_to_micro_usd_cap_checked(1.25, "cap").unwrap(),
            1_250_000
        );

        for bad in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.000_001,
            -100.0,
            f64::MAX,
            U64_UPPER_BOUND_F64 / 1_000_000.0,
            (u64::MAX as f64) / 1_000_000.0,
        ] {
            assert!(
                usd_to_micro_usd_ceil_checked(bad, "ceil").is_err(),
                "expected ceil overflow/invalid error for {bad:?}"
            );
            assert!(
                usd_to_micro_usd_cap_checked(bad, "cap").is_err(),
                "expected cap overflow/invalid error for {bad:?}"
            );
        }
    }

    #[test]
    fn estimated_payg_run_usd_handles_bounds_and_rejects_bad_rates() {
        let (usd, secs) = estimated_payg_run_usd_checked(0.40, 900, 1).expect("valid");
        assert_eq!(secs, 900);
        assert!((usd - 0.10).abs() < 1e-9);

        let (usd_zero_lease, secs_clamped) =
            estimated_payg_run_usd_checked(3600.0, 0, 0).expect("clamped");
        assert_eq!(secs_clamped, 1);
        assert!((usd_zero_lease - 1.0).abs() < 1e-9);

        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
            assert!(estimated_payg_run_usd_checked(bad, 900, 1).is_err());
        }
        assert!(estimated_payg_run_usd_checked(f64::MAX, 3600, 2).is_err());
    }

    #[test]
    fn intersect_policies_and_effective_allowance_agree_and_fail_closed() {
        assert_eq!(intersect_policies(None, None).unwrap(), None);
        assert_eq!(effective_allowance(None, None).unwrap(), None);

        let person = PersonAllowancePolicy {
            allow_billing_models: vec!["local_free".into(), "payg".into()],
            max_usd_per_run: Some(2.0),
            max_usd_per_day: Some(5.0),
            max_concurrent_sandboxes: Some(3),
            max_lease_seconds: Some(1200),
        };
        let wider = delegation_with(ComputeAllowance {
            allow_billing_models: vec!["local_free".into(), "included_pool".into(), "payg".into()],
            payg_max_usd_per_run: Some(10.0),
            max_concurrent_sandboxes: Some(8),
            default_lease_minutes: Some(60),
            require_residency: Some("eu".into()),
        });
        let a = intersect_policies(Some(&person), Some(&wider))
            .unwrap()
            .unwrap();
        let b = effective_allowance(Some(&wider), Some(&person))
            .unwrap()
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.allow_billing_models, vec!["local_free", "payg"]);
        assert_eq!(a.max_usd_per_run, Some(2.0));
        assert_eq!(a.max_usd_per_day, Some(5.0));
        assert_eq!(a.max_concurrent_sandboxes, Some(3));
        assert_eq!(a.default_lease_seconds, Some(1200));
        assert_eq!(a.max_lease_seconds, Some(1200));
        assert_eq!(a.require_residency.as_deref(), Some("eu"));

        // Huge default_lease_minutes saturates instead of overflowing u64.
        let huge_lease = delegation_with(ComputeAllowance {
            default_lease_minutes: Some(u32::MAX),
            ..ComputeAllowance::default()
        });
        let eff_huge = intersect_policies(None, Some(&huge_lease))
            .unwrap()
            .unwrap();
        assert_eq!(
            eff_huge.default_lease_seconds,
            Some(u64::from(u32::MAX).saturating_mul(60))
        );

        // From<ComputeAllowance> matches PersonAllowancePolicy conversion.
        let converted = PersonAllowancePolicy::from(ComputeAllowance {
            allow_billing_models: vec!["payg".into()],
            payg_max_usd_per_run: Some(1.5),
            max_concurrent_sandboxes: Some(2),
            default_lease_minutes: Some(30),
            require_residency: None,
        });
        assert_eq!(converted.max_lease_seconds, Some(1800));
        assert_eq!(converted.max_usd_per_day, None);

        // Disjoint billing models and invalid caps fail closed.
        let disjoint = delegation_with(ComputeAllowance {
            allow_billing_models: vec!["included_pool".into()],
            ..ComputeAllowance::default()
        });
        assert!(intersect_policies(Some(&person), Some(&disjoint)).is_err());

        for bad in [f64::NAN, f64::INFINITY, -1.0] {
            let bad_run = PersonAllowancePolicy {
                max_usd_per_run: Some(bad),
                ..PersonAllowancePolicy::default()
            };
            let bad_day = PersonAllowancePolicy {
                max_usd_per_day: Some(bad),
                ..PersonAllowancePolicy::default()
            };
            assert!(intersect_policies(Some(&bad_run), None).is_err());
            assert!(intersect_policies(Some(&bad_day), None).is_err());
        }
    }

    #[test]
    fn active_sandbox_and_daily_spend_helpers_saturate_on_u64_max() {
        let rows = vec![
            json!({"current": {"observed": "running"}}),
            json!({"current": {"fleet": {"state": "starting"}}}),
            json!({"current": {"state": "stopped"}}),
            json!({"current": {"observed": "suspended"}}),
            json!({"current": {"observed": "defined"}}),
            json!({"current": {"observed": "snapshot"}}),
            json!({"current": {"observed": "destroyed"}}),
            json!({"current": null}),
            json!({"observed": "running"}),
        ];
        assert_eq!(count_active_sandbox_rows(&rows), 3);

        let key = "daily_spend:alice:2026-12-30";
        let placements = vec![
            json!({"current": {"daily_spend_micro_usd": {key: u64::MAX - 5}}}),
            json!({"current": {"daily_spend_micro_usd": {key: 100}}}),
            json!({"daily_spend_micro_usd": {key: 50}}),
            json!({"current": {"daily_spend_micro_usd": {"other": 999}}}),
        ];
        assert_eq!(daily_spend_from_placements_rows(&placements, key), u64::MAX);
        assert_eq!(sum_daily_spend_micro_usd([u64::MAX, 1]), u64::MAX);
    }
}
