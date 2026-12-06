//! Person-level and delegation `ComputeAllowance` enforcement and active billing-alert collection.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::Value;
use sw_compose::FamilyDaemon as Daemon;
use sw_compute::{BillingModel, Cost, DataResidency, Instance};
use sw_kernel_types::reason::SW_BILLING_UNMANAGEABLE;
use sw_kernel_types::{ComputeAllowance, Delegation};

use crate::Family;
use crate::failure::ComputeFailure;
use crate::placement::Ledger;
use crate::providers::{ProviderRow, view};

const AT_REST_STATES: &[&str] = &["stopped", "suspended", "defined", "snapshot", "destroyed"];

/// Default lease duration in minutes when neither the request nor `compute_allowance` specifies
/// one (`15` minutes = `0.25` hours).
pub(crate) const DEFAULT_LEASE_MINUTES: u32 = 15;

/// Person-level default compute allowance policy wired from `placement.allowance` in `forge.yaml`.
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

/// Formats `ts` as a UTC `YYYY-MM-DD` date string for durable daily spend bucketing.
pub(crate) fn utc_date_string(ts: Timestamp) -> String {
    ts.to_zoned(jiff::tz::TimeZone::UTC).date().to_string()
}

/// Collects instance IDs and `account_scope`s with an active `SW_BILLING_UNMANAGEABLE` alert
/// from both the live tracker and the kernel `notifications` View.
pub(crate) async fn active_billing_alerts(family: &Family, daemon: &Daemon) -> BTreeSet<String> {
    let mut alerts = family.freshness.active_billing_unmanageable();
    if let Ok(page) = daemon.view(view(sw_kernel_types::notify::VIEW)).await {
        collect_billing_alerts_from_notifications(&page.rows, &mut alerts);
    }
    alerts
}

/// Extracts active `SW_BILLING_UNMANAGEABLE` instance/scope keys from `notifications` View rows.
pub(crate) fn collect_billing_alerts_from_notifications(
    rows: &[Value],
    out: &mut BTreeSet<String>,
) {
    for row in rows {
        let is_alerting = row.get("alert").and_then(Value::as_bool) == Some(true)
            || row.pointer("/current/status").and_then(Value::as_str) == Some("alerting");
        if !is_alerting {
            continue;
        }
        let reason_matches = row.pointer("/current/reason").and_then(Value::as_str)
            == Some(SW_BILLING_UNMANAGEABLE.as_str());
        let subject = row.get("subject").and_then(Value::as_str).unwrap_or("");
        let subject_instance = subject
            .strip_prefix("compute:")
            .and_then(|rest| rest.strip_suffix(":billing_unmanageable"));
        if !reason_matches && subject_instance.is_none() {
            continue;
        }
        if let Some(inst) = subject_instance.filter(|s| !s.is_empty()) {
            out.insert(inst.to_owned());
        }
        if let Some(inst) = row
            .pointer("/current/instance")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.insert(inst.to_owned());
        }
        if let Some(scope) = row
            .pointer("/current/scope")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            out.insert(scope.to_owned());
        }
    }
}

/// Counts active (non-at-rest) sandboxes in the daemon's `machines` View.
pub(crate) async fn active_sandbox_count(daemon: &Daemon) -> usize {
    let Ok(page) = daemon.view(view(crate::MACHINES_VIEW)).await else {
        return 0;
    };
    page.rows
        .iter()
        .filter(|row| {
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
        })
        .count()
}

/// Parameters for one `ComputeAllowance` admission check.
#[derive(Debug, Clone, Default)]
pub(crate) struct AllowanceRequest {
    pub(crate) memory_mib: Option<u64>,
    pub(crate) lease_minutes: Option<u32>,
    pub(crate) shards: Option<u32>,
    pub(crate) active_sandboxes: usize,
    pub(crate) active_reserved_micro_usd: u64,
    pub(crate) active_reserved_shards: u32,
    pub(crate) daily_spend_micro_usd: u64,
}

/// Deterministic worst-case run spend estimate computed for one placement or advice request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct AllowanceEstimate {
    pub(crate) lease_minutes: u32,
    pub(crate) lease_seconds: u64,
    pub(crate) shards: u32,
    pub(crate) max_lease_hours: f64,
    pub(crate) estimated_run_usd: Option<f64>,
    pub(crate) reserved_micro_usd: Option<u64>,
}

/// Converts a finite non-negative USD amount into integer micro-USD rounded up so reservations
/// never under-count fractional cents. Fails closed on non-finite or negative amounts.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn usd_to_micro_usd_ceil_checked(usd: f64, label: &str) -> Result<u64, ComputeFailure> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(ComputeFailure::Allowance(format!(
            "invalid non-finite or negative {label} ({usd:?}); failing closed"
        )));
    }
    let scaled = (usd * 1_000_000.0).ceil();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (u64::MAX as f64) {
        return Err(ComputeFailure::Allowance(format!(
            "overflow computing micro-USD for {label} ({usd:?}); failing closed"
        )));
    }
    Ok(scaled as u64)
}

/// Converts a finite non-negative USD cap into integer micro-USD rounded to the nearest micro-USD.
/// Fails closed on non-finite or negative caps.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn usd_to_micro_usd_cap_checked(usd: f64, label: &str) -> Result<u64, ComputeFailure> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(ComputeFailure::Allowance(format!(
            "invalid non-finite or negative {label} ({usd:?}); failing closed"
        )));
    }
    let scaled = (usd * 1_000_000.0).round();
    if !scaled.is_finite() || scaled < 0.0 || scaled > (u64::MAX as f64) {
        return Err(ComputeFailure::Allowance(format!(
            "overflow computing micro-USD cap for {label} ({usd:?}); failing closed"
        )));
    }
    Ok(scaled as u64)
}

/// Sums currently active (unexpired) `reserved_micro_usd` and `shards` held under `spend_scope`
/// across every instance's placement ledger, excluding `exclude_operation` for idempotent retries.
pub(crate) fn active_scope_reservations(
    ledgers: &BTreeMap<String, Ledger>,
    spend_scope: &str,
    exclude_operation: &str,
    now: Timestamp,
) -> (u64, u32) {
    let mut micro_usd = 0u64;
    let mut shards = 0u32;
    for ledger in ledgers.values() {
        for reservation in &ledger.placements {
            if reservation.operation == exclude_operation || reservation.is_expired(now) {
                continue;
            }
            if reservation.spend_scope.as_deref() == Some(spend_scope) {
                micro_usd = micro_usd.saturating_add(reservation.reserved_micro_usd.unwrap_or(0));
                shards = shards.saturating_add(reservation.shards.unwrap_or(1));
            }
        }
    }
    (micro_usd, shards)
}

/// Sums durable per-person UTC-day PAYG spend across every instance's placement ledger for
/// `daily_bucket_key` (`daily_spend:<person>:<YYYY-MM-DD>`).
pub(crate) fn active_daily_spend(
    ledgers: &BTreeMap<String, Ledger>,
    daily_bucket_key: &str,
) -> u64 {
    ledgers
        .values()
        .filter_map(|l| l.daily_spend_micro_usd.get(daily_bucket_key).copied())
        .fold(0u64, u64::saturating_add)
}

fn effective_hourly_cost(
    row: Option<&ProviderRow>,
    instance: Option<&Instance>,
    memory_mib: Option<u64>,
) -> Option<Cost> {
    row.and_then(|r| {
        r.economics
            .as_ref()
            .and_then(|e| e.effective_hourly_cost(memory_mib))
    })
    .or_else(|| row.and_then(|r| r.cost.clone()))
    .or_else(|| instance.and_then(|i| i.placement.cost.clone()))
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EffectiveAllowance {
    pub(crate) allow_billing_models: Vec<String>,
    pub(crate) max_usd_per_run: Option<f64>,
    pub(crate) max_usd_per_day: Option<f64>,
    pub(crate) max_concurrent_sandboxes: Option<u32>,
    pub(crate) default_lease_seconds: Option<u64>,
    pub(crate) max_lease_seconds: Option<u64>,
    pub(crate) require_residency: Option<String>,
}

/// Computes the effective allowance from an optional delegation allowance and an optional
/// person-level policy. When both are present, their intersection is returned so a delegation
/// can never exceed the person's configured cap.
pub(crate) fn effective_allowance(
    delegation: Option<&Delegation>,
    person_policy: Option<&PersonAllowancePolicy>,
) -> Result<Option<EffectiveAllowance>, ComputeFailure> {
    let del = delegation.and_then(|d| d.compute_allowance.as_ref());
    if person_policy.is_none() && del.is_none() {
        return Ok(None);
    }
    let allow_billing_models = match (
        person_policy.map(|p| p.allow_billing_models.as_slice()),
        del.map(|d| d.allow_billing_models.as_slice()),
    ) {
        (Some(p), Some(d)) if !p.is_empty() && !d.is_empty() => {
            let intersected: Vec<String> = d
                .iter()
                .filter(|m| p.iter().any(|pm| pm == *m))
                .cloned()
                .collect();
            if intersected.is_empty() {
                return Err(ComputeFailure::Allowance(format!(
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
        person_policy.and_then(|p| p.max_usd_per_run),
        del.and_then(|d| d.payg_max_usd_per_run),
    ) {
        (Some(a), Some(b)) => {
            if !a.is_finite() || a < 0.0 || !b.is_finite() || b < 0.0 {
                return Err(ComputeFailure::Allowance(
                    "invalid non-finite or negative max_usd_per_run; failing closed".into(),
                ));
            }
            Some(a.min(b))
        }
        (Some(v), None) | (None, Some(v)) => {
            if !v.is_finite() || v < 0.0 {
                return Err(ComputeFailure::Allowance(
                    "invalid non-finite or negative max_usd_per_run; failing closed".into(),
                ));
            }
            Some(v)
        }
        (None, None) => None,
    };
    let max_usd_per_day = match person_policy.and_then(|p| p.max_usd_per_day) {
        Some(v) if !v.is_finite() || v < 0.0 => {
            return Err(ComputeFailure::Allowance(
                "invalid non-finite or negative max_usd_per_day; failing closed".into(),
            ));
        }
        other => other,
    };
    let max_concurrent_sandboxes = match (
        person_policy.and_then(|p| p.max_concurrent_sandboxes),
        del.and_then(|d| d.max_concurrent_sandboxes),
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let max_lease_seconds = person_policy.and_then(|p| p.max_lease_seconds);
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

/// Computes worst-case run spend (`per_hour * max_lease_hours * shards`) and enforces the
/// effective allowance (delegation intersected with person-level policy) against single-run,
/// cumulative active spend reservations, durable UTC-day spend, and hard `max_lease_seconds`.
pub(crate) fn enforce_compute_allowance_request(
    delegation: Option<&Delegation>,
    person_policy: Option<&PersonAllowancePolicy>,
    row: Option<&ProviderRow>,
    instance: Option<&Instance>,
    req: &AllowanceRequest,
) -> Result<AllowanceEstimate, ComputeFailure> {
    let allowance = effective_allowance(delegation, person_policy)?;
    let shards = req.shards.unwrap_or(1).max(1);

    // Enforce hard max_lease_seconds ceiling on explicit lease_minutes requests.
    if let Some(req_mins) = req.lease_minutes
        && let Some(max_secs) = allowance.as_ref().and_then(|a| a.max_lease_seconds)
    {
        let requested_secs = u64::from(req_mins).saturating_mul(60);
        if requested_secs > max_secs {
            return Err(ComputeFailure::Allowance(format!(
                "requested lease_minutes={req_mins} ({requested_secs}s) exceeds placement.allowance max_lease_seconds ({max_secs}s)"
            )));
        }
    }

    let lease_seconds = match req.lease_minutes {
        Some(mins) => u64::from(mins.max(1)).saturating_mul(60),
        None => allowance
            .as_ref()
            .and_then(|a| a.default_lease_seconds)
            .unwrap_or_else(|| u64::from(DEFAULT_LEASE_MINUTES) * 60)
            .max(1),
    };
    let lease_minutes = u32::try_from(lease_seconds.div_ceil(60))
        .unwrap_or(u32::MAX)
        .max(1);
    let max_lease_hours = (lease_seconds as f64) / 3600.0;
    let effective_cost = effective_hourly_cost(row, instance, req.memory_mib);

    let billing_model = row
        .and_then(|r| r.economics.as_ref().map(|e| e.billing_model))
        .or_else(|| {
            if row.is_some_and(|r| r.cost.is_some())
                || instance.is_some_and(|i| i.placement.cost.is_some())
            {
                Some(BillingModel::Payg)
            } else if row.is_some_and(|r| r.primary) {
                Some(BillingModel::LocalFree)
            } else {
                None
            }
        });

    let (estimated_run_usd, reserved_micro_usd) = match &effective_cost {
        Some(cost) => {
            if !cost.per_hour.is_finite() || cost.per_hour < 0.0 {
                return Err(ComputeFailure::Allowance(format!(
                    "invalid provider hourly rate per_hour={:?}; failing closed",
                    cost.per_hour
                )));
            }
            let est = cost.per_hour * max_lease_hours * f64::from(shards);
            if !est.is_finite() || est < 0.0 {
                return Err(ComputeFailure::Allowance(format!(
                    "non-finite or negative estimated PAYG spend ({est:?}); failing closed"
                )));
            }
            let micro = usd_to_micro_usd_ceil_checked(est, "estimated_run_usd")?;
            (Some(est), Some(micro))
        }
        None => (None, None),
    };

    let estimate = AllowanceEstimate {
        lease_minutes,
        lease_seconds,
        shards,
        max_lease_hours,
        estimated_run_usd,
        reserved_micro_usd,
    };

    let Some(allowance) = allowance.as_ref() else {
        return Ok(estimate);
    };

    if !allowance.allow_billing_models.is_empty() {
        let model_str = billing_model.map_or("unknown", BillingModel::as_str);
        if !allowance
            .allow_billing_models
            .iter()
            .any(|allowed| allowed == model_str)
        {
            return Err(ComputeFailure::Allowance(format!(
                "compute allowance disallows billing_model {model_str:?} (allowed: {})",
                allowance.allow_billing_models.join(", ")
            )));
        }
    }

    if billing_model == Some(BillingModel::Payg)
        && (allowance.max_usd_per_run.is_some() || allowance.max_usd_per_day.is_some())
    {
        if let Some(max_usd) = allowance.max_usd_per_run
            && max_usd <= 0.0
        {
            return Err(ComputeFailure::Allowance(
                "compute allowance sets payg_max_usd_per_run=0.0, refusing PAYG spend".into(),
            ));
        }
        if let Some(max_day) = allowance.max_usd_per_day
            && max_day <= 0.0
        {
            return Err(ComputeFailure::Allowance(
                "compute allowance sets max_usd_per_day=0.0, refusing PAYG spend".into(),
            ));
        }
        match (&effective_cost, estimated_run_usd, reserved_micro_usd) {
            (Some(cost), Some(run_usd), Some(this_micro)) => {
                if let Some(max_usd) = allowance.max_usd_per_run {
                    let max_micro = usd_to_micro_usd_cap_checked(max_usd, "max_usd_per_run")?;
                    if this_micro > max_micro {
                        return Err(ComputeFailure::Allowance(format!(
                            "estimated PAYG run spend estimated_run_usd=${run_usd:.4} (per_hour=${:.4}, lease_minutes={lease_minutes}, shards={shards}) exceeds payg_max_usd_per_run max_usd=${max_usd:.4}",
                            cost.per_hour
                        )));
                    }
                    let total_micro = req.active_reserved_micro_usd.saturating_add(this_micro);
                    if total_micro > max_micro {
                        let active_usd = (req.active_reserved_micro_usd as f64) / 1_000_000.0;
                        let total_usd = (total_micro as f64) / 1_000_000.0;
                        return Err(ComputeFailure::Allowance(format!(
                            "cumulative PAYG spend ${total_usd:.4} (active_reserved=${active_usd:.4} + estimated_run_usd=${run_usd:.4}, per_hour=${:.4}, lease_minutes={lease_minutes}, shards={shards}) exceeds payg_max_usd_per_run max_usd=${max_usd:.4}",
                            cost.per_hour
                        )));
                    }
                }
                if let Some(max_day) = allowance.max_usd_per_day {
                    let max_day_micro = usd_to_micro_usd_cap_checked(max_day, "max_usd_per_day")?;
                    let projected_day = req.daily_spend_micro_usd.saturating_add(this_micro);
                    if projected_day > max_day_micro {
                        let prior_usd = (req.daily_spend_micro_usd as f64) / 1_000_000.0;
                        let total_usd = (projected_day as f64) / 1_000_000.0;
                        return Err(ComputeFailure::Allowance(format!(
                            "projected UTC-day PAYG spend ${total_usd:.4} (daily_spent=${prior_usd:.4} + estimated_run_usd=${run_usd:.4}, per_hour=${:.4}, lease_minutes={lease_minutes}, shards={shards}) exceeds max_usd_per_day (${max_day:.4})",
                            cost.per_hour
                        )));
                    }
                }
            }
            _ => {
                return Err(ComputeFailure::Allowance(
                    "compute allowance caps PAYG spend, and instance cost is unknown".into(),
                ));
            }
        }
    }

    if let Some(max_sandboxes) = allowance.max_concurrent_sandboxes {
        let cap = usize::try_from(max_sandboxes).unwrap_or(usize::MAX);
        let projected = req
            .active_sandboxes
            .saturating_add(usize::try_from(req.active_reserved_shards).unwrap_or(usize::MAX))
            .saturating_add(usize::try_from(shards).unwrap_or(usize::MAX));
        if projected > cap {
            return Err(ComputeFailure::Allowance(format!(
                "projected sandbox count ({projected}: active={} + reserved={} + shards={shards}) exceeds max_concurrent_sandboxes ({max_sandboxes})",
                req.active_sandboxes, req.active_reserved_shards
            )));
        }
    }

    if let Some(req_res) = &allowance.require_residency {
        let actual = row
            .and_then(|r| r.data_locality.as_ref().and_then(|d| d.residency))
            .or_else(|| {
                row.and_then(|r| {
                    r.economics
                        .as_ref()
                        .and_then(|e| e.data_locality.as_ref().and_then(|d| d.residency))
                })
            })
            .or_else(|| {
                instance.and_then(|i| i.placement.data_locality.as_ref().and_then(|d| d.residency))
            });
        if actual.map(DataResidency::as_str) != Some(req_res.as_str()) {
            return Err(ComputeFailure::Allowance(format!(
                "delegation compute_allowance requires residency {req_res:?}, but instance is {:?}",
                actual.map_or("unstated", DataResidency::as_str)
            )));
        }
    }

    Ok(estimate)
}

/// Enforces the effective allowance against a candidate/selected instance.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enforce_compute_allowance(
    delegation: Option<&Delegation>,
    person_policy: Option<&PersonAllowancePolicy>,
    row: Option<&ProviderRow>,
    instance: Option<&Instance>,
    memory_mib: Option<u64>,
    shards: Option<u32>,
    lease_minutes: Option<u32>,
    active_sandboxes: usize,
) -> Result<AllowanceEstimate, ComputeFailure> {
    enforce_compute_allowance_request(
        delegation,
        person_policy,
        row,
        instance,
        &AllowanceRequest {
            memory_mib,
            lease_minutes,
            shards,
            active_sandboxes,
            active_reserved_micro_usd: 0,
            active_reserved_shards: 0,
            daily_spend_micro_usd: 0,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{Health, ProviderCapacity};
    use sw_kernel_types::DecisionId;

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

    fn payg_row(per_hour: f64) -> ProviderRow {
        ProviderRow {
            instance: "payg-1".into(),
            kind: "test".into(),
            primary: false,
            configuration: None,
            capabilities: Vec::new(),
            constraints: None,
            health: Health::Ok,
            detail: None,
            resources: 0,
            capacity: ProviderCapacity {
                memory_mib: 16384,
                known: true,
                reserved_mib: 0,
                generation: 0,
            },
            cost: Some(Cost {
                per_hour,
                currency: "USD".into(),
            }),
            economics: None,
            data_locality: None,
            host_pressure: None,
            tags: Vec::new(),
            catalog_only: false,
            active: true,
        }
    }

    #[test]
    fn person_default_allowance_applies_without_delegation_and_intersects_with_delegation() {
        let person = PersonAllowancePolicy {
            allow_billing_models: vec!["local_free".into(), "payg".into()],
            max_usd_per_run: Some(2.0),
            max_usd_per_day: Some(5.0),
            max_concurrent_sandboxes: Some(3),
            max_lease_seconds: Some(1200),
        };
        let eff_person = effective_allowance(None, Some(&person))
            .expect("ok")
            .expect("some");
        assert_eq!(eff_person.max_usd_per_run, Some(2.0));
        assert_eq!(eff_person.max_usd_per_day, Some(5.0));
        assert_eq!(eff_person.max_lease_seconds, Some(1200));

        let wider = delegation_with(ComputeAllowance {
            allow_billing_models: vec!["local_free".into(), "included_pool".into(), "payg".into()],
            payg_max_usd_per_run: Some(10.0),
            max_concurrent_sandboxes: Some(8),
            default_lease_minutes: Some(60),
            require_residency: Some("eu".into()),
        });
        let eff_both = effective_allowance(Some(&wider), Some(&person))
            .expect("ok")
            .expect("some");
        assert_eq!(eff_both.allow_billing_models, vec!["local_free", "payg"]);
        assert_eq!(eff_both.max_usd_per_run, Some(2.0));
        assert_eq!(eff_both.max_usd_per_day, Some(5.0));
        assert_eq!(eff_both.max_concurrent_sandboxes, Some(3));
        assert_eq!(eff_both.default_lease_seconds, Some(1200));
        assert_eq!(eff_both.max_lease_seconds, Some(1200));
        assert_eq!(eff_both.require_residency.as_deref(), Some("eu"));

        let disjoint = delegation_with(ComputeAllowance {
            allow_billing_models: vec!["included_pool".into()],
            ..ComputeAllowance::default()
        });
        assert!(effective_allowance(Some(&disjoint), Some(&person)).is_err());
    }

    #[test]
    fn non_finite_negative_rates_and_lease_ceiling_fail_closed() {
        let policy = PersonAllowancePolicy {
            allow_billing_models: vec!["payg".into()],
            max_usd_per_run: Some(1.0),
            max_usd_per_day: Some(2.0),
            max_concurrent_sandboxes: Some(4),
            max_lease_seconds: Some(900), // 15m hard ceiling
        };
        for bad_rate in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.5] {
            let row = payg_row(bad_rate);
            let err = enforce_compute_allowance_request(
                None,
                Some(&policy),
                Some(&row),
                None,
                &AllowanceRequest::default(),
            )
            .expect_err("non-finite or negative per_hour must fail closed");
            assert!(matches!(err, ComputeFailure::Allowance(_)), "{err:?}");
        }

        // Explicit lease_minutes exceeding max_lease_seconds (20m = 1200s > 900s) is refused!
        let row = payg_row(0.40);
        let err = enforce_compute_allowance_request(
            None,
            Some(&policy),
            Some(&row),
            None,
            &AllowanceRequest {
                lease_minutes: Some(20),
                ..AllowanceRequest::default()
            },
        )
        .expect_err("lease exceeding max_lease_seconds must be refused");
        assert!(matches!(err, ComputeFailure::Allowance(_)), "{err:?}");
    }
}

#[cfg(test)]
mod proptests {
    use proptest::prelude::*;

    use super::*;
    use crate::providers::{Health, ProviderCapacity};

    fn payg_row(per_hour: f64) -> ProviderRow {
        ProviderRow {
            instance: "payg-1".into(),
            kind: "test".into(),
            primary: false,
            configuration: None,
            capabilities: Vec::new(),
            constraints: None,
            health: Health::Ok,
            detail: None,
            resources: 0,
            capacity: ProviderCapacity {
                memory_mib: 16384,
                known: true,
                reserved_mib: 0,
                generation: 0,
            },
            cost: Some(Cost {
                per_hour,
                currency: "USD".into(),
            }),
            economics: None,
            data_locality: None,
            host_pressure: None,
            tags: Vec::new(),
            catalog_only: false,
            active: true,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn allowance_fails_closed_when_run_or_day_budget_or_sandbox_cap_exceeded(
            per_hour in 0.10f64..20.0f64,
            shards in 1u32..=16,
            lease_minutes in 1u32..=120,
            max_usd_per_run in 0.01f64..10.0f64,
            max_usd_per_day in 0.01f64..20.0f64,
            active_reserved_micro in 0u64..=5_000_000,
            daily_spent_micro in 0u64..=10_000_000,
            active_sandboxes in 0usize..=10,
            max_sandboxes in 1u32..=16,
        ) {
            let policy = PersonAllowancePolicy {
                allow_billing_models: vec!["payg".into()],
                max_usd_per_run: Some(max_usd_per_run),
                max_usd_per_day: Some(max_usd_per_day),
                max_concurrent_sandboxes: Some(max_sandboxes),
                max_lease_seconds: Some(7200),
            };
            let row = payg_row(per_hour);
            let req = AllowanceRequest {
                memory_mib: Some(4096),
                lease_minutes: Some(lease_minutes),
                shards: Some(shards),
                active_sandboxes,
                active_reserved_micro_usd: active_reserved_micro,
                active_reserved_shards: 0,
                daily_spend_micro_usd: daily_spent_micro,
            };

            let est_usd = per_hour * (f64::from(lease_minutes) / 60.0) * f64::from(shards);
            let this_micro = usd_to_micro_usd_ceil_checked(est_usd, "test").unwrap();
            let run_cap_micro = usd_to_micro_usd_cap_checked(max_usd_per_run, "test").unwrap();
            let day_cap_micro = usd_to_micro_usd_cap_checked(max_usd_per_day, "test").unwrap();

            let over_run = active_reserved_micro.saturating_add(this_micro) > run_cap_micro;
            let over_day = daily_spent_micro.saturating_add(this_micro) > day_cap_micro;
            let over_sandboxes = active_sandboxes + (shards as usize) > (max_sandboxes as usize);

            let res = enforce_compute_allowance_request(None, Some(&policy), Some(&row), None, &req);
            if over_run || over_day || over_sandboxes {
                prop_assert!(matches!(res, Err(ComputeFailure::Allowance(_))), "expected Allowance refusal, got {res:?}");
            } else {
                let est = res.expect("within all caps");
                prop_assert_eq!(est.reserved_micro_usd, Some(this_micro));
                prop_assert_eq!(est.shards, shards);
            }
        }
    }
}
