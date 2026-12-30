//! Person-level and delegation `ComputeAllowance` enforcement for `machine.create.v1` / `Stage::Machine`.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::Value;
use sw_compute::{BillingModel, DailySpendTracker, DataResidency};
use sw_kernel_types::{Delegation, EffectError, ViewRequest};

use crate::handlers::{Instances, Served, refused};
use crate::reason;

const AT_REST_STATES: &[&str] = &["stopped", "suspended", "defined", "snapshot", "destroyed"];
const DEFAULT_LEASE_MINUTES: u32 = 15;

/// Person-level default compute allowance policy configured in `forge.yaml` under
/// `placement.allowance`, intersected with any delegation `ComputeAllowance`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PersonAllowancePolicy {
    pub allow_billing_models: Vec<String>,
    pub max_usd_per_run: Option<f64>,
    pub max_usd_per_day: Option<f64>,
    pub max_concurrent_sandboxes: Option<u32>,
    pub max_lease_seconds: Option<u64>,
}

/// Daily spend charge returned by [`enforce`] and committed only after allocation succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DailySpendCharge {
    pub(crate) bucket_key: String,
    pub(crate) micro_usd: u64,
}

/// Outcome of [`enforce`]: optional default lease duration (seconds) to stamp when omitted,
/// and optional daily spend charge to commit upon allocation success.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EnforcedAllowance {
    pub(crate) default_lease_seconds: Option<u64>,
    pub(crate) daily_charge: Option<DailySpendCharge>,
}

/// Formats `ts` as a UTC `YYYY-MM-DD` date string for daily spend bucketing.
pub(crate) fn utc_date_string(ts: Timestamp) -> String {
    ts.to_zoned(jiff::tz::TimeZone::UTC).date().to_string()
}

/// Converts a validated finite non-negative USD amount into micro-USD, rounding up or nearest.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn usd_to_micro_usd(usd: f64, label: &str, round_up: bool) -> Result<u64, EffectError> {
    if !usd.is_finite() || usd < 0.0 {
        return Err(refused(
            reason::SW_MACHINE_ALLOWANCE,
            format!("invalid non-finite or negative {label} ({usd:?}); failing closed"),
        ));
    }
    let raw = usd * 1_000_000.0;
    let scaled = if round_up { raw.ceil() } else { raw.round() };
    if !scaled.is_finite() || scaled < 0.0 || scaled > (u64::MAX as f64) {
        return Err(refused(
            reason::SW_MACHINE_ALLOWANCE,
            format!("overflow computing micro-USD for {label} ({usd:?}); failing closed"),
        ));
    }
    Ok(scaled as u64)
}

fn usd_to_micro_usd_ceil(usd: f64, label: &str) -> Result<u64, EffectError> {
    usd_to_micro_usd(usd, label, true)
}

fn usd_to_micro_usd_cap(usd: f64, label: &str) -> Result<u64, EffectError> {
    usd_to_micro_usd(usd, label, false)
}

/// Computes estimated PAYG USD cost for one run across `shards` over `lease_seconds`, failing
/// closed on non-finite or negative rates.
pub(crate) fn estimated_payg_run_usd_checked(
    per_hour: f64,
    lease_seconds: u64,
    shards: u32,
) -> Result<(f64, u64), EffectError> {
    if !per_hour.is_finite() || per_hour < 0.0 {
        return Err(refused(
            reason::SW_MACHINE_ALLOWANCE,
            format!("invalid provider hourly rate per_hour={per_hour:?}; failing closed"),
        ));
    }
    let lease_secs = lease_seconds.max(1);
    let max_lease_hours = (lease_secs as f64) / 3600.0;
    let estimated = per_hour * max_lease_hours * f64::from(shards.max(1));
    if !estimated.is_finite() || estimated < 0.0 {
        return Err(refused(
            reason::SW_MACHINE_ALLOWANCE,
            format!(
                "non-finite or negative estimated PAYG run cost ({estimated:?}); failing closed"
            ),
        ));
    }
    Ok((estimated, lease_secs))
}

fn view_request(name: &str) -> ViewRequest {
    ViewRequest {
        view: name.into(),
        operation: None,
        budget: sw_kernel_types::Budget::default(),
        offset: 0,
        principal: None,
        delegation: None,
        arguments: BTreeMap::new(),
        context: Default::default(),
    }
}

struct EffectivePolicy {
    allow_billing_models: Vec<String>,
    max_usd_per_run: Option<f64>,
    max_usd_per_day: Option<f64>,
    max_concurrent_sandboxes: Option<u32>,
    default_lease_seconds: Option<u64>,
    max_lease_seconds: Option<u64>,
    require_residency: Option<String>,
}

fn intersect_policies(
    person: Option<&PersonAllowancePolicy>,
    delegation: Option<&Delegation>,
) -> Result<Option<EffectivePolicy>, EffectError> {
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
                return Err(refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    format!(
                        "delegation allow_billing_models {d:?} has no overlap with person placement.allowance {p:?}"
                    ),
                ));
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
            if !a.is_finite() || a < 0.0 || !b.is_finite() || b < 0.0 {
                return Err(refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    "non-finite or negative max_usd_per_run cap; failing closed".into(),
                ));
            }
            Some(a.min(b))
        }
        (a, b) => a.or(b),
    };
    let max_usd_per_day = person.and_then(|p| p.max_usd_per_day);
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
    Ok(Some(EffectivePolicy {
        allow_billing_models,
        max_usd_per_run,
        max_usd_per_day,
        max_concurrent_sandboxes,
        default_lease_seconds,
        max_lease_seconds,
        require_residency,
    }))
}

async fn placements_daily_spend(
    instances: &Instances,
    bucket_key: &str,
) -> Result<u64, EffectError> {
    let Some(daemon) = instances.daemon.get() else {
        return Ok(0);
    };
    let mut total = 0u64;
    let mut offset = 0usize;
    loop {
        let mut req = view_request("placements");
        req.budget = sw_kernel_types::Budget {
            rows: Some(256),
            bytes: None,
        };
        req.offset = offset;
        let page = match daemon.view(req).await {
            Ok(page) => page,
            Err(err) => {
                return Err(refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    format!(
                        "failed to read placements View for daily PAYG spend check (offset {offset}): {err}; failing closed"
                    ),
                ));
            }
        };
        let batch_len = page.rows.len();
        for row in &page.rows {
            if let Some(micro) = row
                .get("current")
                .unwrap_or(row)
                .get("daily_spend_micro_usd")
                .and_then(|m| m.get(bucket_key))
                .and_then(Value::as_u64)
            {
                total = total.saturating_add(micro);
            }
        }
        if page.omissions.continuation.is_none() || batch_len == 0 {
            break;
        }
        offset = offset.saturating_add(batch_len);
    }
    Ok(total)
}

/// Enforces the intersection of person-level `placement.allowance` and `delegation.compute_allowance`
/// before creating a machine on `instance`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn enforce(
    instances: &Instances,
    instance_id: &str,
    served: &Served,
    memory_mib: Option<u64>,
    requested_lease_until: Option<Timestamp>,
    now: Timestamp,
    person_id: &str,
    delegation: Option<&Delegation>,
    person_policy: Option<&PersonAllowancePolicy>,
    daily_spend: &DailySpendTracker,
    skip_daily_charge: bool,
) -> Result<EnforcedAllowance, EffectError> {
    let Some(policy) = intersect_policies(person_policy, delegation)? else {
        return Ok(EnforcedAllowance::default());
    };

    // Enforce hard max_lease_seconds ceiling on explicit lease_until requests.
    let requested_lease_seconds = if let Some(until) = requested_lease_until {
        let delta = until.duration_since(now).as_secs();
        let secs = u64::try_from(delta.max(1)).unwrap_or(u64::MAX);
        if let Some(max_secs) = policy.max_lease_seconds
            && secs > max_secs
        {
            return Err(refused(
                reason::SW_MACHINE_ALLOWANCE,
                format!(
                    "requested lease duration ({secs}s) exceeds placement.allowance max_lease_seconds ({max_secs}s)"
                ),
            ));
        }
        Some(secs)
    } else {
        None
    };

    let effective_lease_seconds = requested_lease_seconds
        .or(policy.default_lease_seconds)
        .unwrap_or_else(|| u64::from(DEFAULT_LEASE_MINUTES) * 60)
        .max(1);

    let provider_row = if let Some(daemon) = instances.daemon.get() {
        daemon
            .view(view_request("providers"))
            .await
            .ok()
            .and_then(|page| {
                page.rows.into_iter().find_map(|row| {
                    let current = row.get("current")?;
                    (current.get("instance").and_then(Value::as_str) == Some(instance_id))
                        .then(|| current.clone())
                })
            })
    } else {
        None
    };

    let mut billing_model = provider_row
        .as_ref()
        .and_then(|r| r.pointer("/economics/billing_model"))
        .and_then(Value::as_str)
        .and_then(|s| match s {
            "local_free" => Some(BillingModel::LocalFree),
            "included_pool" => Some(BillingModel::IncludedPool),
            "payg" => Some(BillingModel::Payg),
            _ => None,
        });
    if billing_model.is_none()
        && let Some(econ) = &served.economics
        && let Ok(observed) = econ.observe().await
    {
        billing_model = Some(observed.billing_model);
    }
    if billing_model.is_none() {
        billing_model = if served.cost.is_some()
            || provider_row
                .as_ref()
                .and_then(|r| r.get("cost"))
                .is_some_and(|c| !c.is_null())
        {
            Some(BillingModel::Payg)
        } else if instance_id == instances.host.as_str() {
            Some(BillingModel::LocalFree)
        } else {
            None
        };
    }

    if !policy.allow_billing_models.is_empty() {
        let model_str = billing_model.map_or("unknown", BillingModel::as_str);
        if !policy
            .allow_billing_models
            .iter()
            .any(|allowed| allowed == model_str)
        {
            return Err(refused(
                reason::SW_MACHINE_ALLOWANCE,
                format!(
                    "compute allowance disallows billing_model {model_str:?} on {instance_id} (allowed: {})",
                    policy.allow_billing_models.join(", ")
                ),
            ));
        }
    }

    let mut pending_daily_reserve: Option<(String, String, u64, u64, f64, f64)> = None;
    if billing_model == Some(BillingModel::Payg)
        && (policy.max_usd_per_run.is_some() || policy.max_usd_per_day.is_some())
    {
        if let Some(max_run) = policy.max_usd_per_run {
            let _ = usd_to_micro_usd_cap(max_run, "max_usd_per_run")?;
            if max_run <= 0.0 {
                return Err(refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    format!(
                        "compute allowance sets max_usd_per_run=0.0, refusing PAYG create on {instance_id}"
                    ),
                ));
            }
        }
        if let Some(max_day) = policy.max_usd_per_day {
            let _ = usd_to_micro_usd_cap(max_day, "max_usd_per_day")?;
            if max_day <= 0.0 {
                return Err(refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    format!(
                        "compute allowance sets max_usd_per_day=0.0, refusing PAYG create on {instance_id}"
                    ),
                ));
            }
        }

        let econ_cost = if let Some(econ) = &served.economics {
            match econ.observe().await {
                Ok(observed) => {
                    if observed
                        .quotas
                        .as_ref()
                        .is_some_and(|q| q.can_start == Some(false))
                    {
                        return Err(refused(
                            reason::SW_MACHINE_ALLOWANCE,
                            format!(
                                "provider {instance_id} economics reports can_start=false (refusing PAYG create without a valid price estimate)"
                            ),
                        ));
                    }
                    match observed.effective_hourly_cost(memory_mib) {
                        Some(cost) => Some(cost.per_hour),
                        None if !observed.tiers.is_empty() => {
                            return Err(refused(
                                reason::SW_MACHINE_ALLOWANCE,
                                format!(
                                    "provider {instance_id} has no available priced tier (memory_mib={memory_mib:?}); refusing PAYG create fallback"
                                ),
                            ));
                        }
                        None => None,
                    }
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let row_cost = provider_row
            .as_ref()
            .and_then(|r| r.pointer("/cost/per_hour"))
            .and_then(Value::as_f64);
        let hourly = econ_cost
            .or(row_cost)
            .or_else(|| served.cost.as_ref().map(|c| c.per_hour));
        let Some(per_hour) = hourly else {
            return Err(refused(
                reason::SW_MACHINE_ALLOWANCE,
                format!("compute allowance caps PAYG spend, and {instance_id} cost is unknown"),
            ));
        };
        let (estimated_usd, lease_secs) =
            estimated_payg_run_usd_checked(per_hour, effective_lease_seconds, 1)?;
        let this_micro = usd_to_micro_usd_ceil(estimated_usd, "estimated_run_usd")?;

        if let Some(max_run) = policy.max_usd_per_run {
            let max_run_micro = usd_to_micro_usd_cap(max_run, "max_usd_per_run")?;
            if this_micro > max_run_micro {
                return Err(refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    format!(
                        "estimated PAYG run cost ${estimated_usd:.4} (${per_hour:.4}/h over {lease_secs}s lease) on {instance_id} exceeds max_usd_per_run (${max_run:.4})"
                    ),
                ));
            }
        }
        if !skip_daily_charge && let Some(max_day) = policy.max_usd_per_day {
            let max_day_micro = usd_to_micro_usd_cap(max_day, "max_usd_per_day")?;
            let utc_date = utc_date_string(now);
            let bucket_key = format!("daily_spend:{person_id}:{utc_date}");
            pending_daily_reserve = Some((
                bucket_key,
                utc_date,
                this_micro,
                max_day_micro,
                estimated_usd,
                max_day,
            ));
        }
    }

    if let Some(max_sandboxes) = policy.max_concurrent_sandboxes {
        let active = if let Some(daemon) = instances.daemon.get() {
            daemon
                .view(view_request(crate::VIEW))
                .await
                .ok()
                .map_or(0, |page| {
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
                })
        } else {
            0
        };
        if active >= usize::try_from(max_sandboxes).unwrap_or(usize::MAX) {
            return Err(refused(
                reason::SW_MACHINE_ALLOWANCE,
                format!(
                    "active sandbox count ({active}) reaches compute allowance max_concurrent_sandboxes ({max_sandboxes})"
                ),
            ));
        }
    }

    if let Some(req_res) = &policy.require_residency {
        let mut actual_res = provider_row
            .as_ref()
            .and_then(|r| {
                r.pointer("/data_locality/residency")
                    .or_else(|| r.pointer("/economics/data_locality/residency"))
            })
            .and_then(Value::as_str)
            .map(str::to_owned);
        if actual_res.is_none()
            && let Some(local) = &served.data_locality
            && let Some(res) = local.residency
        {
            actual_res = Some(res.as_str().to_owned());
        }
        if actual_res.is_none()
            && let Some(econ) = &served.economics
            && let Ok(observed) = econ.observe().await
            && let Some(res) = observed.data_locality.and_then(|d| d.residency)
        {
            actual_res = Some(res.as_str().to_owned());
        }
        if actual_res.is_none() && instance_id == instances.host.as_str() {
            actual_res = Some(DataResidency::Local.as_str().to_owned());
        }
        if actual_res.as_deref() != Some(req_res.as_str()) {
            return Err(refused(
                reason::SW_MACHINE_ALLOWANCE,
                format!(
                    "delegation compute_allowance requires residency {req_res:?}, but {instance_id} is {:?}",
                    actual_res.as_deref().unwrap_or("unstated")
                ),
            ));
        }
    }

    let daily_charge = if let Some((
        bucket_key,
        utc_date,
        this_micro,
        max_day_micro,
        estimated_usd,
        max_day,
    )) = pending_daily_reserve
    {
        let extra_committed_micro = placements_daily_spend(instances, &bucket_key).await?;
        if let Err(err) = daily_spend.try_reserve(
            &bucket_key,
            this_micro,
            &utc_date,
            extra_committed_micro,
            max_day_micro,
        ) {
            return Err(match err {
                sw_compute::ReserveError::Exceeded {
                    prior_micro_usd: prior_micro,
                } => {
                    let prior_usd = (prior_micro as f64) / 1_000_000.0;
                    let projected_usd =
                        (prior_micro.saturating_add(this_micro) as f64) / 1_000_000.0;
                    refused(
                        reason::SW_MACHINE_ALLOWANCE,
                        format!(
                            "projected UTC-day PAYG spend ${projected_usd:.4} (prior=${prior_usd:.4} + run=${estimated_usd:.4}) for {person_id} on {utc_date} exceeds max_usd_per_day (${max_day:.4})"
                        ),
                    )
                }
                sw_compute::ReserveError::Persist(msg) => refused(
                    reason::SW_MACHINE_ALLOWANCE,
                    format!(
                        "failed to persist daily PAYG spend reservation for {person_id} on {utc_date}: {msg}; failing closed"
                    ),
                ),
            });
        }
        Some(DailySpendCharge {
            bucket_key,
            micro_usd: this_micro,
        })
    } else {
        None
    };

    Ok(EnforcedAllowance {
        default_lease_seconds: policy.default_lease_seconds.or_else(|| {
            (billing_model == Some(BillingModel::Payg)).then_some(effective_lease_seconds)
        }),
        daily_charge,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_finite_or_negative_hourly_rates_fail_closed() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, -1.0] {
            let err = estimated_payg_run_usd_checked(bad, 900, 1)
                .expect_err("non-finite or negative per_hour must fail closed");
            assert_eq!(err.reason.as_str(), reason::SW_MACHINE_ALLOWANCE.as_str());
        }
        let (usd, secs) = estimated_payg_run_usd_checked(0.40, 900, 1).expect("valid");
        assert_eq!(secs, 900);
        assert!((usd - 0.10).abs() < 1e-9);
    }

    #[test]
    fn daily_spend_tracker_try_reserve_is_atomic_and_refund_restores_balance() {
        let tracker = DailySpendTracker::open(None);
        let key = "daily_spend:person:alice:2026-11-28";
        let date = "2026-11-28";
        // Cap = $0.20 (200_000 micro-USD); each reservation = $0.12 (120_000 micro-USD).
        tracker
            .try_reserve(key, 120_000, date, 0, 200_000)
            .expect("first reservation within cap succeeds");
        assert_eq!(tracker.spent(key), 120_000);
        // Second concurrent reservation must fail atomically before allocation runs.
        let err = tracker
            .try_reserve(key, 120_000, date, 0, 200_000)
            .expect_err("second reservation exceeding cap must fail atomically");
        assert_eq!(
            err,
            sw_compute::ReserveError::Exceeded {
                prior_micro_usd: 120_000
            }
        );
        assert_eq!(tracker.spent(key), 120_000);
        // Refunding failed first reservation restores full capacity.
        tracker.refund(key, 120_000);
        assert_eq!(tracker.spent(key), 0);
        tracker
            .try_reserve(key, 120_000, date, 0, 200_000)
            .expect("reservation after refund succeeds");
        assert_eq!(tracker.spent(key), 120_000);
    }
}
