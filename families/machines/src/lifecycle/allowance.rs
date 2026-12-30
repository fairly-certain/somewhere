//! Person-level and delegation `ComputeAllowance` enforcement for `machine.create.v1` / `Stage::Machine`.
#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde_json::Value;
pub use sw_compute::allowance::PersonAllowancePolicy;
use sw_compute::allowance::{
    DEFAULT_LEASE_MINUTES, EffectiveAllowance, count_active_sandbox_rows,
    daily_spend_from_placements_rows, usd_to_micro_usd_cap_checked, usd_to_micro_usd_ceil_checked,
    utc_date_string,
};
use sw_compute::{BillingModel, DailySpendTracker, DataResidency};
use sw_kernel_types::{Delegation, EffectError, ViewRequest};

use crate::handlers::{Instances, Served, refused};
use crate::reason;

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

fn allowance_refused(err: sw_compute::AllowanceError) -> EffectError {
    refused(reason::SW_MACHINE_ALLOWANCE, err.message)
}

fn usd_to_micro_usd_ceil(usd: f64, label: &str) -> Result<u64, EffectError> {
    usd_to_micro_usd_ceil_checked(usd, label).map_err(allowance_refused)
}

fn usd_to_micro_usd_cap(usd: f64, label: &str) -> Result<u64, EffectError> {
    usd_to_micro_usd_cap_checked(usd, label).map_err(allowance_refused)
}

/// Computes estimated PAYG USD cost for one run across `shards` over `lease_seconds`, failing
/// closed on non-finite or negative rates.
pub(crate) fn estimated_payg_run_usd_checked(
    per_hour: f64,
    lease_seconds: u64,
    shards: u32,
) -> Result<(f64, u64), EffectError> {
    sw_compute::allowance::estimated_payg_run_usd_checked(per_hour, lease_seconds, shards)
        .map_err(allowance_refused)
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

fn intersect_policies(
    person: Option<&PersonAllowancePolicy>,
    delegation: Option<&Delegation>,
) -> Result<Option<EffectiveAllowance>, EffectError> {
    sw_compute::allowance::intersect_policies(person, delegation).map_err(allowance_refused)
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
        total = total.saturating_add(daily_spend_from_placements_rows(&page.rows, bucket_key));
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
        .unwrap_or_else(|| u64::from(DEFAULT_LEASE_MINUTES).saturating_mul(60))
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
                .map_or(0, |page| count_active_sandbox_rows(&page.rows))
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

    #[tokio::test]
    async fn shared_payg_boundary_vectors_match_expected_decisions() {
        use crate::freshness::{FreshnessHandles, InventoryFreshness};
        use crate::handlers::Idleness;
        use std::sync::Arc;
        use sw_compute::{Cost, InstanceId, Isolation, ProviderKind};
        use sw_kernel_types::ProviderClass;

        let now: Timestamp = "2026-12-30T12:00:00Z".parse().expect("ts");
        let utc_date = utc_date_string(now);
        let bucket_key = format!("daily_spend:alice:{utc_date}");
        for v in sw_compute::allowance::PAYG_BOUNDARY_VECTORS {
            let policy = PersonAllowancePolicy {
                allow_billing_models: vec!["payg".into()],
                max_usd_per_run: v.max_usd_per_run,
                max_usd_per_day: v.max_usd_per_day,
                max_concurrent_sandboxes: None,
                max_lease_seconds: Some(v.lease_seconds.max(60)),
            };
            let tracker = DailySpendTracker::open(None);
            if v.prior_daily_micro_usd > 0 {
                tracker
                    .try_reserve(&bucket_key, v.prior_daily_micro_usd, &utc_date, 0, u64::MAX)
                    .expect("seed prior daily spend");
            }
            let served = Served {
                kind: ProviderKind::new("payg").expect("kind"),
                emulator_path: None,
                class: ProviderClass::EvidenceOnly,
                isolation: Isolation::Container,
                inventory: None,
                lifecycle: None,
                provisioning: crate::provisioning::Provisioning::None,
                ready: None,
                guest: None,
                idleness: Idleness::Reported,
                captures: None,
                executor: None,
                file_transfer: None,
                preview: None,
                channel: false,
                restores: None,
                data_locality: None,
                cost: Some(Cost {
                    per_hour: v.per_hour,
                    currency: "USD".into(),
                }),
                economics: None,
            };
            let inst_id = InstanceId::new("payg-1").expect("id");
            let by_id = BTreeMap::from([(inst_id.clone(), served.clone())]);
            let instances = Instances::new(
                inst_id,
                "local".into(),
                by_id,
                sw_core::Composer::new().family_daemon(),
                Arc::new(InventoryFreshness::new(FreshnessHandles::default())),
                &crate::GuestUpgradeOptions::default(),
                None,
            );
            let lease_until = now
                .checked_add(jiff::SignedDuration::from_secs(
                    i64::try_from(v.lease_seconds).expect("secs"),
                ))
                .expect("lease_until");
            let res = enforce(
                &instances,
                "payg-1",
                &served,
                Some(4096),
                Some(lease_until),
                now,
                "alice",
                None,
                Some(&policy),
                &tracker,
                false,
            )
            .await;
            assert_eq!(
                res.is_ok(),
                v.expect_allow,
                "boundary vector {:?} diverged: got {res:?}",
                v.label
            );
        }
    }
}
