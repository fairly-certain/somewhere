//! Congestion-, alert-, headroom-, and workload-shape-aware placement ranking helpers.

use std::collections::BTreeSet;

use sw_compute::{BillingModel, PressureBand, ProviderEconomics};

use crate::placement::{Candidate, FleetProvider};
use crate::providers::ProviderRow;
use crate::requirements::{Requirements, WorkloadShape};

/// Minimum remaining ratio (`10%`) of pool allowance / start quotas for healthy auto-offload.
pub(crate) const MIN_POOL_HEADROOM_RATIO: f64 = 0.10;

/// Returns the highest [`PressureBand`] reported by local instances in `rows`.
pub(crate) fn local_pressure_band(rows: &[FleetProvider], me: &str) -> PressureBand {
    rows.iter()
        .filter(|entry| {
            entry.owner == me
                && (entry.row.primary
                    || entry
                        .row
                        .economics
                        .as_ref()
                        .is_some_and(|e| e.billing_model == BillingModel::LocalFree)
                    || entry.row.host_pressure.is_some())
        })
        .filter_map(|entry| entry.row.host_pressure.as_ref().map(|hp| hp.band))
        .max()
        .unwrap_or(PressureBand::Quiet)
}

/// Returns `true` when `econ` has at least `10%` remaining allowance and quota headroom.
pub(crate) fn pool_has_headroom(econ: &ProviderEconomics) -> bool {
    if let Some(q) = &econ.quotas {
        if q.can_start == Some(false) {
            return false;
        }
        for win in [
            q.active_sandboxes.as_ref(),
            q.starts_day.as_ref(),
            q.starts_hour.as_ref(),
            q.starts_minute.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if win.limit > 0 {
                let left = win.left();
                if left == 0 || (left as f64 / win.limit as f64) < MIN_POOL_HEADROOM_RATIO {
                    return false;
                }
            }
        }
    }
    if let Some(a) = &econ.allowance
        && let (Some(rem), Some(total)) = (a.included_remaining_usd, a.included_total_usd)
        && total > 0.0
        && (rem / total) < MIN_POOL_HEADROOM_RATIO
    {
        return false;
    }
    true
}

/// Returns missing required tags (case-insensitive trimmed comparison).
pub(crate) fn missing_tags(instance_tags: &[String], required_tags: &[String]) -> Vec<String> {
    required_tags
        .iter()
        .filter(|req| {
            let needle = req.trim();
            !instance_tags
                .iter()
                .any(|have| have.trim().eq_ignore_ascii_case(needle))
        })
        .cloned()
        .collect()
}

/// Returns `true` when `row` or its `account_scope` has an active `SW_BILLING_UNMANAGEABLE` alert.
pub(crate) fn has_billing_alert(row: &ProviderRow, alerts: &BTreeSet<String>) -> bool {
    if alerts.is_empty() {
        return false;
    }
    if alerts.contains(&row.instance) {
        return true;
    }
    row.economics
        .as_ref()
        .and_then(|e| e.account_scope.as_deref())
        .is_some_and(|scope| !scope.is_empty() && alerts.contains(scope))
}

fn tier_rank(
    billing: Option<BillingModel>,
    econ: Option<&ProviderEconomics>,
    own: bool,
    tip_remote: bool,
) -> (u8, u8) {
    let healthy_headroom = econ.is_none_or(pool_has_headroom);
    let headroom_penalty = u8::from(!healthy_headroom);
    let tier = if tip_remote {
        match billing {
            Some(BillingModel::LocalFree) if !own => 0,
            Some(BillingModel::IncludedPool) if healthy_headroom => 0,
            Some(BillingModel::LocalFree) => 1,
            Some(BillingModel::IncludedPool) => 2,
            Some(BillingModel::Payg) => 3,
            None if !own => 4,
            None => 5,
        }
    } else {
        match billing {
            Some(BillingModel::LocalFree) if own => 0,
            Some(BillingModel::LocalFree) => 1,
            Some(BillingModel::IncludedPool) => 2,
            Some(BillingModel::Payg) => 3,
            None if own => 4,
            None => 5,
        }
    };
    (tier, headroom_penalty)
}

fn idle_cost(econ: Option<&ProviderEconomics>) -> f64 {
    let Some(econ) = econ else {
        return f64::INFINITY;
    };
    if let Some(min_stopped) = econ
        .tiers
        .iter()
        .filter(|t| t.available != Some(false))
        .filter_map(|t| t.stopped_usd_per_day)
        .min_by(f64::total_cmp)
    {
        return min_stopped;
    }
    if econ.server_ttl_exempt {
        0.0
    } else {
        f64::INFINITY
    }
}

fn effective_billing(
    cand_billing: Option<BillingModel>,
    row: Option<&ProviderRow>,
) -> Option<BillingModel> {
    cand_billing.or_else(|| {
        row.and_then(|r| {
            r.cost
                .as_ref()
                .map(|_| BillingModel::Payg)
                .or_else(|| r.primary.then_some(BillingModel::LocalFree))
        })
    })
}

/// Selects the best accepted candidate from `candidates` according to host pressure,
/// pool headroom, `WorkloadShape`, warm-snapshot tags, and pricing.
pub(crate) fn select_candidate<'a>(
    r: &Requirements,
    candidates: &'a [Candidate],
    rows: &[FleetProvider],
    me: &str,
) -> Option<&'a Candidate> {
    let local_band = local_pressure_band(rows, me);
    let tip_remote = local_band == PressureBand::Saturated
        || r.workload_shape == Some(WorkloadShape::Fanout)
        || r.prefer_remote == Some(true);
    let any_economics = candidates.iter().enumerate().any(|(i, c)| {
        c.billing_model.is_some()
            || c.owner != me
            || rows.get(i).is_some_and(|fp| fp.row.cost.is_some())
    }) || tip_remote
        || r.workload_shape.is_some()
        || !r.tags.is_empty();
    if !any_economics {
        return candidates.iter().find(|c| c.accepted);
    }
    candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| c.accepted)
        .min_by(|(ia, a), (ib, b)| {
            let row_a = rows.get(*ia).map(|fp| &fp.row);
            let row_b = rows.get(*ib).map(|fp| &fp.row);
            let econ_a = row_a.and_then(|row| row.economics.as_ref());
            let econ_b = row_b.and_then(|row| row.economics.as_ref());

            let ta = tier_rank(
                effective_billing(a.billing_model, row_a),
                econ_a,
                a.owner == me,
                tip_remote,
            );
            let tb = tier_rank(
                effective_billing(b.billing_model, row_b),
                econ_b,
                b.owner == me,
                tip_remote,
            );
            let cat_a = u8::from(row_a.is_some_and(|row| row.catalog_only));
            let cat_b = u8::from(row_b.is_some_and(|row| row.catalog_only));
            let pa = a.cost.as_ref().map_or(f64::INFINITY, |c| c.per_hour);
            let pb = b.cost.as_ref().map_or(f64::INFINITY, |c| c.per_hour);

            ta.cmp(&tb)
                .then_with(|| cat_a.cmp(&cat_b))
                .then_with(|| match r.workload_shape {
                    Some(WorkloadShape::Interactive) => {
                        let ea = u8::from(!econ_a.is_some_and(|e| e.server_ttl_exempt));
                        let eb = u8::from(!econ_b.is_some_and(|e| e.server_ttl_exempt));
                        let warm_a = u8::from(row_a.is_none_or(|row| row.tags.is_empty()));
                        let warm_b = u8::from(row_b.is_none_or(|row| row.tags.is_empty()));
                        ea.cmp(&eb)
                            .then_with(|| idle_cost(econ_a).total_cmp(&idle_cost(econ_b)))
                            .then_with(|| warm_a.cmp(&warm_b))
                            .then_with(|| pa.total_cmp(&pb))
                    }
                    Some(
                        WorkloadShape::BurstCpu | WorkloadShape::LongBuild | WorkloadShape::Fanout,
                    ) => {
                        let warm_a = u8::from(row_a.is_none_or(|row| row.tags.is_empty()));
                        let warm_b = u8::from(row_b.is_none_or(|row| row.tags.is_empty()));
                        warm_a.cmp(&warm_b).then_with(|| pa.total_cmp(&pb))
                    }
                    None => pa.total_cmp(&pb),
                })
                .then_with(|| ia.cmp(ib))
        })
        .map(|(_, c)| c)
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use sw_compute::{
        BillingModel, Cost, EconomicsSource, HostPressure, PressureBand, ProviderEconomics,
    };

    use super::*;
    use crate::providers::{Health, ProviderCapacity};

    fn make_fleet_entry(
        instance: &str,
        per_hour: f64,
        server_ttl_exempt: bool,
        tags: Vec<&str>,
    ) -> (Candidate, FleetProvider) {
        let row = ProviderRow {
            instance: instance.to_owned(),
            kind: "test".to_owned(),
            primary: false,
            configuration: None,
            capabilities: vec!["machine.start.v1".to_owned()],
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
                currency: "USD".to_owned(),
            }),
            economics: Some(ProviderEconomics {
                currency: "USD".to_owned(),
                billing_model: BillingModel::IncludedPool,
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: None,
                tiers: vec![],
                allowance: None,
                quotas: None,
                account_scope: None,
                server_ttl_exempt,
                data_locality: None,
                notes: None,
            }),
            data_locality: None,
            host_pressure: None,
            tags: tags.into_iter().map(str::to_owned).collect(),
            catalog_only: false,
            active: true,
        };
        let cand = Candidate {
            owner: "me".to_owned(),
            instance: instance.to_owned(),
            kind: "test".to_owned(),
            accepted: true,
            reasons: vec![],
            cost: row.cost.clone(),
            cost_known: true,
            available_mib: 16384,
            owned_mib: 0,
            generation: 0,
            configuration: None,
            billing_model: Some(BillingModel::IncludedPool),
            economics_summary: None,
            data_locality: None,
        };
        (
            cand,
            FleetProvider {
                owner: "me".to_owned(),
                row,
            },
        )
    }

    fn base_requirements(shape: WorkloadShape) -> Requirements {
        Requirements {
            architecture: None,
            memory_mib: 4096,
            persistence: None,
            isolation: None,
            capabilities: vec![],
            providers: vec![],
            locality: None,
            budget_per_hour: None,
            residency: None,
            jurisdiction: None,
            region: None,
            tags: vec![],
            workload_shape: Some(shape),
            prefer_remote: Some(true),
            allow_payg: None,
        }
    }

    #[test]
    fn long_build_prefers_warm_and_lowest_active_price_while_interactive_prefers_server_ttl_exempt()
    {
        // Higher active-price server_ttl_exempt (cold / untagged) vs cheaper warm (non-exempt).
        let (exempt_cand, exempt_fp) = make_fleet_entry("exe-exempt", 0.20, true, vec![]);
        let (warm_cand, warm_fp) = make_fleet_entry("boat-warm", 0.05, false, vec!["rust"]);

        // Include a saturated local entry to mirror remote-offload selection.
        let (mut local_cand, mut local_fp) = make_fleet_entry("local", 0.0, false, vec![]);
        local_cand.billing_model = Some(BillingModel::LocalFree);
        local_fp.row.primary = true;
        local_fp.row.economics = Some(ProviderEconomics::local_free(None));
        local_fp.row.host_pressure = Some(HostPressure {
            cpu_load_ratio: 1.5,
            mem_available_mib: 4096,
            mem_total_mib: 32768,
            active_heavy_jobs: 2,
            band: PressureBand::Saturated,
            observed_at: Timestamp::UNIX_EPOCH,
        });

        let candidates = vec![local_cand.clone(), exempt_cand, warm_cand];
        let rows = vec![local_fp.clone(), exempt_fp, warm_fp];

        let long_build_pick = select_candidate(
            &base_requirements(WorkloadShape::LongBuild),
            &candidates,
            &rows,
            "me",
        )
        .expect("LongBuild selects a candidate");
        assert_eq!(long_build_pick.instance, "boat-warm");

        let interactive_pick = select_candidate(
            &base_requirements(WorkloadShape::Interactive),
            &candidates,
            &rows,
            "me",
        )
        .expect("Interactive selects a candidate");
        assert_eq!(interactive_pick.instance, "exe-exempt");

        // Even when both remotes are equally warm (same tag status), LongBuild still prefers
        // lower active hourly price ahead of server_ttl_exempt, whereas Interactive still prefers
        // server_ttl_exempt.
        let (exempt_warm_cand, exempt_warm_fp) =
            make_fleet_entry("exe-warm-exempt", 0.20, true, vec!["rust"]);
        let (cheap_warm_cand, cheap_warm_fp) =
            make_fleet_entry("boat-cheap-warm", 0.05, false, vec!["rust"]);
        let tied_warm_candidates = vec![local_cand, exempt_warm_cand, cheap_warm_cand];
        let tied_warm_rows = vec![local_fp, exempt_warm_fp, cheap_warm_fp];

        let long_build_tied = select_candidate(
            &base_requirements(WorkloadShape::LongBuild),
            &tied_warm_candidates,
            &tied_warm_rows,
            "me",
        )
        .expect("LongBuild selects cheaper warm candidate");
        assert_eq!(long_build_tied.instance, "boat-cheap-warm");

        let interactive_tied = select_candidate(
            &base_requirements(WorkloadShape::Interactive),
            &tied_warm_candidates,
            &tied_warm_rows,
            "me",
        )
        .expect("Interactive selects server_ttl_exempt candidate");
        assert_eq!(interactive_tied.instance, "exe-warm-exempt");
    }
}
