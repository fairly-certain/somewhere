//! Property tests for placement tier ordering, permutation invariance, and budget/quota
//! refusals in `sw-family-compute`.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use proptest::prelude::*;
use serde_json::json;
use sw_compute::{
    Allocation, Allowance, BillingModel, Constraints, Cost, EconomicsSource, Isolation,
    Persistence, PriceTier, ProviderEconomics, QuotaWindow, Quotas,
};
use sw_family_compute::placement::{
    FleetProvider, Ledger, Owned, ReasonCode, compose_fleet_with_alerts, evaluate_with_alerts,
};
use sw_family_compute::providers::{Health, ProviderCapacity, ProviderRow};
use sw_family_compute::requirements::{Requirements, WorkloadShape};

const ME: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";

fn make_row(
    instance: &str,
    billing: BillingModel,
    per_hour: Option<f64>,
    primary: bool,
) -> FleetProvider {
    let cost = per_hour.map(|p| Cost {
        per_hour: p,
        currency: "USD".to_owned(),
    });
    let tiers = per_hour
        .filter(|_| billing != BillingModel::LocalFree)
        .map(|p| PriceTier {
            size: "default".to_owned(),
            vcpu: 4,
            memory_mib: 16384,
            running_usd_per_hour: p,
            stopped_usd_per_day: None,
            available: Some(true),
            unavailable_reason: None,
        })
        .into_iter()
        .collect();
    let econ = match billing {
        BillingModel::LocalFree => ProviderEconomics::local_free(None),
        BillingModel::IncludedPool | BillingModel::Payg => ProviderEconomics {
            currency: "USD".to_owned(),
            billing_model: billing,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: None,
            tiers,
            allowance: None,
            quotas: None,
            account_scope: None,
            server_ttl_exempt: false,
            data_locality: None,
            notes: None,
        },
    };
    FleetProvider {
        owner: ME.to_owned(),
        row: ProviderRow {
            instance: instance.to_owned(),
            kind: "test".to_owned(),
            primary,
            configuration: Some("sha256:00".to_owned()),
            capabilities: vec!["machine.start.v1".to_owned()],
            constraints: Some(Constraints {
                architectures: vec!["amd64".to_owned()],
                isolation: Isolation::Vm,
                persistence: Persistence::Persistent,
                max_memory_mib: Some(32768),
                allocation: Allocation::Allocate,
                hosts: Vec::new(),
                channel: false,
            }),
            health: Health::Ok,
            detail: None,
            resources: 0,
            capacity: ProviderCapacity {
                memory_mib: 32768,
                known: true,
                reserved_mib: 0,
                generation: 0,
            },
            cost,
            economics: Some(econ),
            data_locality: None,
            host_pressure: None,
            tags: Vec::new(),
            catalog_only: false,
            active: true,
        },
    }
}

fn base_req(memory_mib: u64) -> Requirements {
    Requirements::read(json!({"memory_mib": memory_mib})).expect("valid requirements")
}

fn now() -> Timestamp {
    "2026-12-01T12:00:00Z".parse().expect("ts")
}

fn permute<T: Clone>(items: &[T], keys: &[u64]) -> Vec<T> {
    let mut indexed: Vec<(u64, usize, T)> = items
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, item)| (keys.get(i).copied().unwrap_or(i as u64), i, item))
        .collect();
    indexed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    indexed.into_iter().map(|(_, _, item)| item).collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn placement_prefers_local_free_then_included_pool_then_payg_invariantly_under_permutation(
        has_local in any::<bool>(),
        has_pool in any::<bool>(),
        has_payg in any::<bool>(),
        pool_price in 0.01f64..0.50f64,
        payg_price in 0.01f64..1.00f64,
        perm_keys in proptest::collection::vec(any::<u64>(), 4),
    ) {
        prop_assume!(has_local || has_pool || has_payg);

        let mut rows = Vec::new();
        if has_payg {
            rows.push(make_row("payg-cloud", BillingModel::Payg, Some(payg_price), false));
        }
        if has_pool {
            rows.push(make_row("pool-remote", BillingModel::IncludedPool, Some(pool_price), false));
        }
        if has_local {
            rows.push(make_row("local-host", BillingModel::LocalFree, None, true));
        }
        let shuffled = permute(&rows, &perm_keys);

        let req = base_req(4096);
        let ledgers = BTreeMap::new();
        let owned = BTreeMap::new();
        let alerts = BTreeSet::new();

        let p1 = compose_fleet_with_alerts(req.clone(), &rows, ME, &ledgers, &owned, &alerts, now(), 1)
            .expect("plan 1");
        let p2 = compose_fleet_with_alerts(req, &shuffled, ME, &ledgers, &owned, &alerts, now(), 1)
            .expect("plan 2");

        let expected = if has_local {
            "local-host"
        } else if has_pool {
            "pool-remote"
        } else {
            "payg-cloud"
        };
        prop_assert_eq!(p1.selected.as_ref().map(|s| s.instance.as_str()), Some(expected));
        prop_assert_eq!(p2.selected.as_ref().map(|s| s.instance.as_str()), Some(expected));
    }

    #[test]
    fn placement_within_tier_picks_strictly_cheapest_price_invariantly_under_permutation(
        prices in proptest::collection::vec(1u32..=1000, 2..=6),
        shape in prop_oneof![
            Just(None),
            Just(Some(WorkloadShape::BurstCpu)),
            Just(Some(WorkloadShape::LongBuild)),
            Just(Some(WorkloadShape::Interactive)),
        ],
        perm_keys in proptest::collection::vec(any::<u64>(), 6),
    ) {
        // Ensure strictly distinct prices so there is a unique cheapest winner.
        let mut seen = BTreeSet::new();
        let unique_prices: Vec<f64> = prices
            .into_iter()
            .filter(|p| seen.insert(*p))
            .map(|p| f64::from(p) / 1000.0)
            .collect();
        prop_assume!(unique_prices.len() >= 2);

        let rows: Vec<FleetProvider> = unique_prices
            .iter()
            .enumerate()
            .map(|(i, &p)| make_row(&format!("pool-{i}"), BillingModel::IncludedPool, Some(p), false))
            .collect();
        let min_idx = unique_prices
            .iter()
            .enumerate()
            .min_by(|a, b| a.1.total_cmp(b.1))
            .unwrap()
            .0;
        let expected_winner = format!("pool-{min_idx}");

        let mut req = base_req(4096);
        req.workload_shape = shape;
        let ledgers = BTreeMap::new();
        let owned = BTreeMap::new();
        let alerts = BTreeSet::new();

        let p1 = compose_fleet_with_alerts(req.clone(), &rows, ME, &ledgers, &owned, &alerts, now(), 1)
            .expect("plan 1");
        let shuffled = permute(&rows, &perm_keys);
        let p2 = compose_fleet_with_alerts(req, &shuffled, ME, &ledgers, &owned, &alerts, now(), 1)
            .expect("plan 2");

        prop_assert_eq!(p1.selected.as_ref().map(|s| s.instance.as_str()), Some(expected_winner.as_str()));
        prop_assert_eq!(p2.selected.as_ref().map(|s| s.instance.as_str()), Some(expected_winner.as_str()));
    }

    #[test]
    fn placement_strictly_refuses_quota_exhausted_payg_disallowed_and_budget_exceeded(
        per_hour in 0.05f64..10.0f64,
        budget_margin in 0.001f64..1.0f64,
        active_used in 1u64..=10,
        can_start_blocked in any::<bool>(),
    ) {
        let ledgers = BTreeMap::new();
        let owned = BTreeMap::new();
        let alerts = BTreeSet::new();

        // 1. QuotaExhausted: active_sandboxes full or can_start == false.
        let mut quota_fp = make_row("pool-q", BillingModel::IncludedPool, Some(per_hour), false);
        quota_fp.row.economics.as_mut().unwrap().quotas = Some(Quotas {
            can_start: if can_start_blocked { Some(false) } else { Some(true) },
            start_blocked_reason: can_start_blocked.then(|| "blocked".to_owned()),
            active_sandboxes: Some(QuotaWindow {
                used: active_used,
                limit: active_used,
                remaining: None,
                overage_usd_per_unit: None,
            }),
            saved_snapshots: None,
            starts_minute: None,
            starts_hour: None,
            starts_day: None,
        });
        let cand_q = evaluate_with_alerts(
            &base_req(4096),
            &quota_fp.row,
            ME,
            true,
            &Ledger::empty("pool-q"),
            &Owned::default(),
            &alerts,
        );
        prop_assert!(!cand_q.accepted);
        prop_assert!(cand_q.reasons.iter().any(|r| r.code == ReasonCode::QuotaExhausted));

        // 2. PaygDisallowed when allow_payg == Some(false).
        let payg_fp = make_row("payg-1", BillingModel::Payg, Some(per_hour), false);
        let mut req_no_payg = base_req(4096);
        req_no_payg.allow_payg = Some(false);
        let plan_no_payg = compose_fleet_with_alerts(
            req_no_payg,
            std::slice::from_ref(&payg_fp),
            ME,
            &ledgers,
            &owned,
            &alerts,
            now(),
            1,
        )
        .expect("plan");
        prop_assert!(plan_no_payg.selected.is_none());
        prop_assert!(plan_no_payg.candidates[0].reasons.iter().any(|r| r.code == ReasonCode::PaygDisallowed));

        // 3. Budget exceeded when per_hour > budget_per_hour.
        let mut req_budget = base_req(4096);
        req_budget.budget_per_hour = Some((per_hour - budget_margin).max(0.0));
        let plan_over_budget = compose_fleet_with_alerts(
            req_budget.clone(),
            &[payg_fp],
            ME,
            &ledgers,
            &owned,
            &alerts,
            now(),
            1,
        )
        .expect("plan");
        prop_assert!(plan_over_budget.selected.is_none());
        prop_assert!(plan_over_budget.candidates[0].reasons.iter().any(|r| r.code == ReasonCode::Budget));

        // 4. NaN hourly cost under a budget must fail closed as CostUnknown, never pass!
        let mut nan_fp = make_row("payg-nan", BillingModel::Payg, Some(f64::NAN), false);
        nan_fp.row.economics = None;
        let plan_nan = compose_fleet_with_alerts(
            req_budget,
            &[nan_fp],
            ME,
            &ledgers,
            &owned,
            &alerts,
            now(),
            1,
        )
        .expect("plan");
        prop_assert!(plan_nan.selected.is_none());
        prop_assert!(plan_nan.candidates[0].reasons.iter().any(|r| r.code == ReasonCode::CostUnknown));

        // 5. Empty wallet + exhausted per-minute start quota -> QuotaExhausted.
        let mut wallet_fp = make_row("pool-w", BillingModel::IncludedPool, Some(per_hour), false);
        wallet_fp.row.economics.as_mut().unwrap().allowance = Some(Allowance {
            included_remaining_usd: Some(0.0),
            included_total_usd: Some(20.0),
            wallet_usd: Some(0.0),
            renews_at: None,
        });
        wallet_fp.row.economics.as_mut().unwrap().quotas = Some(Quotas {
            can_start: Some(true),
            start_blocked_reason: None,
            active_sandboxes: None,
            saved_snapshots: None,
            starts_minute: Some(QuotaWindow {
                used: 5,
                limit: 5,
                remaining: None,
                overage_usd_per_unit: None,
            }),
            starts_hour: None,
            starts_day: None,
        });
        let cand_w = evaluate_with_alerts(
            &base_req(4096),
            &wallet_fp.row,
            ME,
            true,
            &Ledger::empty("pool-w"),
            &Owned::default(),
            &alerts,
        );
        prop_assert!(!cand_w.accepted);
        prop_assert!(cand_w.reasons.iter().any(|r| r.code == ReasonCode::QuotaExhausted));

        // 6. Active SW_BILLING_UNMANAGEABLE alert -> BillingUnmanageable.
        let mut scope_alerts = BTreeSet::new();
        scope_alerts.insert("pool-q".to_owned());
        let mut alert_fp = make_row("pool-q", BillingModel::IncludedPool, Some(per_hour), false);
        alert_fp.row.data_locality = None;
        let cand_alert = evaluate_with_alerts(
            &base_req(4096),
            &alert_fp.row,
            ME,
            true,
            &Ledger::empty("pool-q"),
            &Owned::default(),
            &scope_alerts,
        );
        prop_assert!(!cand_alert.accepted);
        prop_assert!(cand_alert.reasons.iter().any(|r| r.code == ReasonCode::BillingUnmanageable));
    }

    #[test]
    fn compose_fleet_prefers_local_free_even_with_default_residency_on_unconstrained_req(
        mem in 512u64..=8192u64,
    ) {
        let mut local_fp = make_row("local", BillingModel::LocalFree, None, true);
        local_fp.row.economics = Some(ProviderEconomics::local_free(Some("local".into())));
        let pool_fp = make_row("boat", BillingModel::IncludedPool, Some(0.04), false);
        let payg_fp = make_row("gcp", BillingModel::Payg, Some(0.10), false);

        let plan = compose_fleet_with_alerts(
            base_req(mem),
            &[payg_fp, pool_fp, local_fp],
            ME,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &BTreeSet::new(),
            now(),
            1,
        )
        .expect("plan");
        prop_assert_eq!(plan.selected.as_ref().map(|s| s.instance.as_str()), Some("local"));
    }
}
