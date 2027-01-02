//! Constant-size (`<= 2,048` bytes) `compute-brief` View implemented as a compiled kernel
//! [`Packet`] over `providers`, `placements`, and `notifications`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{Map, Value, json};
use sw_compute::{BillingModel, Cost, HostPressure, HostPressureSource, PressureBand};
use sw_digest::{Digest, Fold};
use sw_kernel_types::{Coverage, HeldView, Packed, Packet, PacketQuery, PacketRow, Refusal};

use crate::allowance::collect_billing_alerts_from_notifications;
use crate::compute_brief_budget::{
    BriefAction, BriefHost, BriefPaygSummary, BriefPolicy, BriefPool, BriefProfile,
    ComputeBriefPayload, brief_byte_budget, non_catalog_provider_count, shrink_to_budget,
    sort_brief_alerts,
};
use crate::placement_types::Ledger;
use crate::providers::{Health, ProviderFreshnessTracker, ProviderRow};

/// View name for the compact compute briefing packet.
pub(crate) const COMPUTE_BRIEF_VIEW: &str = "compute-brief";

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

/// Compiled [`Packet`] serving `sw://views/compute-brief`.
#[derive(Debug)]
pub(crate) struct ComputeBriefPacket {
    reads: Vec<String>,
    fold: Digest<Fold>,
    freshness: Arc<ProviderFreshnessTracker>,
    local_pressure: Option<Arc<dyn HostPressureSource>>,
    provider_owners: Arc<BTreeMap<String, String>>,
}

impl ComputeBriefPacket {
    pub(crate) fn new(
        freshness: Arc<ProviderFreshnessTracker>,
        local_pressure: Option<Arc<dyn HostPressureSource>>,
    ) -> Result<Self, sw_digest::CanonicalError> {
        let fold = sw_digest::digest::<Fold>(
            &json!({"view": COMPUTE_BRIEF_VIEW, "fold": "forge-family-compute.brief.v4"})
                .to_string(),
        )?;
        Ok(Self {
            reads: vec![
                crate::PROVIDERS_VIEW.into(),
                crate::PLACEMENTS_VIEW.into(),
                sw_kernel_types::notify::VIEW.into(),
            ],
            fold,
            freshness,
            local_pressure,
            provider_owners: Arc::new(BTreeMap::new()),
        })
    }

    pub(crate) fn with_provider_owners(mut self, owners: BTreeMap<String, String>) -> Self {
        self.provider_owners = Arc::new(owners);
        self
    }
}

impl Packet for ComputeBriefPacket {
    fn name(&self) -> &str {
        COMPUTE_BRIEF_VIEW
    }

    fn reads(&self) -> &[String] {
        &self.reads
    }

    fn fold(&self) -> Digest<Fold> {
        self.fold
    }

    fn build(&self, query: &PacketQuery<'_>) -> Result<Packed, Refusal> {
        let providers_view = query.view(crate::PROVIDERS_VIEW);
        let placements_view = query.view(crate::PLACEMENTS_VIEW);
        let notifications_view = query.view(sw_kernel_types::notify::VIEW);

        let ledgers = parse_ledgers(placements_view);
        let parsed_rows = parse_providers(providers_view);
        let alerts = collect_brief_alerts(&self.freshness, notifications_view, &parsed_rows);
        let host = resolve_host_pressure(&parsed_rows, &ledgers, self.local_pressure.as_deref());
        let mut payload = build_payload_with_owners(
            host,
            &parsed_rows,
            &ledgers,
            alerts,
            self.provider_owners.as_ref(),
        );
        let limit = brief_byte_budget(non_catalog_provider_count(&parsed_rows));
        shrink_to_budget(&mut payload, limit);

        let row_value = serde_json::to_value(&payload).unwrap_or_else(|_| json!({}));
        let coverage: Vec<Coverage> = providers_view.map_or_else(Vec::new, |v| v.coverage.clone());
        Ok(Packed {
            rows: vec![PacketRow {
                row: row_value,
                pinned: true,
                evidence: None,
            }],
            contradictions: Vec::new(),
            coverage,
            arguments: Map::new(),
            cut: None,
        })
    }
}

fn parse_ledgers(view: Option<&HeldView<'_>>) -> BTreeMap<String, Ledger> {
    let mut map = BTreeMap::new();
    let Some(view) = view else {
        return map;
    };
    for held in &view.rows {
        if let Ok(ledger) = serde_json::from_value::<Ledger>(held.latest.current.clone()) {
            map.insert(ledger.instance.clone(), ledger);
        }
    }
    map
}

fn parse_providers(view: Option<&HeldView<'_>>) -> Vec<(String, ProviderRow)> {
    let Some(view) = view else {
        return Vec::new();
    };
    view.rows
        .iter()
        .filter_map(|held| {
            let row = serde_json::from_value::<ProviderRow>(held.latest.current.clone()).ok()?;
            let owner = if held.latest.source.is_empty() {
                "local".to_owned()
            } else {
                held.latest.source.clone()
            };
            Some((owner, row))
        })
        .collect()
}

fn collect_brief_alerts(
    freshness: &ProviderFreshnessTracker,
    notifications: Option<&HeldView<'_>>,
    rows: &[(String, ProviderRow)],
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for alert in freshness.active_alerts() {
        let line = format!(
            "{}: {} ({} running)",
            alert.reason.as_str(),
            alert.instance,
            alert.known_running
        );
        if seen.insert(line.clone()) {
            out.push(line);
        }
    }
    let live_billing_keys = freshness.active_billing_unmanageable();
    if let Some(view) = notifications {
        let notif_vals: Vec<Value> = view.rows.iter().map(|r| r.latest.current.clone()).collect();
        let mut billing_keys = BTreeSet::new();
        collect_billing_alerts_from_notifications(&notif_vals, &mut billing_keys);
        for key in billing_keys {
            if live_billing_keys.contains(&key) {
                continue;
            }
            let line = format!("SW_BILLING_UNMANAGEABLE: {key}");
            if seen.insert(line.clone()) {
                out.push(line);
            }
        }
    }
    for (_, row) in rows {
        if let Some(q) = row.economics.as_ref().and_then(|e| e.quotas.as_ref()) {
            if q.can_start == Some(false) {
                let line = format!("quota_blocked: {}", row.instance);
                if seen.insert(line.clone()) {
                    out.push(line);
                }
            } else if let Some(day) = &q.starts_day
                && day.limit > 0
                && day.left() == 0
            {
                let line = format!("starts_24h_exhausted: {}", row.instance);
                if seen.insert(line.clone()) {
                    out.push(line);
                }
            }
        }
    }
    sort_brief_alerts(&mut out);
    out
}

fn resolve_host_pressure(
    rows: &[(String, ProviderRow)],
    ledgers: &BTreeMap<String, Ledger>,
    source: Option<&dyn HostPressureSource>,
) -> BriefHost {
    let from_row: Option<HostPressure> = rows
        .iter()
        .filter(|(_, r)| r.primary || r.host_pressure.is_some())
        .find_map(|(_, r)| r.host_pressure.clone());
    if let Some(hp) = from_row {
        return BriefHost {
            band: hp.band,
            cpu_load_ratio: round2(hp.cpu_load_ratio),
            mem_available_mib: hp.mem_available_mib,
            mem_total_mib: hp.mem_total_mib,
            active_heavy_jobs: hp.active_heavy_jobs,
        };
    }
    if let Some(src) = source {
        let hp = src.pressure();
        return BriefHost {
            band: hp.band,
            cpu_load_ratio: round2(hp.cpu_load_ratio),
            mem_available_mib: hp.mem_available_mib,
            mem_total_mib: hp.mem_total_mib,
            active_heavy_jobs: hp.active_heavy_jobs,
        };
    }
    let local_row = rows.iter().find(|(_, r)| {
        r.primary
            || r.economics
                .as_ref()
                .is_some_and(|e| e.billing_model == BillingModel::LocalFree)
    });
    let (avail, total) = local_row.map_or((0, 0), |(_, r)| {
        let reserved = ledgers.get(&r.instance).map_or(0, |l| l.reserved_mib);
        (
            r.capacity.memory_mib.saturating_sub(reserved),
            r.capacity.memory_mib,
        )
    });
    BriefHost {
        band: PressureBand::Quiet,
        cpu_load_ratio: 0.0,
        mem_available_mib: avail,
        mem_total_mib: total,
        active_heavy_jobs: 0,
    }
}

fn profile_mem_and_usd_h(row: &ProviderRow) -> (u64, f64) {
    // Pick memory and hourly rate from the SAME available tier so multi-tier providers (e.g.
    // Boat) never pair the largest tier's RAM with the cheapest tier's price.
    if let Some(tier) = row.economics.as_ref().and_then(|e| e.tier_for(None)) {
        let mem = if tier.memory_mib > 0 {
            tier.memory_mib
        } else {
            row.capacity.memory_mib
        };
        let usd_h = if tier.running_usd_per_hour.is_finite() && tier.running_usd_per_hour > 0.0 {
            round4(tier.running_usd_per_hour)
        } else {
            0.0
        };
        return (mem, usd_h);
    }
    let usd_h = row.cost.as_ref().map_or(0.0, |c| {
        if c.per_hour.is_finite() && c.per_hour > 0.0 {
            round4(c.per_hour)
        } else {
            0.0
        }
    });
    (row.capacity.memory_mib, usd_h)
}

fn profile_mem_mib(row: &ProviderRow) -> u64 {
    profile_mem_and_usd_h(row).0
}

fn profile_cost(row: &ProviderRow) -> Option<Cost> {
    row.economics
        .as_ref()
        .and_then(|e| e.effective_hourly_cost(None))
        .or_else(|| row.cost.clone())
}

fn starts_24h_of(row: &ProviderRow) -> Option<String> {
    row.economics
        .as_ref()
        .and_then(|e| e.quotas.as_ref())
        .and_then(|q| q.starts_day.as_ref())
        .map(|w| format!("{}/{}", w.used, w.limit))
}

fn residency_of(row: &ProviderRow) -> Option<String> {
    row.data_locality
        .as_ref()
        .and_then(|d| d.residency)
        .or_else(|| {
            row.economics
                .as_ref()
                .and_then(|e| e.data_locality.as_ref().and_then(|d| d.residency))
        })
        .map(|r| r.as_str().to_owned())
}

fn format_payg_rate(cost: &Cost) -> Option<String> {
    let rate = cost.per_hour;
    if !rate.is_finite() || rate <= 0.0 {
        return None;
    }
    let r2 = round2(rate);
    let amount = if r2 >= 0.01 {
        format!("{r2:.2}")
    } else {
        let r3 = (rate * 1000.0).round() / 1000.0;
        if r3 >= 0.001 {
            format!("{r3:.3}")
        } else {
            format!("{:.4}", round4(rate))
        }
    };
    let currency = cost.currency.trim();
    if currency.is_empty() || currency.eq_ignore_ascii_case("USD") {
        Some(format!("${amount}/h"))
    } else {
        Some(format!("{} {amount}/h", currency.to_ascii_uppercase()))
    }
}

fn format_payg_entry(row: &ProviderRow) -> String {
    let rate = profile_cost(row).as_ref().and_then(format_payg_rate);
    let residency = residency_of(row);
    match (rate, residency) {
        (Some(r), Some(res)) => format!("{} ({r}, {res})", row.instance),
        (Some(r), None) => format!("{} ({r})", row.instance),
        (None, Some(res)) => format!("{} ({res})", row.instance),
        (None, None) => row.instance.clone(),
    }
}

fn is_unpriced_local_free(row: &ProviderRow) -> bool {
    let is_local_residency = row.data_locality.as_ref().and_then(|d| d.residency)
        == Some(sw_compute::DataResidency::Local);
    let economics_degraded = row
        .detail
        .as_deref()
        .is_some_and(|d| d.contains("economics degraded"));
    is_local_residency && row.health == Health::Ok && !economics_degraded
}

fn build_payload_with_owners(
    host: BriefHost,
    rows: &[(String, ProviderRow)],
    ledgers: &BTreeMap<String, Ledger>,
    mut alerts: Vec<String>,
    provider_owners: &BTreeMap<String, String>,
) -> ComputeBriefPayload {
    sort_brief_alerts(&mut alerts);
    let mut pools_by_key: BTreeMap<String, BriefPool> = BTreeMap::new();
    let mut payg_entries: Vec<(String, String)> = Vec::new();
    let mut catalog_omitted = 0usize;

    for (_owner, row) in rows {
        if row.catalog_only
            || !row.active
            || !row.health.placeable() && row.health != Health::Unknown
        {
            catalog_omitted += 1;
            continue;
        }
        let owner_context = provider_owners.get(&row.instance).cloned();
        let billing = row
            .economics
            .as_ref()
            .map(|e| e.billing_model)
            .or_else(|| row.cost.as_ref().map(|_| BillingModel::Payg))
            .or_else(|| is_unpriced_local_free(row).then_some(BillingModel::LocalFree));
        match (billing, row.economics.as_ref()) {
            (Some(BillingModel::Payg), _) => {
                payg_entries.push((row.instance.clone(), format_payg_entry(row)));
            }
            (Some(BillingModel::LocalFree), _) => {
                let reserved = ledgers.get(&row.instance).map_or(0, |l| l.reserved_mib);
                let cap_avail = row
                    .capacity
                    .known
                    .then(|| row.capacity.memory_mib.saturating_sub(reserved));
                let host_avail = row
                    .host_pressure
                    .as_ref()
                    .map(|hp| hp.mem_available_mib)
                    .or_else(|| {
                        (host.mem_total_mib > 0 || host.mem_available_mib > 0)
                            .then_some(host.mem_available_mib)
                    });
                let avail = match (cap_avail, host_avail) {
                    (Some(c), Some(h)) => Some(c.min(h)),
                    (Some(c), None) => Some(c),
                    (None, Some(h)) => Some(h),
                    (None, None) => None,
                };
                let key = format!("0:local:{}", row.instance);
                let running = row
                    .economics
                    .as_ref()
                    .and_then(|e| e.quotas.as_ref())
                    .and_then(|q| q.active_sandboxes.as_ref())
                    .map_or_else(
                        || (row.resources > 0).then(|| row.resources.to_string()),
                        |w| (w.used > 0).then(|| w.used.to_string()),
                    );
                pools_by_key.insert(
                    key,
                    BriefPool {
                        pool: row.instance.clone(),
                        account_scope: None,
                        owner: Some("local".into()),
                        owner_context,
                        kind: row.kind.clone(),
                        billing_model: BillingModel::LocalFree.as_str().into(),
                        residency: residency_of(row),
                        available_mib: avail,
                        allowance_remaining_usd: None,
                        allowance_limit_usd: None,
                        running,
                        starts_24h: starts_24h_of(row),
                        paused_usd_h: None,
                        profiles: vec![BriefProfile {
                            id: row.instance.clone(),
                            mem_mib: profile_mem_mib(row),
                            usd_h: 0.0,
                            tags: row.tags.clone(),
                        }],
                        profiles_omitted: 0,
                    },
                );
            }
            (None, _) | (Some(BillingModel::IncludedPool), None) => {
                let key = format!("2:unknown:{}", row.instance);
                let running = (row.resources > 0).then(|| row.resources.to_string());
                pools_by_key.insert(
                    key,
                    BriefPool {
                        pool: row.instance.clone(),
                        account_scope: None,
                        owner: Some("local".into()),
                        owner_context,
                        kind: row.kind.clone(),
                        billing_model: "unknown".into(),
                        residency: residency_of(row),
                        available_mib: None,
                        allowance_remaining_usd: None,
                        allowance_limit_usd: None,
                        running,
                        starts_24h: starts_24h_of(row),
                        paused_usd_h: None,
                        profiles: vec![BriefProfile {
                            id: row.instance.clone(),
                            mem_mib: profile_mem_mib(row),
                            usd_h: 0.0,
                            tags: row.tags.clone(),
                        }],
                        profiles_omitted: 0,
                    },
                );
                alerts.push(format!("economics_unavailable: {}", row.instance));
                let entry = match residency_of(row) {
                    Some(res) => format!("{} (unknown rate, {res})", row.instance),
                    None => format!("{} (unknown rate)", row.instance),
                };
                payg_entries.push((row.instance.clone(), entry));
            }
            (Some(BillingModel::IncludedPool), Some(econ)) => {
                let scope_key = econ
                    .account_scope
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| row.kind.clone(), str::to_owned);
                let group_key = format!(
                    "1:{}:{}:{}",
                    row.kind,
                    scope_key,
                    owner_context.as_deref().unwrap_or("")
                );
                let (mem_mib, usd_h) = profile_mem_and_usd_h(row);
                let profile = BriefProfile {
                    id: row.instance.clone(),
                    mem_mib,
                    usd_h,
                    tags: row.tags.clone(),
                };
                let entry = pools_by_key.entry(group_key).or_insert_with(|| BriefPool {
                    pool: row.kind.clone(),
                    account_scope: econ.account_scope.clone(),
                    owner: Some("local".into()),
                    owner_context,
                    kind: row.kind.clone(),
                    billing_model: BillingModel::IncludedPool.as_str().into(),
                    residency: residency_of(row),
                    available_mib: None,
                    allowance_remaining_usd: econ
                        .allowance
                        .as_ref()
                        .and_then(|a| a.included_remaining_usd)
                        .map(round2),
                    allowance_limit_usd: econ
                        .allowance
                        .as_ref()
                        .and_then(|a| a.included_total_usd)
                        .map(round2),
                    running: econ
                        .quotas
                        .as_ref()
                        .and_then(|q| q.active_sandboxes.as_ref())
                        .map(|w| format!("{}/{}", w.used, w.limit)),
                    starts_24h: starts_24h_of(row),
                    paused_usd_h: econ.server_ttl_exempt.then_some(0.0),
                    profiles: Vec::new(),
                    profiles_omitted: 0,
                });
                entry.profiles.push(profile);
            }
        }
    }

    let mut active_pools: Vec<BriefPool> = pools_by_key.into_values().collect();
    for pool in &mut active_pools {
        let pool_name = pool.pool.as_str();
        // Keep specialist/warm-snapshot profiles (non-base names) ahead of the bare base profile
        // so budget trimming drops the redundant base profile name first.
        pool.profiles.sort_by(|a, b| {
            (a.id == pool_name)
                .cmp(&(b.id == pool_name))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    sort_brief_alerts(&mut alerts);
    payg_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let payg_count = payg_entries.len();
    let payg_instances: Vec<String> = payg_entries.into_iter().take(6).map(|(_, s)| s).collect();

    let payg_summary = (payg_count > 0).then(|| BriefPaygSummary {
        count: payg_count,
        instances: payg_instances,
        note: "User approval required before PAYG spend; inspect placement.plan.v1.".into(),
    });

    let auto_offload_tiers = if has_eligible_included_pool(&active_pools, &alerts) {
        vec!["included_pool"]
    } else {
        Vec::new()
    };

    ComputeBriefPayload {
        host,
        policy: BriefPolicy {
            auto_offload_tiers,
            payg_requires_approval: true,
            write_approval: Some("daemon_policy"),
        },
        active_pools,
        alerts,
        payg_summary,
        catalog_omitted,
        next_actions: vec![
            BriefAction {
                capability: sw_names::COMPUTE_ADVISE_V1,
                when: "Decide local vs remote",
            },
            BriefAction {
                capability: crate::PLAN,
                when: "Compare PAYG or residency",
            },
            BriefAction {
                capability: "sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down",
                when: "Sync local git checkout remotely",
            },
            BriefAction {
                capability: "sw offload run",
                when: "Self-contained or workloads.yaml (policy-gated)",
            },
        ],
    }
}

fn quota_window_full(window: &str) -> bool {
    let Some((used, limit)) = window.split_once('/') else {
        return false;
    };
    match (used.trim().parse::<u64>(), limit.trim().parse::<u64>()) {
        (Ok(u), Ok(l)) => l > 0 && u >= l,
        _ => false,
    }
}

fn alert_blocks_target(alert: &str, target: &str) -> bool {
    let Some(rest) = alert
        .strip_prefix("SW_BILLING_UNMANAGEABLE:")
        .or_else(|| alert.strip_prefix("quota_blocked:"))
        .or_else(|| alert.strip_prefix("starts_24h_exhausted:"))
    else {
        return false;
    };
    let subject = rest.trim().split_ascii_whitespace().next().unwrap_or("");
    !subject.is_empty() && subject == target
}

fn has_eligible_included_pool(pools: &[BriefPool], alerts: &[String]) -> bool {
    pools.iter().any(|pool| {
        if pool.billing_model != BillingModel::IncludedPool.as_str() {
            return false;
        }
        if pool.allowance_remaining_usd.is_some_and(|rem| rem <= 0.0) {
            return false;
        }
        if pool.running.as_deref().is_some_and(quota_window_full) {
            return false;
        }
        if pool.starts_24h.as_deref().is_some_and(quota_window_full) {
            return false;
        }
        let pool_blocked = alerts.iter().any(|a| {
            alert_blocks_target(a, &pool.pool)
                || pool
                    .account_scope
                    .as_deref()
                    .is_some_and(|scope| alert_blocks_target(a, scope))
        });
        if pool_blocked {
            return false;
        }
        if pool.profiles.is_empty() {
            return true;
        }
        pool.profiles
            .iter()
            .any(|profile| !alerts.iter().any(|a| alert_blocks_target(a, &profile.id)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compute_brief_budget::{
        MAX_BRIEF_BYTES, STEADY_STATE_MAX_BYTES, encoded_len, truncate_utf8,
    };
    use crate::providers::ProviderCapacity;
    use sw_compute::{
        Allowance, Cost, DataJurisdiction, DataLocality, DataResidency, EconomicsSource, PriceTier,
        ProviderEconomics, QuotaWindow, Quotas,
    };

    fn build_payload(
        host: BriefHost,
        rows: &[(String, ProviderRow)],
        ledgers: &BTreeMap<String, Ledger>,
        alerts: Vec<String>,
    ) -> ComputeBriefPayload {
        build_payload_with_owners(host, rows, ledgers, alerts, &BTreeMap::new())
    }

    fn quiet_host() -> BriefHost {
        BriefHost {
            band: PressureBand::Quiet,
            cpu_load_ratio: 0.18,
            mem_available_mib: 41200,
            mem_total_mib: 57344,
            active_heavy_jobs: 0,
        }
    }

    fn boat_row(instance: &str, scope: &str, tags: &[&str]) -> (String, ProviderRow) {
        (
            "local".into(),
            ProviderRow {
                instance: instance.into(),
                kind: "boat".into(),
                primary: false,
                configuration: None,
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health: Health::Ok,
                detail: None,
                resources: 0,
                capacity: ProviderCapacity {
                    memory_mib: 32768,
                    known: true,
                    reserved_mib: 0,
                    generation: 1,
                },
                cost: None,
                economics: Some(ProviderEconomics {
                    currency: "USD".into(),
                    billing_model: BillingModel::IncludedPool,
                    source: EconomicsSource::Api,
                    as_of: None,
                    observed_at: Some("2026-11-27T10:00:00Z".into()),
                    tiers: vec![PriceTier {
                        size: "default".into(),
                        vcpu: 8,
                        memory_mib: 32768,
                        running_usd_per_hour: 0.036,
                        stopped_usd_per_day: Some(0.0),
                        available: Some(true),
                        unavailable_reason: None,
                    }],
                    allowance: Some(Allowance {
                        included_remaining_usd: Some(18.80),
                        included_total_usd: Some(20.0),
                        wallet_usd: None,
                        renews_at: None,
                    }),
                    quotas: Some(Quotas {
                        active_sandboxes: Some(QuotaWindow {
                            used: 0,
                            limit: 100,
                            remaining: Some(100),
                            overage_usd_per_unit: None,
                        }),
                        starts_day: Some(QuotaWindow {
                            used: 38,
                            limit: 200,
                            remaining: Some(162),
                            overage_usd_per_unit: None,
                        }),
                        can_start: Some(true),
                        ..Quotas::default()
                    }),
                    account_scope: Some(scope.into()),
                    server_ttl_exempt: false,
                    data_locality: Some(DataLocality {
                        residency: Some(DataResidency::Us),
                        region: Some("us-east-1".into()),
                        jurisdiction: Some(DataJurisdiction::UsEntity),
                    }),
                    notes: None,
                }),
                data_locality: None,
                host_pressure: None,
                tags: tags.iter().map(|s| (*s).to_owned()).collect(),
                catalog_only: false,
                active: true,
            },
        )
    }

    fn exe_row(instance: &str, scope: &str, tags: &[&str]) -> (String, ProviderRow) {
        (
            "local".into(),
            ProviderRow {
                instance: instance.into(),
                kind: "exe".into(),
                primary: false,
                configuration: None,
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health: Health::Ok,
                detail: None,
                resources: 0,
                capacity: ProviderCapacity {
                    memory_mib: 65536,
                    known: true,
                    reserved_mib: 0,
                    generation: 1,
                },
                cost: None,
                economics: Some(ProviderEconomics {
                    currency: "USD".into(),
                    billing_model: BillingModel::IncludedPool,
                    source: EconomicsSource::Api,
                    as_of: None,
                    observed_at: Some("2026-11-27T10:00:00Z".into()),
                    tiers: vec![PriceTier {
                        size: "eu-64g".into(),
                        vcpu: 16,
                        memory_mib: 65536,
                        running_usd_per_hour: 0.0,
                        stopped_usd_per_day: Some(0.0),
                        available: Some(true),
                        unavailable_reason: None,
                    }],
                    allowance: None,
                    quotas: Some(Quotas {
                        active_sandboxes: Some(QuotaWindow {
                            used: 0,
                            limit: 25,
                            remaining: Some(25),
                            overage_usd_per_unit: None,
                        }),
                        starts_day: Some(QuotaWindow {
                            used: 3,
                            limit: 200,
                            remaining: Some(197),
                            overage_usd_per_unit: None,
                        }),
                        can_start: Some(true),
                        ..Quotas::default()
                    }),
                    account_scope: Some(scope.into()),
                    server_ttl_exempt: true,
                    data_locality: Some(DataLocality {
                        residency: Some(DataResidency::Eu),
                        region: Some("fra".into()),
                        jurisdiction: Some(DataJurisdiction::EuSovereign),
                    }),
                    notes: None,
                }),
                data_locality: None,
                host_pressure: None,
                tags: tags.iter().map(|s| (*s).to_owned()).collect(),
                catalog_only: false,
                active: true,
            },
        )
    }

    fn payg_row_with_currency(
        instance: &str,
        rate: f64,
        currency: &str,
        residency: Option<DataResidency>,
    ) -> (String, ProviderRow) {
        (
            "local".into(),
            ProviderRow {
                instance: instance.into(),
                kind: instance.into(),
                primary: false,
                configuration: None,
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health: Health::Ok,
                detail: None,
                resources: 0,
                capacity: ProviderCapacity {
                    memory_mib: 32768,
                    known: true,
                    reserved_mib: 0,
                    generation: 1,
                },
                cost: Some(Cost {
                    per_hour: rate,
                    currency: currency.into(),
                }),
                economics: Some(ProviderEconomics {
                    currency: currency.into(),
                    billing_model: BillingModel::Payg,
                    source: EconomicsSource::Api,
                    as_of: None,
                    observed_at: Some("2026-11-27T10:00:00Z".into()),
                    tiers: vec![PriceTier {
                        size: "std".into(),
                        vcpu: 4,
                        memory_mib: 16384,
                        running_usd_per_hour: rate,
                        stopped_usd_per_day: None,
                        available: Some(true),
                        unavailable_reason: None,
                    }],
                    allowance: None,
                    quotas: None,
                    account_scope: None,
                    server_ttl_exempt: false,
                    data_locality: residency.map(|r| DataLocality {
                        residency: Some(r),
                        region: None,
                        jurisdiction: None,
                    }),
                    notes: None,
                }),
                data_locality: None,
                host_pressure: None,
                tags: vec!["ephemeral".into()],
                catalog_only: false,
                active: true,
            },
        )
    }

    fn payg_row(
        instance: &str,
        rate: f64,
        residency: Option<DataResidency>,
    ) -> (String, ProviderRow) {
        payg_row_with_currency(instance, rate, "USD", residency)
    }

    fn local_row() -> (String, ProviderRow) {
        (
            "local".into(),
            ProviderRow {
                instance: "local".into(),
                kind: "firecracker".into(),
                primary: true,
                configuration: None,
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health: Health::Ok,
                detail: None,
                resources: 0,
                capacity: ProviderCapacity {
                    memory_mib: 57344,
                    known: true,
                    reserved_mib: 0,
                    generation: 1,
                },
                cost: None,
                economics: Some(ProviderEconomics {
                    currency: "USD".into(),
                    billing_model: BillingModel::LocalFree,
                    source: EconomicsSource::ProviderDefault,
                    as_of: None,
                    observed_at: None,
                    tiers: Vec::new(),
                    allowance: None,
                    quotas: None,
                    account_scope: None,
                    server_ttl_exempt: false,
                    data_locality: None,
                    notes: None,
                }),
                data_locality: Some(DataLocality {
                    residency: Some(DataResidency::Local),
                    region: Some("local".into()),
                    jurisdiction: Some(DataJurisdiction::Local),
                }),
                host_pressure: None,
                tags: vec!["local".into(), "firecracker".into()],
                catalog_only: false,
                active: true,
            },
        )
    }

    fn unavailable_row(instance: &str) -> (String, ProviderRow) {
        (
            "local".into(),
            ProviderRow {
                instance: instance.into(),
                kind: "gcp".into(),
                primary: false,
                configuration: None,
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health: Health::Unavailable,
                detail: Some("unreachable".into()),
                resources: 0,
                capacity: ProviderCapacity::default(),
                cost: None,
                economics: None,
                data_locality: None,
                host_pressure: None,
                tags: vec![],
                catalog_only: false,
                active: true,
            },
        )
    }

    fn realistic_14_rows() -> Vec<(String, ProviderRow)> {
        let boat_scope = format!("sha256:{}", "b".repeat(64));
        let exe_scope = format!("sha256:{}", "e".repeat(64));
        vec![
            local_row(),
            boat_row("boat", &boat_scope, &["boat"]),
            boat_row("boat-android", &boat_scope, &["android", "gradle"]),
            boat_row("boat-dev", &boat_scope, &["forge-dev", "rust", "go"]),
            boat_row("boat-stack-core", &boat_scope, &["stack-core"]),
            boat_row("boat-stack-full", &boat_scope, &["stack-full"]),
            boat_row("boat-stack-small", &boat_scope, &["stack-small"]),
            exe_row("exe", &exe_scope, &["persistent"]),
            exe_row("exe-dev", &exe_scope, &["forge-dev", "rust", "go"]),
            payg_row("daytona", 0.067, Some(DataResidency::Eu)),
            payg_row("e2b", 0.109, Some(DataResidency::Us)),
            payg_row("modal", 0.166, Some(DataResidency::Us)),
            payg_row("vercel", 0.341, Some(DataResidency::Us)),
            unavailable_row("gcp"),
        ]
    }

    #[test]
    fn realistic_14_provider_host_fits_steady_state_budget_with_payg_rates() {
        let rows = realistic_14_rows();
        assert_eq!(rows.len(), 14);

        let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), Vec::new());
        let limit = brief_byte_budget(non_catalog_provider_count(&rows));
        assert_eq!(limit, STEADY_STATE_MAX_BYTES);
        shrink_to_budget(&mut payload, limit);

        let len = encoded_len(&payload);
        assert!(
            len <= STEADY_STATE_MAX_BYTES,
            "14-provider steady-state brief ({len} B) exceeded {STEADY_STATE_MAX_BYTES} B: {}",
            serde_json::to_string(&payload).expect("json")
        );

        let boat_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "boat")
            .expect("boat pool");
        let boat_ids: Vec<&str> = boat_pool.profiles.iter().map(|p| p.id.as_str()).collect();
        assert!(
            boat_ids.starts_with(&["boat-android", "boat-dev", "boat-stack-core"]),
            "specialist boat profiles should be preserved ahead of base profile: {boat_ids:?}"
        );
        assert_eq!(boat_pool.profiles.len() + boat_pool.profiles_omitted, 6);

        let exe_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "exe")
            .expect("exe pool");
        assert!(exe_pool.profiles.iter().any(|p| p.id == "exe-dev"));

        let payg = payload.payg_summary.as_ref().expect("payg_summary");
        assert_eq!(payg.count, 4);
        assert_eq!(
            payg.instances,
            vec![
                "daytona ($0.07/h, eu)",
                "e2b ($0.11/h, us)",
                "modal ($0.17/h, us)",
            ]
        );
        assert_eq!(payload.catalog_omitted, 1);
    }

    #[test]
    fn realistic_14_provider_host_with_alerts_preserves_specialist_profiles() {
        let rows = realistic_14_rows();
        let alerts = vec![
            "starts_24h_exhausted: boat".to_owned(),
            "SW_BILLING_UNMANAGEABLE: aws-payg (0 running)".to_owned(),
        ];
        let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), alerts);
        let limit = brief_byte_budget(non_catalog_provider_count(&rows));
        assert_eq!(limit, STEADY_STATE_MAX_BYTES);
        shrink_to_budget(&mut payload, limit);

        let len = encoded_len(&payload);
        assert!(
            len <= STEADY_STATE_MAX_BYTES,
            "14-provider brief with 2 alerts ({len} B) exceeded {STEADY_STATE_MAX_BYTES} B"
        );
        assert_eq!(
            payload.alerts,
            vec![
                "SW_BILLING_UNMANAGEABLE: aws-payg (0 running)",
                "starts_24h_exhausted: boat",
            ]
        );
        let boat_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "boat")
            .expect("boat pool");
        assert!(
            boat_pool.profiles.iter().any(|p| p.id == "boat-dev"),
            "boat-dev must remain in boat profiles: {:?}",
            boat_pool.profiles
        );
        assert_eq!(boat_pool.profiles.len() + boat_pool.profiles_omitted, 6);
        assert!(
            boat_pool.profiles_omitted > 0,
            "expected profiles_omitted > 0 when alerts force boat profile trimming"
        );
        let exe_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "exe")
            .expect("exe pool");
        assert!(
            exe_pool.profiles.iter().any(|p| p.id == "exe-dev"),
            "exe-dev must remain in exe profiles: {:?}",
            exe_pool.profiles
        );

        // Even with 5 long alerts, alerts cap to 3 + "+2 more alerts" BEFORE specialist profiles are stripped.
        let five_alerts = vec![
            format!("SW_BILLING_UNMANAGEABLE: {}", "a".repeat(52)),
            format!("SW_UNTRACKED_CLOUD_RESOURCES: {}", "b".repeat(47)),
            format!("quota_blocked: {}", "c".repeat(65)),
            format!("starts_24h_exhausted: {}", "d".repeat(58)),
            format!("other_alert: {}", "e".repeat(67)),
        ];
        let mut p5 = build_payload(quiet_host(), &rows, &BTreeMap::new(), five_alerts);
        shrink_to_budget(&mut p5, limit);
        assert!(encoded_len(&p5) <= STEADY_STATE_MAX_BYTES);
        assert_eq!(p5.alerts.len(), 4);
        assert_eq!(p5.alerts[3], "+2 more alerts");
        assert!(p5.alerts.iter().all(|a| a.len() <= 64));
        let boat5 = p5
            .active_pools
            .iter()
            .find(|p| p.pool == "boat")
            .expect("boat pool");
        let exe5 = p5
            .active_pools
            .iter()
            .find(|p| p.pool == "exe")
            .expect("exe pool");
        assert!(!boat5.profiles.is_empty());
        assert!(exe5.profiles.iter().any(|p| p.id == "exe-dev"));
        assert_eq!(boat5.profiles.len() + boat5.profiles_omitted, 6);
    }

    #[test]
    fn catalog_only_rows_do_not_inflate_steady_state_budget() {
        let mut rows = realistic_14_rows();
        for idx in 0..136 {
            let mut row = unavailable_row(&format!("catalog-{idx:03}"));
            row.1.catalog_only = true;
            row.1.health = Health::Ok;
            rows.push(row);
        }
        assert_eq!(rows.len(), 150);
        assert_eq!(non_catalog_provider_count(&rows), 14);

        let limit = brief_byte_budget(non_catalog_provider_count(&rows));
        assert_eq!(limit, STEADY_STATE_MAX_BYTES);

        let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), Vec::new());
        shrink_to_budget(&mut payload, limit);
        assert!(encoded_len(&payload) <= STEADY_STATE_MAX_BYTES);
        assert_eq!(payload.catalog_omitted, 137);
    }

    #[test]
    fn scale_150_provider_fleet_fits_hard_cap_with_annotated_payg() {
        let boat_scope = format!("sha256:{}", "b".repeat(64));
        let exe_scope = format!("sha256:{}", "e".repeat(64));
        let mut rows = vec![
            local_row(),
            boat_row("boat", &boat_scope, &["boat"]),
            boat_row("boat-android", &boat_scope, &["android", "gradle"]),
            boat_row("boat-dev", &boat_scope, &["forge-dev", "rust", "go"]),
            boat_row("boat-stack-core", &boat_scope, &["stack-core"]),
            boat_row("boat-stack-full", &boat_scope, &["stack-full"]),
            exe_row("exe", &exe_scope, &["persistent"]),
            exe_row("exe-dev", &exe_scope, &["forge-dev", "rust", "go"]),
            payg_row("daytona", 0.067, Some(DataResidency::Eu)),
            payg_row("e2b", 0.109, Some(DataResidency::Us)),
            payg_row("modal", 0.166, Some(DataResidency::Us)),
            payg_row("vercel", 0.341, Some(DataResidency::Us)),
            payg_row("aws-us", 0.25, Some(DataResidency::Us)),
            payg_row("fly-us", 0.18, Some(DataResidency::Us)),
            payg_row("gcp-us", 0.22, None),
            payg_row("payg-heavy", 0.80, Some(DataResidency::Us)),
            payg_row_with_currency("hetzner-eu", 0.12, "EUR", Some(DataResidency::Eu)),
        ];
        for idx in 0..133 {
            let mut row = unavailable_row(&format!("catalog-{idx:03}"));
            row.1.catalog_only = true;
            row.1.health = Health::Ok;
            rows.push(row);
        }
        assert_eq!(rows.len(), 150);
        assert_eq!(non_catalog_provider_count(&rows), 17);

        let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), Vec::new());
        let limit = brief_byte_budget(non_catalog_provider_count(&rows));
        assert_eq!(limit, MAX_BRIEF_BYTES);
        shrink_to_budget(&mut payload, limit);

        let len = encoded_len(&payload);
        assert!(
            len <= MAX_BRIEF_BYTES,
            "150-provider scale brief ({len} B) exceeded {MAX_BRIEF_BYTES} B"
        );
        assert_eq!(payload.catalog_omitted, 133);
        let boat_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "boat")
            .expect("boat pool");
        assert_eq!(boat_pool.profiles.len(), 5);
        assert_eq!(boat_pool.profiles_omitted, 0);
        let payg = payload.payg_summary.as_ref().expect("payg_summary");
        assert_eq!(payg.count, 9);
        assert_eq!(payg.instances.len(), 6);
        assert!(payg.instances.iter().any(|s| s == "daytona ($0.07/h, eu)"));
        assert_eq!(
            payg.note,
            "User approval required before PAYG spend; inspect placement.plan.v1."
        );
    }

    #[test]
    fn payg_entry_formats_rate_and_residency_gracefully() {
        let (_, both) = payg_row("daytona", 0.067, Some(DataResidency::Eu));
        assert_eq!(format_payg_entry(&both), "daytona ($0.07/h, eu)");

        let (_, rate_only) = payg_row("aws-payg", 0.45, None);
        assert_eq!(format_payg_entry(&rate_only), "aws-payg ($0.45/h)");

        let (_, sub_cent) = payg_row("micro", 0.004, Some(DataResidency::Us));
        assert_eq!(format_payg_entry(&sub_cent), "micro ($0.004/h, us)");

        let (_, residency_only) = payg_row("eu-payg", 0.0, Some(DataResidency::Eu));
        assert_eq!(format_payg_entry(&residency_only), "eu-payg (eu)");

        let (_, bare) = payg_row("bare-payg", 0.0, None);
        assert_eq!(format_payg_entry(&bare), "bare-payg");

        let (_, eur_econ) =
            payg_row_with_currency("scaleway", 0.25, "EUR", Some(DataResidency::Eu));
        assert_eq!(format_payg_entry(&eur_econ), "scaleway (EUR 0.25/h, eu)");

        let (_, eur_trimmed) = payg_row_with_currency("ovh", 0.25, " eur ", None);
        assert_eq!(format_payg_entry(&eur_trimmed), "ovh (EUR 0.25/h)");

        let (_, gbp_sub) = payg_row_with_currency("uk-box", 0.004, "gbp", Some(DataResidency::Eu));
        assert_eq!(format_payg_entry(&gbp_sub), "uk-box (GBP 0.004/h, eu)");

        let (_, usd_lower) = payg_row_with_currency("us-low", 0.25, "usd", None);
        assert_eq!(format_payg_entry(&usd_lower), "us-low ($0.25/h)");

        let (_, empty_ccy) = payg_row_with_currency("us-empty", 0.25, "", None);
        assert_eq!(format_payg_entry(&empty_ccy), "us-empty ($0.25/h)");

        let (_, mut cost_only_eur) =
            payg_row_with_currency("hetzner", 0.25, "EUR", Some(DataResidency::Eu));
        cost_only_eur.economics = None;
        cost_only_eur.data_locality = Some(DataLocality {
            residency: Some(DataResidency::Eu),
            region: None,
            jurisdiction: None,
        });
        assert_eq!(
            format_payg_entry(&cost_only_eur),
            "hetzner (EUR 0.25/h, eu)"
        );

        for bad in [0.0, -0.25, f64::NAN, f64::INFINITY] {
            let cost = Cost {
                per_hour: bad,
                currency: "EUR".into(),
            };
            assert_eq!(format_payg_rate(&cost), None);
        }
    }

    #[test]
    fn payg_summary_note_is_accurate_without_hardcoded_zero_budget() {
        let rows = vec![
            local_row(),
            payg_row_with_currency("daytona", 0.067, "USD", Some(DataResidency::Eu)),
        ];
        let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), Vec::new());
        shrink_to_budget(
            &mut payload,
            brief_byte_budget(non_catalog_provider_count(&rows)),
        );
        let payg = payload.payg_summary.as_ref().expect("payg_summary");
        assert_eq!(
            payg.note,
            "User approval required before PAYG spend; inspect placement.plan.v1."
        );
        assert!(!payg.note.contains("$0 included budget"));
    }

    #[test]
    fn alert_priority_ordering_is_deterministic() {
        let mut alerts = vec![
            "zzz_other: custom".to_owned(),
            "starts_24h_exhausted: boat".to_owned(),
            "quota_blocked: exe".to_owned(),
            "SW_UNTRACKED_CLOUD_RESOURCES: boat (2 running)".to_owned(),
            "SW_BILLING_UNMANAGEABLE: aws-payg (0 running)".to_owned(),
            "quota_blocked: alpha".to_owned(),
            "SW_BILLING_UNMANAGEABLE: alpha".to_owned(),
        ];
        sort_brief_alerts(&mut alerts);
        assert_eq!(
            alerts,
            vec![
                "SW_BILLING_UNMANAGEABLE: alpha",
                "SW_BILLING_UNMANAGEABLE: aws-payg (0 running)",
                "SW_UNTRACKED_CLOUD_RESOURCES: boat (2 running)",
                "quota_blocked: alpha",
                "quota_blocked: exe",
                "starts_24h_exhausted: boat",
                "zzz_other: custom",
            ]
        );
    }

    #[test]
    fn adversarial_16_providers_and_shuffled_alerts_fit_steady_state_deterministically() {
        let kind_a = "a".repeat(64);
        let kind_b = "b".repeat(64);
        let scope_a = format!("sha256:{}", "1".repeat(64));
        let scope_b = format!("sha256:{}", "2".repeat(64));

        let mut pool_a = boat_row(&format!("inst-a-{}", "x".repeat(57)), &scope_a, &["warm"]);
        pool_a.1.kind = kind_a;
        let mut pool_b = boat_row(&format!("inst-b-{}", "y".repeat(57)), &scope_b, &["warm"]);
        pool_b.1.kind = kind_b;

        let mut rows = vec![pool_a, pool_b];
        for idx in 0..14 {
            let id = format!("payg-{idx:02}-{}", "z".repeat(56));
            assert_eq!(id.len(), 64);
            let currency = if idx % 2 == 0 { "EUR" } else { "USD" };
            let res = if idx % 2 == 0 {
                DataResidency::Eu
            } else {
                DataResidency::Us
            };
            rows.push(payg_row_with_currency(&id, 0.25, currency, Some(res)));
        }
        assert_eq!(rows.len(), 16);
        assert_eq!(non_catalog_provider_count(&rows), 16);

        let make_80 = |prefix: &str| -> String {
            let pad = 80usize.saturating_sub(prefix.len());
            format!("{prefix}{}", "x".repeat(pad))
        };
        let alerts_fwd = vec![
            make_80("SW_BILLING_UNMANAGEABLE: "),
            make_80("SW_PROVIDER_CREDENTIALS_EXPIRED: "),
            make_80("quota_blocked: "),
            make_80("starts_24h_exhausted: "),
            make_80("custom_alert: "),
        ];
        assert!(alerts_fwd.iter().all(|a| a.len() == 80));

        let mut alerts_rev = alerts_fwd.clone();
        alerts_rev.reverse();
        let mut alerts_rot = alerts_fwd.clone();
        alerts_rot.rotate_left(2);

        let limit = brief_byte_budget(non_catalog_provider_count(&rows));
        assert_eq!(limit, STEADY_STATE_MAX_BYTES);

        let render = |alerts: Vec<String>| -> String {
            let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), alerts);
            shrink_to_budget(&mut payload, limit);
            let len = encoded_len(&payload);
            assert!(
                len <= STEADY_STATE_MAX_BYTES,
                "adversarial 16-provider brief ({len} B) exceeded {STEADY_STATE_MAX_BYTES} B"
            );
            serde_json::to_string(&payload).expect("json")
        };

        let out_fwd = render(alerts_fwd);
        let out_rev = render(alerts_rev);
        let out_rot = render(alerts_rot);
        assert_eq!(out_fwd, out_rev);
        assert_eq!(out_fwd, out_rot);
    }

    #[test]
    fn fold_digest_pinned_to_canonical_fixture_output() {
        let packet = ComputeBriefPacket::new(Arc::new(ProviderFreshnessTracker::new()), None)
            .expect("packet");
        let expected_fold = sw_digest::digest::<Fold>(
            &json!({"view": COMPUTE_BRIEF_VIEW, "fold": "forge-family-compute.brief.v4"})
                .to_string(),
        )
        .expect("fold");
        assert_eq!(packet.fold(), expected_fold);
        assert_eq!(
            packet.fold().to_string(),
            "sha256:fa1f0cf2140d680caa29c847c4d541be1a21614af75de547f87d00ccbdee2a45",
            "fold digest changed; update pinned digest when bumping brief.vN"
        );

        let rows = vec![
            local_row(),
            boat_row("boat-dev", "boat-acct", &["rust"]),
            payg_row_with_currency("scaleway", 0.25, "EUR", Some(DataResidency::Eu)),
        ];
        let mut payload = build_payload(
            quiet_host(),
            &rows,
            &BTreeMap::new(),
            vec!["SW_BILLING_UNMANAGEABLE: scaleway".to_owned()],
        );
        shrink_to_budget(
            &mut payload,
            brief_byte_budget(non_catalog_provider_count(&rows)),
        );
        let rendered = serde_json::to_string(&payload).expect("json");
        assert_eq!(
            rendered,
            r#"{"host":{"band":"quiet","cpu_load_ratio":0.18,"mem_available_mib":41200,"mem_total_mib":57344,"active_heavy_jobs":0},"policy":{"auto_offload_tiers":["included_pool"],"payg_requires_approval":true,"write_approval":"daemon_policy"},"active_pools":[{"pool":"local","owner":"local","kind":"firecracker","billing_model":"local_free","residency":"local","available_mib":41200,"profiles":[{"id":"local","mem_mib":57344,"tags":["local","firecracker"]}]},{"pool":"boat","account_scope":"boat-acct","owner":"local","kind":"boat","billing_model":"included_pool","residency":"us","allowance_remaining_usd":18.8,"allowance_limit_usd":20.0,"running":"0/100","starts_24h":"38/200","profiles":[{"id":"boat-dev","mem_mib":32768,"usd_h":0.036,"tags":["rust"]}]}],"alerts":["SW_BILLING_UNMANAGEABLE: scaleway"],"payg_summary":{"count":1,"instances":["scaleway (EUR 0.25/h, eu)"],"note":"User approval required before PAYG spend; inspect placement.plan.v1."},"next_actions":[{"capability":"compute.advise.v1","when":"Decide local vs remote"},{"capability":"placement.plan.v1","when":"Compare PAYG or residency"},{"capability":"sw dev up --provider <instance> && sw dev run -- <cmd> && sw dev down","when":"Sync local git checkout remotely"},{"capability":"sw offload run","when":"Self-contained or workloads.yaml (policy-gated)"}]}"#,
            "compute-brief canonical output changed; bump forge-family-compute.brief.vN and update this pinned fixture"
        );
    }

    #[test]
    fn local_free_uses_host_mem_available_and_active_sandbox_running_count() {
        let host = BriefHost {
            band: PressureBand::Moderate,
            cpu_load_ratio: 0.42,
            mem_available_mib: 13829,
            mem_total_mib: 61031,
            active_heavy_jobs: 0,
        };
        let mut local = local_row();
        local.1.capacity.memory_mib = 61031;
        local.1.resources = 4; // 1 running + 3 stopped
        local.1.economics = Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::LocalFree,
            source: EconomicsSource::Api,
            as_of: None,
            observed_at: Some("2026-12-04T01:00:00Z".into()),
            tiers: Vec::new(),
            allowance: None,
            quotas: Some(Quotas {
                active_sandboxes: Some(QuotaWindow {
                    used: 1,
                    limit: 4,
                    remaining: Some(3),
                    overage_usd_per_unit: None,
                }),
                can_start: Some(true),
                ..Quotas::default()
            }),
            account_scope: None,
            server_ttl_exempt: false,
            data_locality: None,
            notes: Some(
                "Local Firecracker microVMs on this host ($0/h; 13829 MiB available of 61031 MiB, 1 running)."
                    .into(),
            ),
        });

        let payload = build_payload(host.clone(), &[local.clone()], &BTreeMap::new(), Vec::new());
        let pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "local")
            .expect("local pool");
        assert_eq!(pool.billing_model, "local_free");
        assert_eq!(pool.available_mib, Some(13829));
        assert_eq!(pool.running.as_deref(), Some("1"));

        // Reservation capping below host MemAvailable is still respected.
        let mut ledgers = BTreeMap::new();
        ledgers.insert(
            "local".to_owned(),
            Ledger {
                reserved_mib: 50000,
                generation: 1,
                ..Ledger::empty("local")
            },
        );
        let capped = build_payload(host.clone(), &[local.clone()], &ledgers, Vec::new());
        assert_eq!(capped.active_pools[0].available_mib, Some(11031));

        // 0 running + 3 stopped VMs must not claim running="3".
        let mut all_stopped = local;
        all_stopped.1.resources = 3;
        all_stopped
            .1
            .economics
            .as_mut()
            .expect("econ")
            .quotas
            .as_mut()
            .expect("quotas")
            .active_sandboxes
            .as_mut()
            .expect("window")
            .used = 0;
        let stopped_payload = build_payload(host, &[all_stopped], &BTreeMap::new(), Vec::new());
        assert_eq!(stopped_payload.active_pools[0].running, None);
    }

    #[test]
    fn degraded_provider_without_economics_is_never_reported_local_free() {
        let degraded_payg = (
            "local".to_owned(),
            ProviderRow {
                instance: "payg".into(),
                kind: "fake".into(),
                primary: false,
                configuration: None,
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health: Health::Partial,
                detail: Some(
                    "economics degraded (credentials error): HTTP 401 Unauthorized: token expired"
                        .into(),
                ),
                resources: 1,
                capacity: ProviderCapacity {
                    memory_mib: 32768,
                    known: true,
                    reserved_mib: 0,
                    generation: 1,
                },
                cost: None,
                economics: None,
                data_locality: None,
                host_pressure: None,
                tags: Vec::new(),
                catalog_only: false,
                active: true,
            },
        );

        let payload = build_payload(
            quiet_host(),
            &[degraded_payg],
            &BTreeMap::new(),
            vec!["SW_BILLING_UNMANAGEABLE: payg (1 running)".into()],
        );
        let pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "payg")
            .expect("payg pool");
        assert_eq!(pool.billing_model, "unknown");
        assert_ne!(pool.billing_model, "local_free");
        assert_eq!(pool.available_mib, None);
        let json_str = serde_json::to_string(&payload).expect("json");
        assert!(
            !json_str.contains("\"usd_h\""),
            "unknown-billing profile must omit usd_h: {json_str}"
        );
        assert!(
            payload
                .alerts
                .iter()
                .any(|a| a == "economics_unavailable: payg"),
            "expected economics_unavailable alert, got {:?}",
            payload.alerts
        );
        let payg = payload
            .payg_summary
            .as_ref()
            .expect("payg_summary must be preserved for unknown billing");
        assert_eq!(payg.count, 1);
        assert_eq!(payg.instances, vec!["payg (unknown rate)"]);
        assert!(
            payg.note.contains("approval required"),
            "PAYG approval warning must be preserved: {}",
            payg.note
        );
    }

    #[test]
    fn policy_auto_offload_tiers_reflects_live_included_pool_eligibility_and_sync_guidance() {
        // 1. Healthy included_pool -> auto_offload_tiers=["included_pool"], write_approval="daemon_policy",
        //    and next_actions explicitly separates `sw dev up/run/down` from `sw offload run`.
        let rows = vec![
            local_row(),
            boat_row("boat-dev", "boat-acct", &["rust"]),
            payg_row("daytona", 0.067, Some(DataResidency::Eu)),
        ];
        let payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), Vec::new());
        assert_eq!(payload.policy.auto_offload_tiers, vec!["included_pool"]);
        assert!(payload.policy.payg_requires_approval);
        assert_eq!(payload.policy.write_approval, Some("daemon_policy"));
        let caps: Vec<&str> = payload.next_actions.iter().map(|a| a.capability).collect();
        assert!(
            caps.iter()
                .any(|c| c.contains("sw dev up --provider <instance>") && c.contains("sw dev down")),
            "next_actions must surface sw dev up/run/down for local checkouts: {caps:?}"
        );
        assert!(caps.contains(&"sw offload run"));

        // 2. Local + PAYG only (no included_pool) -> auto_offload_tiers is empty.
        let payg_only = vec![
            local_row(),
            payg_row("daytona", 0.067, Some(DataResidency::Eu)),
        ];
        let p_payg = build_payload(quiet_host(), &payg_only, &BTreeMap::new(), Vec::new());
        assert!(
            p_payg.policy.auto_offload_tiers.is_empty(),
            "no included_pool configured must not claim auto_offload_tiers=[included_pool]"
        );

        // 3. F_pool_empty: boat allowance $0.00 remaining AND exe 25/25 running -> empty auto_offload_tiers.
        let mut boat_empty = boat_row("boat-dev", "boat-acct", &["rust"]);
        boat_empty
            .1
            .economics
            .as_mut()
            .expect("econ")
            .allowance
            .as_mut()
            .expect("allowance")
            .included_remaining_usd = Some(0.0);
        let mut exe_full = exe_row("exe-dev", "exe-acct", &["rust"]);
        exe_full
            .1
            .economics
            .as_mut()
            .expect("econ")
            .quotas
            .as_mut()
            .expect("quotas")
            .active_sandboxes
            .as_mut()
            .expect("active")
            .used = 25;
        let p_empty = build_payload(
            quiet_host(),
            &[local_row(), boat_empty, exe_full.clone()],
            &BTreeMap::new(),
            Vec::new(),
        );
        assert!(
            p_empty.policy.auto_offload_tiers.is_empty(),
            "exhausted included pools must not claim auto_offload_tiers=[included_pool]"
        );

        // 4. F_quota_out: boat starts_24h exhausted (200/200) while exe is healthy -> still has eligible included_pool.
        let mut boat_quota = boat_row("boat-dev", "boat-acct", &["rust"]);
        boat_quota
            .1
            .economics
            .as_mut()
            .expect("econ")
            .quotas
            .as_mut()
            .expect("quotas")
            .starts_day
            .as_mut()
            .expect("starts_day")
            .used = 200;
        let p_failover = build_payload(
            quiet_host(),
            &[
                local_row(),
                boat_quota.clone(),
                exe_row("exe-dev", "exe-acct", &["rust"]),
            ],
            &BTreeMap::new(),
            vec!["starts_24h_exhausted: boat-dev".into()],
        );
        assert_eq!(p_failover.policy.auto_offload_tiers, vec!["included_pool"]);

        // 5. Only included_pool has active SW_BILLING_UNMANAGEABLE alert -> empty auto_offload_tiers.
        let p_alert = build_payload(
            quiet_host(),
            &[local_row(), boat_row("boat-dev", "boat-acct", &["rust"])],
            &BTreeMap::new(),
            vec!["SW_BILLING_UNMANAGEABLE: boat-dev (0 running)".into()],
        );
        assert!(
            p_alert.policy.auto_offload_tiers.is_empty(),
            "billing-alerted included pool must not claim auto_offload_tiers=[included_pool]"
        );
    }

    mod property_tests {
        use super::*;
        use proptest::prelude::*;

        fn utf8_1_to_96_bytes() -> impl Strategy<Value = String> {
            prop::collection::vec(
                prop_oneof![
                    prop::char::range('a', 'z'),
                    prop::char::range('0', '9'),
                    Just('-'),
                    Just('_'),
                    Just('"'),
                    Just('\\'),
                    Just('\n'),
                    Just('é'),
                    Just('€'),
                    Just('🚀'),
                ],
                1..=48,
            )
            .prop_map(|chars| {
                let mut s: String = chars.into_iter().collect();
                truncate_utf8(&mut s, 96);
                if s.is_empty() {
                    s.push('x');
                }
                s
            })
        }

        fn currency_strategy() -> impl Strategy<Value = String> {
            prop_oneof![
                Just("USD".to_owned()),
                Just("EUR".to_owned()),
                Just("GBP".to_owned()),
                Just("".to_owned()),
                Just(" eur ".to_owned()),
            ]
        }

        fn alert_strategy() -> impl Strategy<Value = String> {
            (
                prop_oneof![
                    Just("SW_BILLING_UNMANAGEABLE: "),
                    Just("SW_UNTRACKED_CLOUD_RESOURCES: "),
                    Just("quota_blocked: "),
                    Just("starts_24h_exhausted: "),
                    Just("other: "),
                ],
                utf8_1_to_96_bytes(),
            )
                .prop_map(|(prefix, body)| {
                    let mut s = format!("{prefix}{body}");
                    truncate_utf8(&mut s, 96);
                    s
                })
        }

        #[derive(Debug, Clone)]
        struct GenProvider {
            instance: String,
            kind: String,
            scope: String,
            currency: String,
            rate: f64,
            billing_kind: u8,
            catalog_only: bool,
            extra_profiles: usize,
            residency: Option<DataResidency>,
        }

        fn provider_strategy() -> impl Strategy<Value = GenProvider> {
            (
                utf8_1_to_96_bytes(),
                utf8_1_to_96_bytes(),
                utf8_1_to_96_bytes(),
                currency_strategy(),
                prop_oneof![Just(0.0), Just(0.004), Just(0.25), Just(2.5)],
                0u8..3,
                any::<bool>(),
                0usize..=10,
                prop_oneof![
                    Just(None),
                    Just(Some(DataResidency::Eu)),
                    Just(Some(DataResidency::Us)),
                    Just(Some(DataResidency::Local)),
                ],
            )
                .prop_map(
                    |(
                        instance,
                        kind,
                        scope,
                        currency,
                        rate,
                        billing_kind,
                        catalog_only,
                        extra_profiles,
                        residency,
                    )| GenProvider {
                        instance,
                        kind,
                        scope,
                        currency,
                        rate,
                        billing_kind,
                        catalog_only,
                        extra_profiles,
                        residency,
                    },
                )
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

            #[test]
            fn compute_brief_always_fits_byte_budget(
                providers in prop::collection::vec(provider_strategy(), 0..=40),
                alerts in prop::collection::vec(alert_strategy(), 0..=12),
            ) {
                let mut rows: Vec<(String, ProviderRow)> = Vec::new();
                let mut expanded_pools = 0usize;
                for (i, gp) in providers.iter().enumerate() {
                    let mut base = match gp.billing_kind {
                        0 => local_row(),
                        1 => {
                            let mut r = boat_row(&gp.instance, &gp.scope, &["tag-a", "tag-b"]);
                            r.1.kind = gp.kind.clone();
                            if let Some(econ) = &mut r.1.economics {
                                econ.currency = gp.currency.clone();
                            }
                            r
                        }
                        _ => payg_row_with_currency(&gp.instance, gp.rate, &gp.currency, gp.residency),
                    };
                    base.1.instance = format!("{}-{i}", gp.instance);
                    truncate_utf8(&mut base.1.instance, 96);
                    base.1.catalog_only = gp.catalog_only;
                    rows.push(base.clone());

                    if gp.billing_kind == 1 && !gp.catalog_only && expanded_pools < 4 {
                        expanded_pools += 1;
                        for p in 0..gp.extra_profiles {
                            let mut extra = base.clone();
                            extra.1.instance = format!("p{p}-{}", gp.instance);
                            truncate_utf8(&mut extra.1.instance, 96);
                            rows.push(extra);
                        }
                    }
                }

                let limit = brief_byte_budget(non_catalog_provider_count(&rows));
                let mut payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), alerts.clone());
                shrink_to_budget(&mut payload, limit);
                let len = encoded_len(&payload);
                prop_assert!(
                    len <= limit,
                    "brief ({len} B) exceeded limit ({limit} B) for {} non-catalog / {} total rows",
                    non_catalog_provider_count(&rows),
                    rows.len()
                );

                let mut rev_alerts = alerts;
                rev_alerts.reverse();
                let mut rev_payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), rev_alerts);
                shrink_to_budget(&mut rev_payload, limit);
                prop_assert_eq!(
                    serde_json::to_string(&payload).expect("json"),
                    serde_json::to_string(&rev_payload).expect("json")
                );
            }
        }
    }

    #[test]
    fn starts_24h_surfaces_for_local_free_and_included_pools() {
        let mut local = local_row();
        local.1.economics = Some(ProviderEconomics {
            currency: "USD".into(),
            billing_model: BillingModel::LocalFree,
            source: EconomicsSource::ProviderDefault,
            as_of: None,
            observed_at: None,
            tiers: Vec::new(),
            allowance: None,
            quotas: Some(Quotas {
                starts_day: Some(QuotaWindow {
                    used: 7,
                    limit: 50,
                    remaining: Some(43),
                    overage_usd_per_unit: None,
                }),
                ..Quotas::default()
            }),
            account_scope: None,
            server_ttl_exempt: false,
            data_locality: None,
            notes: None,
        });
        let rows = vec![local, boat_row("boat-dev", "boat-acct", &["rust"])];
        let payload = build_payload(quiet_host(), &rows, &BTreeMap::new(), Vec::new());
        let local_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "local")
            .expect("local pool");
        assert_eq!(local_pool.starts_24h.as_deref(), Some("7/50"));
        let boat_pool = payload
            .active_pools
            .iter()
            .find(|p| p.pool == "boat")
            .expect("boat pool");
        assert_eq!(boat_pool.starts_24h.as_deref(), Some("38/200"));
    }

    #[test]
    fn pools_split_by_owner_context_and_preserve_owner_when_profiles_trim() {
        let rows = vec![
            boat_row("boat-default", "acct-a", &[]),
            boat_row("boat-ops", "acct-b", &[]),
            // Even when two instances share the same kind AND account_scope, distinct owners stay separate.
            boat_row("boat-shared-scope-a", "same-scope", &[]),
            boat_row("boat-shared-scope-b", "same-scope", &[]),
        ];
        let owners = BTreeMap::from([
            ("boat-default".into(), "default".into()),
            ("boat-ops".into(), "ops".into()),
            ("boat-shared-scope-a".into(), "default".into()),
            ("boat-shared-scope-b".into(), "ops".into()),
        ]);
        let mut payload =
            build_payload_with_owners(quiet_host(), &rows, &BTreeMap::new(), Vec::new(), &owners);
        assert_eq!(payload.active_pools.len(), 4);
        assert_eq!(
            payload.active_pools[0].owner_context.as_deref(),
            Some("default")
        );
        assert_eq!(
            payload.active_pools[1].owner_context.as_deref(),
            Some("ops")
        );
        // Tight budget trims profiles to empty while keeping owner_context intact.
        shrink_to_budget(&mut payload, 700);
        for pool in &payload.active_pools {
            assert!(
                pool.owner_context.is_some(),
                "owner_context must survive budget trimming: {pool:?}"
            );
        }
    }

    #[test]
    fn multi_tier_profile_pairs_memory_and_price_from_same_tier() {
        let mut row = boat_row("boat", "boat-acct", &["boat"]);
        let econ = row.1.economics.as_mut().unwrap();
        econ.tiers = vec![
            PriceTier {
                size: "small".into(),
                vcpu: 2,
                memory_mib: 4096,
                running_usd_per_hour: 0.018,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            },
            PriceTier {
                size: "medium".into(),
                vcpu: 4,
                memory_mib: 8192,
                running_usd_per_hour: 0.036,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            },
            PriceTier {
                size: "large".into(),
                vcpu: 8,
                memory_mib: 16384,
                running_usd_per_hour: 0.072,
                stopped_usd_per_day: Some(0.0),
                available: Some(true),
                unavailable_reason: None,
            },
            PriceTier {
                size: "xlarge".into(),
                vcpu: 16,
                memory_mib: 32768,
                running_usd_per_hour: 0.144,
                stopped_usd_per_day: Some(0.0),
                available: Some(false),
                unavailable_reason: Some("plan limit".into()),
            },
        ];

        let payload = build_payload(quiet_host(), &[row.clone()], &BTreeMap::new(), Vec::new());
        let profile = &payload.active_pools[0].profiles[0];
        assert_eq!(
            (profile.mem_mib, profile.usd_h),
            (4096, 0.018),
            "multi-tier profile must match memory and hourly rate from the same tier"
        );

        // When no tier is available, fall back to capacity memory and row cost cleanly.
        for tier in &mut row.1.economics.as_mut().unwrap().tiers {
            tier.available = Some(false);
        }
        row.1.capacity.memory_mib = 8192;
        row.1.cost = Some(Cost {
            per_hour: 0.036,
            currency: "USD".into(),
        });
        let fallback_payload = build_payload(quiet_host(), &[row], &BTreeMap::new(), Vec::new());
        let fallback_profile = &fallback_payload.active_pools[0].profiles[0];
        assert_eq!(
            (fallback_profile.mem_mib, fallback_profile.usd_h),
            (8192, 0.036)
        );
    }
}
