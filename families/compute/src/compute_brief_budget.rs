//! Wire schema, alert priority ordering, and guaranteed-budget shrinking for `compute-brief`.

use serde::Serialize;
use sw_compute::PressureBand;

use crate::providers::ProviderRow;

/// Hard byte ceiling for the serialized `compute-brief` row, even at 150+ providers.
pub(crate) const MAX_BRIEF_BYTES: usize = 2048;

/// Steady-state byte ceiling for normal fleets (`<= 16` non-catalog providers).
pub(crate) const STEADY_STATE_MAX_BYTES: usize = 1536;

/// Maximum non-catalog provider count treated as a steady-state fleet.
const STEADY_STATE_MAX_PROVIDERS: usize = 16;

pub(crate) fn brief_byte_budget(non_catalog_providers: usize) -> usize {
    if non_catalog_providers <= STEADY_STATE_MAX_PROVIDERS {
        STEADY_STATE_MAX_BYTES
    } else {
        MAX_BRIEF_BYTES
    }
}

pub(crate) fn non_catalog_provider_count(rows: &[(String, ProviderRow)]) -> usize {
    rows.iter().filter(|(_, r)| !r.catalog_only).count()
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BriefHost {
    pub(crate) band: PressureBand,
    pub(crate) cpu_load_ratio: f64,
    pub(crate) mem_available_mib: u64,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub(crate) mem_total_mib: u64,
    pub(crate) active_heavy_jobs: u32,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BriefPolicy {
    pub(crate) auto_offload_tiers: Vec<&'static str>,
    pub(crate) payg_requires_approval: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) write_approval: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BriefProfile {
    pub(crate) id: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub(crate) mem_mib: u64,
    #[serde(skip_serializing_if = "is_zero_f64")]
    pub(crate) usd_h: f64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BriefPool {
    pub(crate) pool: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) account_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) owner_context: Option<String>,
    pub(crate) kind: String,
    pub(crate) billing_model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) residency: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) available_mib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) allowance_remaining_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) allowance_limit_usd: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) running: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) starts_24h: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) paused_usd_h: Option<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) profiles: Vec<BriefProfile>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub(crate) profiles_omitted: usize,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BriefPaygSummary {
    pub(crate) count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) instances: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) note: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct BriefAction {
    pub(crate) capability: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(crate) when: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ComputeBriefPayload {
    pub(crate) host: BriefHost,
    pub(crate) policy: BriefPolicy,
    pub(crate) active_pools: Vec<BriefPool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) alerts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) payg_summary: Option<BriefPaygSummary>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub(crate) catalog_omitted: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) next_actions: Vec<BriefAction>,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

pub(crate) fn alert_priority(alert: &str) -> u8 {
    if alert.starts_with("SW_BILLING_UNMANAGEABLE") {
        0
    } else if alert.starts_with("SW_") {
        1
    } else if alert.starts_with("quota_blocked:") {
        2
    } else if alert.starts_with("starts_24h_exhausted:") {
        3
    } else {
        4
    }
}

pub(crate) fn sort_brief_alerts(alerts: &mut Vec<String>) {
    alerts.sort_by(|a, b| {
        alert_priority(a)
            .cmp(&alert_priority(b))
            .then_with(|| a.cmp(b))
    });
    alerts.dedup();
}

pub(crate) fn encoded_len(payload: &ComputeBriefPayload) -> usize {
    serde_json::to_vec(payload).map_or(usize::MAX, |b| b.len())
}

pub(crate) fn truncate_utf8(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
}

pub(crate) fn shrink_to_budget(payload: &mut ComputeBriefPayload, limit: usize) {
    // 1. Trim account_scope (<= 16 B) and clear profile.tags when above steady-state target.
    let soft = limit.min(STEADY_STATE_MAX_BYTES);
    if encoded_len(payload) > soft {
        for pool in &mut payload.active_pools {
            if let Some(scope) = &mut pool.account_scope {
                truncate_utf8(scope, 16);
            }
        }
    }
    if encoded_len(payload) > soft {
        for pool in &mut payload.active_pools {
            for profile in &mut pool.profiles {
                profile.tags.clear();
            }
        }
    }
    if encoded_len(payload) <= limit {
        return;
    }

    // 2. Cap alerts before cutting pool profiles.
    for alert in &mut payload.alerts {
        truncate_utf8(alert, 64);
    }
    if payload.alerts.len() > 3 {
        let dropped = payload.alerts.len() - 3;
        payload.alerts.truncate(3);
        payload.alerts.push(format!("+{dropped} more alerts"));
    }
    if encoded_len(payload) <= limit {
        return;
    }

    // 2b. Drop explanatory next_actions `when` text before clearing PAYG warnings or trimming
    //     pool profiles, keeping every capability/command hint intact.
    for action in &mut payload.next_actions {
        action.when = "";
    }
    if encoded_len(payload) <= limit {
        return;
    }

    // 3. Clear PAYG note and truncate PAYG instances (6 -> 4 -> 3).
    if let Some(payg) = &mut payload.payg_summary {
        payg.note.clear();
    }
    if encoded_len(payload) <= limit {
        return;
    }
    for max_payg in [4usize, 3] {
        if let Some(payg) = &mut payload.payg_summary {
            payg.instances.truncate(max_payg);
        }
        if encoded_len(payload) <= limit {
            return;
        }
    }

    // 4. Progressively trim profiles on the largest pools first, recording profiles_omitted.
    for max_profiles in [5usize, 4, 3, 2, 1, 0] {
        let mut order: Vec<usize> = (0..payload.active_pools.len())
            .filter(|&i| payload.active_pools[i].profiles.len() > max_profiles)
            .collect();
        order.sort_by(|&a, &b| {
            payload.active_pools[b]
                .profiles
                .len()
                .cmp(&payload.active_pools[a].profiles.len())
                .then_with(|| a.cmp(&b))
        });
        for idx in order {
            let pool = &mut payload.active_pools[idx];
            let dropped = pool.profiles.len().saturating_sub(max_profiles);
            if dropped > 0 {
                pool.profiles.truncate(max_profiles);
                pool.profiles_omitted += dropped;
                if encoded_len(payload) <= limit {
                    return;
                }
            }
        }
    }

    // 5. Guaranteed terminal postcondition: encoded_len(payload) <= limit for all inputs.
    if let Some(payg) = &mut payload.payg_summary {
        for inst in &mut payg.instances {
            truncate_utf8(inst, 32);
        }
    }
    if encoded_len(payload) <= limit {
        return;
    }
    if let Some(payg) = &mut payload.payg_summary {
        payg.instances.clear();
    }
    if encoded_len(payload) <= limit {
        return;
    }
    payload.policy.write_approval = None;
    if encoded_len(payload) <= limit {
        return;
    }
    for max_actions in [3usize, 2, 1, 0] {
        payload.next_actions.truncate(max_actions);
        if encoded_len(payload) <= limit {
            return;
        }
    }
    if !payload.alerts.is_empty() {
        payload.alerts.truncate(1);
        truncate_utf8(&mut payload.alerts[0], 48);
        if encoded_len(payload) <= limit {
            return;
        }
        payload.alerts.clear();
        if encoded_len(payload) <= limit {
            return;
        }
    }
    for pool in &mut payload.active_pools {
        truncate_utf8(&mut pool.pool, 24);
        truncate_utf8(&mut pool.kind, 24);
    }
    if encoded_len(payload) <= limit {
        return;
    }
    for max_pools in [4usize, 2, 1, 0] {
        payload.active_pools.truncate(max_pools);
        if encoded_len(payload) <= limit {
            return;
        }
    }
}
