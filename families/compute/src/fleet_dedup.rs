//! Cross-daemon `account_scope` deduplication and shared-account capacity accounting for
//! federated placement planning and compute advice.

use std::collections::{BTreeMap, BTreeSet};

use crate::placement_types::{FleetProvider, Ledger, Owned};
use crate::providers::{Health, ProviderRow};
use crate::requirements::Locality;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DedupKey {
    scope: String,
    kind: String,
    instance: String,
}

#[derive(Debug, Clone, Copy)]
struct DedupWinner {
    index: usize,
    rank: (u8, u8, u8),
}

/// Non-empty trimmed `economics.account_scope` of `row`, when present.
pub(crate) fn account_scope(row: &ProviderRow) -> Option<&str> {
    row.economics
        .as_ref()
        .and_then(|e| e.account_scope.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn health_rank(health: Health) -> u8 {
    match health {
        Health::Ok => 0,
        Health::Partial => 1,
        Health::Stale => 2,
        Health::Unavailable => 3,
        Health::Unknown => 4,
        Health::Unchecked => 5,
        Health::Misconfigured => 6,
    }
}

fn matches_provider_filter(fp: &FleetProvider, providers: &[String]) -> bool {
    providers.is_empty()
        || providers.iter().any(|p| {
            *p == fp.row.instance
                || *p == fp.row.kind
                || *p == format!("{}/{}", fp.owner, fp.row.instance)
        })
}

fn dedup_rank(
    fp: &FleetProvider,
    preferred_owner: &str,
    strict_owner: bool,
    providers: &[String],
) -> (u8, u8, u8) {
    let provider_rank = u8::from(!matches_provider_filter(fp, providers));
    let owner_rank = u8::from(fp.owner != preferred_owner);
    let h = health_rank(fp.row.health);
    if strict_owner {
        (owner_rank, provider_rank, h)
    } else {
        (provider_rank, h, owner_rank)
    }
}

/// Deduplicates federated provider rows that mirror the same remote cloud instance profile
/// across different daemons: when rows share a non-empty `economics.account_scope` as well as
/// `(kind, instance)`, keeps one representative (preferring rows allowed by `providers`, then
/// `me` when healthy, or the pinned owner when `locality` asks for a specific daemon) so shared
/// cloud capacity is never double-counted across peers while explicit `<peer>/<instance>` targets
/// remain selectable.
///
/// Distinct named profiles on the same daemon (for example `boat-small` and `boat-large`) have
/// distinct `instance` names and are never collapsed.
pub fn deduplicate_fleet_rows(
    rows: &[FleetProvider],
    me: &str,
    locality: Option<&Locality>,
    providers: &[String],
) -> Vec<FleetProvider> {
    let (preferred_owner, strict_owner) = match locality {
        Some(Locality::Local) => (me.to_owned(), true),
        Some(Locality::Daemon(id)) => (id.to_string(), true),
        None | Some(Locality::Fleet) => (me.to_owned(), false),
    };

    let mut winners: BTreeMap<DedupKey, DedupWinner> = BTreeMap::new();
    for (index, fp) in rows.iter().enumerate() {
        let Some(scope) = account_scope(&fp.row) else {
            continue;
        };
        let key = DedupKey {
            scope: scope.to_owned(),
            kind: fp.row.kind.clone(),
            instance: fp.row.instance.clone(),
        };
        let rank = dedup_rank(fp, &preferred_owner, strict_owner, providers);
        match winners.get(&key) {
            Some(best) if rank >= best.rank => {}
            _ => {
                winners.insert(key, DedupWinner { index, rank });
            }
        }
    }

    let kept_indices: BTreeSet<usize> = winners.values().map(|w| w.index).collect();
    rows.iter()
        .enumerate()
        .filter(|(idx, fp)| account_scope(&fp.row).is_none() || kept_indices.contains(idx))
        .map(|(_, fp)| fp.clone())
        .collect()
}

fn bare_machine_id(machine: &str) -> &str {
    machine.rsplit_once('/').map_or(machine, |(_, bare)| bare)
}

/// Aggregates owned memory across all `(owner, instance)` rows sharing each non-empty
/// `account_scope`.
///
/// Groups by `owner` first so cross-daemon mirrors of the same cloud account never double-count:
/// within a single daemon, overlapping local instances (sharing any bare machine ID) merge via
/// `max` while disjoint local instances sum; across distinct daemons, the shared scope takes
/// `max` of each daemon's memory total. Deterministic and independent of row order.
pub(crate) fn aggregate_scope_owned(
    rows: &[FleetProvider],
    owned: &BTreeMap<(String, String), Owned>,
) -> BTreeMap<String, Owned> {
    let mut by_scope: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for fp in rows {
        let Some(scope) = account_scope(&fp.row) else {
            continue;
        };
        by_scope
            .entry(scope.to_owned())
            .or_default()
            .entry(fp.owner.clone())
            .or_default()
            .insert(fp.row.instance.clone());
    }

    let mut out = BTreeMap::new();
    for (scope, owners) in by_scope {
        let mut scope_max_mib = 0u64;
        let mut machines_by_bare: BTreeMap<String, String> = BTreeMap::new();
        let mut unsized_by_bare: BTreeMap<String, String> = BTreeMap::new();

        for (owner, instances) in owners {
            let mut components: Vec<(BTreeSet<String>, u64)> = Vec::new();
            let mut unenumerated_max = 0u64;

            for instance in instances {
                let Some(entry) = owned.get(&(owner.clone(), instance)) else {
                    continue;
                };
                for m in &entry.machines {
                    machines_by_bare
                        .entry(bare_machine_id(m).to_owned())
                        .or_insert_with(|| m.clone());
                }
                for m in &entry.unsized_machines {
                    unsized_by_bare
                        .entry(bare_machine_id(m).to_owned())
                        .or_insert_with(|| m.clone());
                }

                if entry.machines.is_empty() {
                    unenumerated_max = unenumerated_max.max(entry.memory_mib);
                    continue;
                }

                let mut merged_ids: BTreeSet<String> = entry
                    .machines
                    .iter()
                    .map(|m| bare_machine_id(m).to_owned())
                    .collect();
                let mut merged_mib = entry.memory_mib;
                let mut remaining = Vec::with_capacity(components.len());
                for (ids, mib) in components {
                    if ids.iter().any(|id| merged_ids.contains(id)) {
                        merged_ids.extend(ids);
                        merged_mib = merged_mib.max(mib);
                    } else {
                        remaining.push((ids, mib));
                    }
                }
                remaining.push((merged_ids, merged_mib));
                components = remaining;
            }

            let enumerated_sum: u64 = components
                .into_iter()
                .fold(0u64, |acc, (_, mib)| acc.saturating_add(mib));
            let owner_total = enumerated_sum.saturating_add(unenumerated_max);
            scope_max_mib = scope_max_mib.max(owner_total);
        }

        out.insert(
            scope,
            Owned {
                memory_mib: scope_max_mib,
                machines: machines_by_bare.into_values().collect(),
                unsized_machines: unsized_by_bare.into_values().collect(),
            },
        );
    }
    out
}

/// Builds the effective ledger for `entry`, keeping `entry`'s own placement `generation` for
/// atomic admission while summing active reservations across all `(owner, instance)` rows
/// sharing `entry`'s non-empty `account_scope`.
pub(crate) fn effective_scope_ledger(
    entry: &FleetProvider,
    all_rows: &[FleetProvider],
    ledgers: &BTreeMap<(String, String), Ledger>,
) -> Ledger {
    let own_key = (entry.owner.clone(), entry.row.instance.clone());
    let mut effective = ledgers
        .get(&own_key)
        .cloned()
        .unwrap_or_else(|| Ledger::empty(&entry.row.instance));
    let Some(scope) = account_scope(&entry.row) else {
        return effective;
    };

    let mut seen_keys: BTreeSet<(String, String)> = BTreeSet::from([own_key]);
    let mut seen_ops: BTreeSet<String> = effective
        .placements
        .iter()
        .map(|p| p.operation.clone())
        .collect();

    for other in all_rows {
        if account_scope(&other.row) != Some(scope) {
            continue;
        }
        let other_key = (other.owner.clone(), other.row.instance.clone());
        if !seen_keys.insert(other_key.clone()) {
            continue;
        }
        let Some(other_ledger) = ledgers.get(&other_key) else {
            continue;
        };
        if other_ledger.placements.is_empty() {
            effective.reserved_mib = effective
                .reserved_mib
                .saturating_add(other_ledger.reserved_mib);
        } else {
            for res in &other_ledger.placements {
                if seen_ops.insert(res.operation.clone()) {
                    effective.reserved_mib = effective.reserved_mib.saturating_add(res.memory_mib);
                }
            }
        }
    }
    effective
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use sw_compute::{BillingModel, EconomicsSource, ProviderEconomics};

    use super::{aggregate_scope_owned, deduplicate_fleet_rows};
    use crate::placement_types::{FleetProvider, Owned};
    use crate::providers::{Health, ProviderCapacity, ProviderRow};

    const LINUX: &str = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9";
    const MAC: &str = "dmn_01M8AEV7GJ75BND1FYCVPB6HEZ";

    fn scoped_row(owner: &str, instance: &str, scope: &str) -> FleetProvider {
        FleetProvider {
            owner: owner.to_owned(),
            row: ProviderRow {
                instance: instance.to_owned(),
                kind: "boat".to_owned(),
                primary: false,
                configuration: Some("sha256:00".into()),
                capabilities: vec!["machine.start.v1".into()],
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
                cost: None,
                economics: Some(ProviderEconomics {
                    currency: "USD".into(),
                    billing_model: BillingModel::IncludedPool,
                    source: EconomicsSource::Api,
                    as_of: None,
                    observed_at: None,
                    tiers: Vec::new(),
                    allowance: None,
                    quotas: None,
                    data_locality: None,
                    notes: None,
                    account_scope: Some(scope.to_owned()),
                    server_ttl_exempt: false,
                }),
                data_locality: None,
                host_pressure: None,
                tags: Vec::new(),
                catalog_only: false,
                active: true,
            },
        }
    }

    #[test]
    fn aggregate_scope_owned_takes_max_across_daemons_independent_of_row_order() {
        let linux_row = scoped_row(LINUX, "boat", "boat:shared");
        let mac_row = scoped_row(MAC, "boat", "boat:shared");

        let mut owned = BTreeMap::new();
        owned.insert(
            (LINUX.to_owned(), "boat".to_owned()),
            Owned {
                memory_mib: 4096,
                machines: vec!["boat/sb-1".into()],
                unsized_machines: Vec::new(),
            },
        );
        owned.insert(
            (MAC.to_owned(), "boat".to_owned()),
            Owned {
                memory_mib: 8192,
                machines: vec!["boat/sb-1".into(), "boat/sb-2".into()],
                unsized_machines: Vec::new(),
            },
        );

        let linux_first = aggregate_scope_owned(&[linux_row.clone(), mac_row.clone()], &owned);
        let mac_first = aggregate_scope_owned(&[mac_row, linux_row], &owned);

        for (label, agg_map) in [("linux-first", linux_first), ("mac-first", mac_first)] {
            let agg = agg_map.get("boat:shared").expect("shared scope present");
            assert_eq!(
                agg.memory_mib, 8192,
                "{label}: cross-daemon mirrors must take max (8192), never double-count"
            );
            assert_eq!(agg.machines, vec!["boat/sb-1", "boat/sb-2"]);
        }
    }

    #[test]
    fn aggregate_scope_owned_does_not_double_count_unenumerated_cross_daemon_mirrors() {
        let rows = vec![
            scoped_row(LINUX, "boat", "boat:shared"),
            scoped_row(MAC, "boat", "boat:shared"),
        ];
        let mut owned = BTreeMap::new();
        owned.insert(
            (LINUX.to_owned(), "boat".to_owned()),
            Owned {
                memory_mib: 4096,
                machines: Vec::new(),
                unsized_machines: Vec::new(),
            },
        );
        owned.insert(
            (MAC.to_owned(), "boat".to_owned()),
            Owned {
                memory_mib: 4096,
                machines: Vec::new(),
                unsized_machines: Vec::new(),
            },
        );

        let agg = aggregate_scope_owned(&rows, &owned);
        assert_eq!(
            agg.get("boat:shared").expect("scope").memory_mib,
            4096,
            "unenumerated mirrors across two daemons must yield 4096, not 8192"
        );
    }

    #[test]
    fn aggregate_scope_owned_sums_disjoint_and_deduplicates_overlapping_local_instances() {
        let small = scoped_row(LINUX, "boat-small", "boat:shared");
        let large = scoped_row(LINUX, "boat-large", "boat:shared");

        // 1. Disjoint local instances sum deterministically regardless of row order.
        let mut disjoint = BTreeMap::new();
        disjoint.insert(
            (LINUX.to_owned(), "boat-small".to_owned()),
            Owned {
                memory_mib: 2048,
                machines: vec!["boat-small/sb-1".into()],
                unsized_machines: Vec::new(),
            },
        );
        disjoint.insert(
            (LINUX.to_owned(), "boat-large".to_owned()),
            Owned {
                memory_mib: 4096,
                machines: vec!["boat-large/sb-2".into()],
                unsized_machines: Vec::new(),
            },
        );
        let forward = aggregate_scope_owned(&[small.clone(), large.clone()], &disjoint);
        let reverse = aggregate_scope_owned(&[large.clone(), small.clone()], &disjoint);
        assert_eq!(forward.get("boat:shared").unwrap().memory_mib, 6144);
        assert_eq!(reverse.get("boat:shared").unwrap().memory_mib, 6144);

        // 2. Overlapping bare machine IDs across local instances deduplicate via max regardless of order.
        let mut overlapping = BTreeMap::new();
        overlapping.insert(
            (LINUX.to_owned(), "boat-small".to_owned()),
            Owned {
                memory_mib: 4096,
                machines: vec!["boat-small/sb-1".into()],
                unsized_machines: Vec::new(),
            },
        );
        overlapping.insert(
            (LINUX.to_owned(), "boat-large".to_owned()),
            Owned {
                memory_mib: 8192,
                machines: vec!["boat-large/sb-1".into(), "boat-large/sb-2".into()],
                unsized_machines: Vec::new(),
            },
        );
        let ov_fwd = aggregate_scope_owned(&[small.clone(), large.clone()], &overlapping);
        let ov_rev = aggregate_scope_owned(&[large, small], &overlapping);
        assert_eq!(ov_fwd.get("boat:shared").unwrap().memory_mib, 8192);
        assert_eq!(ov_rev.get("boat:shared").unwrap().memory_mib, 8192);
        assert_eq!(
            ov_fwd.get("boat:shared").unwrap().machines.len(),
            2,
            "overlapping bare IDs must not duplicate machine names"
        );
    }

    #[test]
    fn deduplicate_fleet_rows_retains_explicitly_targeted_peer_provider() {
        let rows = vec![
            scoped_row(LINUX, "boat", "boat:shared"),
            scoped_row(MAC, "boat", "boat:shared"),
        ];
        let target = vec![format!("{MAC}/boat")];
        let deduped = deduplicate_fleet_rows(&rows, LINUX, None, &target);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].owner, MAC);
        assert_eq!(deduped[0].row.instance, "boat");
    }
}
