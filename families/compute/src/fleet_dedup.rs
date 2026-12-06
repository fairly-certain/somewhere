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

/// Deterministic total tie-breaker between two federated mirrors sharing `(scope, kind, instance)`
/// so winner selection never depends on input slice order when two peers tie on `dedup_rank`.
fn cmp_dedup_candidate(
    a: &FleetProvider,
    b: &FleetProvider,
    preferred_owner: &str,
    strict_owner: bool,
    providers: &[String],
) -> std::cmp::Ordering {
    dedup_rank(a, preferred_owner, strict_owner, providers)
        .cmp(&dedup_rank(b, preferred_owner, strict_owner, providers))
        .then_with(|| (!a.row.active).cmp(&(!b.row.active)))
        .then_with(|| a.row.catalog_only.cmp(&b.row.catalog_only))
        .then_with(|| (!a.row.capacity.known).cmp(&(!b.row.capacity.known)))
        .then_with(|| b.row.capacity.memory_mib.cmp(&a.row.capacity.memory_mib))
        .then_with(|| {
            a.row
                .capacity
                .reserved_mib
                .cmp(&b.row.capacity.reserved_mib)
        })
        .then_with(|| b.row.capacity.generation.cmp(&a.row.capacity.generation))
        .then_with(|| a.owner.cmp(&b.owner))
        .then_with(|| a.row.configuration.cmp(&b.row.configuration))
        .then_with(|| {
            serde_json::to_string(&a.row)
                .unwrap_or_default()
                .cmp(&serde_json::to_string(&b.row).unwrap_or_default())
        })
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

    let mut winners: BTreeMap<DedupKey, usize> = BTreeMap::new();
    for (index, fp) in rows.iter().enumerate() {
        let Some(scope) = account_scope(&fp.row) else {
            continue;
        };
        let key = DedupKey {
            scope: scope.to_owned(),
            kind: fp.row.kind.clone(),
            instance: fp.row.instance.clone(),
        };
        match winners.get(&key) {
            Some(&best_idx)
                if cmp_dedup_candidate(
                    fp,
                    &rows[best_idx],
                    &preferred_owner,
                    strict_owner,
                    providers,
                ) != std::cmp::Ordering::Less => {}
            _ => {
                winners.insert(key, index);
            }
        }
    }

    let kept_indices: BTreeSet<usize> = winners.into_values().collect();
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

    let mut other_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for other in all_rows {
        if account_scope(&other.row) != Some(scope) {
            continue;
        }
        let other_key = (other.owner.clone(), other.row.instance.clone());
        if other_key != own_key {
            other_keys.insert(other_key);
        }
    }

    let mut seen_ops: BTreeSet<String> = effective
        .placements
        .iter()
        .map(|p| p.operation.clone())
        .collect();

    for other_key in other_keys {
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

    #[test]
    fn deduplicate_fleet_rows_breaks_peer_ties_deterministically_across_row_orders() {
        const ME: &str = "dmn_01H00000000000000000000000";
        let mut peer_a = scoped_row(LINUX, "boat", "boat:shared");
        peer_a.row.capacity.memory_mib = 8192;
        let mut peer_b = scoped_row(MAC, "boat", "boat:shared");
        peer_b.row.capacity.memory_mib = 16384;

        let fwd = deduplicate_fleet_rows(&[peer_a.clone(), peer_b.clone()], ME, None, &[]);
        let rev = deduplicate_fleet_rows(&[peer_b, peer_a], ME, None, &[]);
        assert_eq!(fwd.len(), 1);
        assert_eq!(rev.len(), 1);
        assert_eq!(fwd[0].owner, rev[0].owner);
        assert_eq!(
            fwd[0].row.capacity.memory_mib,
            rev[0].row.capacity.memory_mib
        );
        assert_eq!(fwd[0].row.capacity.memory_mib, 16384);
    }

    mod property_tests {
        use std::collections::{BTreeMap, BTreeSet};

        use jiff::Timestamp;
        use proptest::prelude::*;
        use serde_json::json;
        use sw_compute::{BillingModel, EconomicsSource, ProviderEconomics};

        use crate::fleet_dedup::{
            account_scope, aggregate_scope_owned, deduplicate_fleet_rows, effective_scope_ledger,
        };
        use crate::placement::compose_fleet;
        use crate::placement_types::{FleetProvider, Ledger, Owned, Reservation};
        use crate::providers::{Health, ProviderCapacity, ProviderRow};
        use crate::requirements::{Locality, Requirements};

        const DAEMONS: [&str; 8] = [
            "dmn_01H00000000000000000000000",
            "dmn_01H00000000000000000000001",
            "dmn_01H00000000000000000000002",
            "dmn_01H00000000000000000000003",
            "dmn_01H00000000000000000000004",
            "dmn_01H00000000000000000000005",
            "dmn_01H00000000000000000000006",
            "dmn_01H00000000000000000000007",
        ];

        fn health_strategy() -> impl Strategy<Value = Health> {
            prop_oneof![
                Just(Health::Ok),
                Just(Health::Partial),
                Just(Health::Stale),
                Just(Health::Unavailable),
                Just(Health::Unknown),
                Just(Health::Unchecked),
                Just(Health::Misconfigured),
            ]
        }

        fn scope_option_strategy() -> impl Strategy<Value = Option<String>> {
            prop_oneof![
                Just(None),
                Just(Some(String::new())),
                Just(Some("   ".to_owned())),
                Just(Some("scope-alpha".to_owned())),
                Just(Some(" scope-alpha ".to_owned())),
                Just(Some("scope-beta".to_owned())),
                Just(Some("scope-gamma".to_owned())),
            ]
        }

        fn make_provider_row(
            instance: String,
            kind: String,
            scope: Option<String>,
            health: Health,
            capacity: ProviderCapacity,
            active: bool,
            catalog_only: bool,
        ) -> ProviderRow {
            let economics = scope.map(|account_scope| ProviderEconomics {
                currency: "USD".into(),
                billing_model: if account_scope.trim().is_empty() {
                    BillingModel::LocalFree
                } else {
                    BillingModel::IncludedPool
                },
                source: EconomicsSource::Api,
                as_of: None,
                observed_at: None,
                tiers: Vec::new(),
                allowance: None,
                quotas: None,
                data_locality: None,
                notes: None,
                account_scope: Some(account_scope),
                server_ttl_exempt: false,
            });
            ProviderRow {
                instance,
                kind,
                primary: economics.is_none(),
                configuration: Some("sha256:00".into()),
                capabilities: vec!["machine.start.v1".into()],
                constraints: None,
                health,
                detail: None,
                resources: 0,
                capacity,
                cost: None,
                economics,
                data_locality: None,
                host_pressure: None,
                tags: Vec::new(),
                catalog_only,
                active,
            }
        }

        fn fleet_row_strategy() -> impl Strategy<Value = FleetProvider> {
            (
                0usize..DAEMONS.len(),
                prop_oneof![
                    Just("local".to_owned()),
                    Just("boat".to_owned()),
                    Just("boat-small".to_owned()),
                    Just("boat-large".to_owned()),
                    Just("exe".to_owned()),
                ],
                prop_oneof![
                    Just("firecracker".to_owned()),
                    Just("boat".to_owned()),
                    Just("exe".to_owned()),
                ],
                scope_option_strategy(),
                health_strategy(),
                (1u64..=64).prop_map(|units| units * 1024),
                any::<bool>(),
                (0u64..=8).prop_map(|units| units * 512),
                0u64..=10,
                any::<bool>(),
                any::<bool>(),
            )
                .prop_map(
                    |(
                        d_idx,
                        instance,
                        kind,
                        scope,
                        health,
                        memory_mib,
                        known,
                        reserved_mib,
                        generation,
                        active,
                        catalog_only,
                    )| FleetProvider {
                        owner: DAEMONS[d_idx].to_owned(),
                        row: make_provider_row(
                            instance,
                            kind,
                            scope,
                            health,
                            ProviderCapacity {
                                memory_mib,
                                known,
                                reserved_mib,
                                generation,
                            },
                            active,
                            catalog_only,
                        ),
                    },
                )
        }

        fn locality_strategy() -> impl Strategy<Value = Option<Locality>> {
            prop_oneof![
                Just(None),
                Just(Some(Locality::Local)),
                Just(Some(Locality::Fleet)),
                (0usize..DAEMONS.len()).prop_map(|i| {
                    Some(Locality::try_from(DAEMONS[i].to_owned()).expect("valid daemon locality"))
                }),
            ]
        }

        fn shuffle_with_seeds<T: Clone>(items: &[T], swaps: &[usize]) -> Vec<T> {
            let mut out = items.to_vec();
            if out.len() <= 1 {
                return out;
            }
            for (i, &seed) in swaps.iter().enumerate() {
                let a = i % out.len();
                let b = seed % out.len();
                out.swap(a, b);
            }
            out
        }

        fn canonical_candidate_multiset(rows: &[FleetProvider]) -> Vec<(String, String)> {
            let mut encoded: Vec<(String, String)> = rows
                .iter()
                .map(|fp| {
                    (
                        fp.owner.clone(),
                        serde_json::to_string(&fp.row).expect("serialize ProviderRow"),
                    )
                })
                .collect();
            encoded.sort();
            encoded
        }

        fn equivalence_groups(rows: &[FleetProvider]) -> BTreeMap<(String, String, String), u64> {
            let mut map = BTreeMap::new();
            for fp in rows {
                if let Some(scope) = account_scope(&fp.row) {
                    map.insert(
                        (
                            scope.to_owned(),
                            fp.row.kind.clone(),
                            fp.row.instance.clone(),
                        ),
                        fp.row.capacity.memory_mib,
                    );
                }
            }
            map
        }

        proptest! {
            #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

            #[test]
            fn permutation_invariance_of_fleet_dedup_and_scope_accounting(
                rows in prop::collection::vec(fleet_row_strategy(), 0..=24),
                swaps in prop::collection::vec(0usize..1024, 0..=48),
                me_idx in 0usize..DAEMONS.len(),
                locality in locality_strategy(),
                provider_filter in prop::collection::vec(
                    prop_oneof![
                        Just("boat".to_owned()),
                        Just("local".to_owned()),
                        Just("exe".to_owned()),
                        (0usize..DAEMONS.len()).prop_map(|i| format!("{}/boat", DAEMONS[i])),
                    ],
                    0..=3,
                ),
                owned_specs in prop::collection::vec(
                    (
                        0usize..DAEMONS.len(),
                        prop_oneof![Just("boat"), Just("boat-small"), Just("local")],
                        (0u64..=16).prop_map(|u| u * 1024),
                        prop::collection::vec("[a-z]{1,2}-[0-9]", 0..=3),
                    ),
                    0..=10,
                ),
                ledger_specs in prop::collection::vec(
                    (
                        0usize..DAEMONS.len(),
                        prop_oneof![Just("boat"), Just("boat-small"), Just("local")],
                        0u64..=8,
                        prop::collection::vec(
                            (prop_oneof![Just("op_1"), Just("op_2"), Just("op_3")], (1u64..=8).prop_map(|u| u * 512)),
                            0..=3,
                        ),
                    ),
                    0..=10,
                ),
            ) {
                let me = DAEMONS[me_idx];
                let shuffled = shuffle_with_seeds(&rows, &swaps);

                let mut owned = BTreeMap::new();
                for (d_idx, inst, mem, bare_ids) in owned_specs {
                    owned.insert(
                        (DAEMONS[d_idx].to_owned(), inst.to_owned()),
                        Owned {
                            memory_mib: mem,
                            machines: bare_ids.into_iter().map(|id| format!("{inst}/{id}")).collect(),
                            unsized_machines: Vec::new(),
                        },
                    );
                }

                let mut ledgers = BTreeMap::new();
                for (d_idx, inst, generation, res_list) in ledger_specs {
                    let placements: Vec<Reservation> = res_list
                        .into_iter()
                        .map(|(op, mib)| Reservation::new(op, mib))
                        .collect();
                    let reserved_mib = placements.iter().fold(0u64, |acc, r| acc.saturating_add(r.memory_mib));
                    ledgers.insert(
                        (DAEMONS[d_idx].to_owned(), inst.to_owned()),
                        Ledger {
                            instance: inst.to_owned(),
                            generation,
                            reserved_mib,
                            placements,
                            daily_spend_micro_usd: BTreeMap::new(),
                        },
                    );
                }

                let dedup_orig = deduplicate_fleet_rows(&rows, me, locality.as_ref(), &provider_filter);
                let dedup_shuf = deduplicate_fleet_rows(&shuffled, me, locality.as_ref(), &provider_filter);

                prop_assert_eq!(dedup_orig.len(), dedup_shuf.len());
                prop_assert_eq!(
                    equivalence_groups(&dedup_orig),
                    equivalence_groups(&dedup_shuf),
                    "equivalence grouping or winning capacities changed under row permutation"
                );
                prop_assert_eq!(
                    canonical_candidate_multiset(&dedup_orig),
                    canonical_candidate_multiset(&dedup_shuf),
                    "deduplicated candidate multiset changed under row permutation"
                );

                let scope_owned_orig = aggregate_scope_owned(&rows, &owned);
                let scope_owned_shuf = aggregate_scope_owned(&shuffled, &owned);
                prop_assert_eq!(scope_owned_orig, scope_owned_shuf);

                for entry in &dedup_orig {
                    let l_orig = effective_scope_ledger(entry, &rows, &ledgers);
                    let l_shuf = effective_scope_ledger(entry, &shuffled, &ledgers);
                    prop_assert_eq!(l_orig, l_shuf);
                }
            }

            #[test]
            fn single_pool_non_inflation_across_federated_daemons(
                k in 1usize..=DAEMONS.len(),
                caps in prop::collection::vec((1u64..=64).prop_map(|u| u * 1024), 1..=DAEMONS.len()),
                owned_mibs in prop::collection::vec((0u64..=16).prop_map(|u| u * 1024), 1..=DAEMONS.len()),
                reserved_mibs in prop::collection::vec((0u64..=8).prop_map(|u| u * 512), 1..=DAEMONS.len()),
                extra_profile_cap in prop::option::of((1u64..=64).prop_map(|u| u * 1024)),
                swaps in prop::collection::vec(0usize..1024, 0..=32),
            ) {
                let scope = "boat:shared-acct";
                let mut rows = Vec::new();
                let mut owned = BTreeMap::new();
                let mut ledgers = BTreeMap::new();
                let mut max_single_instance_cap = 0u64;
                let mut max_daemon_unenumerated_owned = 0u64;

                for i in 0..k {
                    let owner = DAEMONS[i];
                    let cap = caps[i % caps.len()];
                    max_single_instance_cap = max_single_instance_cap.max(cap);
                    rows.push(FleetProvider {
                        owner: owner.to_owned(),
                        row: make_provider_row(
                            "boat".to_owned(),
                            "boat".to_owned(),
                            Some(scope.to_owned()),
                            Health::Ok,
                            ProviderCapacity {
                                memory_mib: cap,
                                known: true,
                                reserved_mib: 0,
                                generation: i as u64,
                            },
                            true,
                            false,
                        ),
                    });

                    if let Some(p_cap) = extra_profile_cap {
                        max_single_instance_cap = max_single_instance_cap.max(p_cap);
                        rows.push(FleetProvider {
                            owner: owner.to_owned(),
                            row: make_provider_row(
                                "boat-warm".to_owned(),
                                "boat".to_owned(),
                                Some(scope.to_owned()),
                                Health::Ok,
                                ProviderCapacity {
                                    memory_mib: p_cap,
                                    known: true,
                                    reserved_mib: 0,
                                    generation: i as u64,
                                },
                                true,
                                false,
                            ),
                        });
                    }

                    let own_mib = owned_mibs[i % owned_mibs.len()];
                    max_daemon_unenumerated_owned = max_daemon_unenumerated_owned.max(own_mib);
                    owned.insert(
                        (owner.to_owned(), "boat".to_owned()),
                        Owned {
                            memory_mib: own_mib,
                            machines: Vec::new(),
                            unsized_machines: Vec::new(),
                        },
                    );

                    let res_mib = reserved_mibs[i % reserved_mibs.len()];
                    ledgers.insert(
                        (owner.to_owned(), "boat".to_owned()),
                        Ledger {
                            instance: "boat".into(),
                            generation: 1,
                            reserved_mib: res_mib,
                            placements: vec![Reservation::new(format!("op_{i}"), res_mib)],
                            daily_spend_micro_usd: BTreeMap::new(),
                        },
                    );
                }

                let rows = shuffle_with_seeds(&rows, &swaps);
                let deduped = deduplicate_fleet_rows(&rows, DAEMONS[0], None, &[]);

                let expected_profiles = if extra_profile_cap.is_some() { 2 } else { 1 };
                prop_assert_eq!(
                    deduped.len(),
                    expected_profiles,
                    "k={} daemons mirroring {} profile(s) must collapse to {} candidate(s)",
                    k,
                    expected_profiles,
                    expected_profiles
                );
                for cand in &deduped {
                    prop_assert!(
                        cand.row.capacity.memory_mib <= max_single_instance_cap,
                        "deduplicated capacity {} exceeded max single-instance capacity {}",
                        cand.row.capacity.memory_mib,
                        max_single_instance_cap
                    );
                }
                if extra_profile_cap.is_none() {
                    let sum_cap: u64 = deduped.iter().map(|c| c.row.capacity.memory_mib).sum();
                    prop_assert!(
                        sum_cap <= max_single_instance_cap,
                        "single shared profile summed capacity {sum_cap} > max single capacity {max_single_instance_cap}"
                    );
                }

                let agg_owned = aggregate_scope_owned(&rows, &owned);
                if let Some(scope_held) = agg_owned.get(scope) {
                    prop_assert_eq!(scope_held.memory_mib, max_daemon_unenumerated_owned);
                }

                let req = Requirements::read(json!({ "memory_mib": 1024 })).expect("req");
                let plan = compose_fleet(
                    req,
                    &rows,
                    DAEMONS[0],
                    &ledgers,
                    &owned,
                    Timestamp::UNIX_EPOCH,
                    1,
                )
                .expect("plan");
                prop_assert_eq!(plan.candidates.len(), expected_profiles);
                for cand in &plan.candidates {
                    prop_assert!(
                        cand.available_mib <= max_single_instance_cap,
                        "plan candidate available_mib {} exceeded max single-instance capacity {}",
                        cand.available_mib,
                        max_single_instance_cap
                    );
                }
            }

            #[test]
            fn local_free_isolation_across_distinct_daemon_owners(
                k in 1usize..=DAEMONS.len(),
                local_caps in prop::collection::vec((4u64..=64).prop_map(|u| u * 1024), 1..=DAEMONS.len()),
                local_reserved in prop::collection::vec((0u64..=6).prop_map(|u| u * 512), 1..=DAEMONS.len()),
                local_owned in prop::collection::vec((0u64..=6).prop_map(|u| u * 512), 1..=DAEMONS.len()),
                use_blank_scope in prop::collection::vec(any::<bool>(), 1..=DAEMONS.len()),
                include_shared_cloud in any::<bool>(),
                locality in locality_strategy(),
                swaps in prop::collection::vec(0usize..1024, 0..=32),
            ) {
                let mut rows = Vec::new();
                let mut owned = BTreeMap::new();
                let mut ledgers = BTreeMap::new();

                for i in 0..k {
                    let owner = DAEMONS[i];
                    let cap = local_caps[i % local_caps.len()];
                    let blank = use_blank_scope[i % use_blank_scope.len()];
                    let scope = if blank { Some("   ".to_owned()) } else { None };
                    rows.push(FleetProvider {
                        owner: owner.to_owned(),
                        row: make_provider_row(
                            "local".to_owned(),
                            "firecracker".to_owned(),
                            scope,
                            Health::Ok,
                            ProviderCapacity {
                                memory_mib: cap,
                                known: true,
                                reserved_mib: 0,
                                generation: 1,
                            },
                            true,
                            false,
                        ),
                    });

                    let own_mib = local_owned[i % local_owned.len()];
                    owned.insert(
                        (owner.to_owned(), "local".to_owned()),
                        Owned {
                            memory_mib: own_mib,
                            machines: vec![format!("local/vm-{i}")],
                            unsized_machines: Vec::new(),
                        },
                    );

                    let res_mib = local_reserved[i % local_reserved.len()];
                    ledgers.insert(
                        (owner.to_owned(), "local".to_owned()),
                        Ledger {
                            instance: "local".into(),
                            generation: (i + 1) as u64,
                            reserved_mib: res_mib,
                            placements: vec![Reservation::new(format!("op_local_{i}"), res_mib)],
                            daily_spend_micro_usd: BTreeMap::new(),
                        },
                    );

                    if include_shared_cloud {
                        rows.push(FleetProvider {
                            owner: owner.to_owned(),
                            row: make_provider_row(
                                "boat".to_owned(),
                                "boat".to_owned(),
                                Some("boat:shared".to_owned()),
                                Health::Ok,
                                ProviderCapacity {
                                    memory_mib: 16384,
                                    known: true,
                                    reserved_mib: 0,
                                    generation: 1,
                                },
                                true,
                                false,
                            ),
                        });
                    }
                }

                let rows = shuffle_with_seeds(&rows, &swaps);
                let deduped = deduplicate_fleet_rows(&rows, DAEMONS[0], locality.as_ref(), &[]);

                let local_owners: BTreeSet<String> = deduped
                    .iter()
                    .filter(|fp| fp.row.instance == "local")
                    .map(|fp| fp.owner.clone())
                    .collect();
                let expected_owners: BTreeSet<String> =
                    (0..k).map(|i| DAEMONS[i].to_owned()).collect();
                prop_assert_eq!(
                    local_owners,
                    expected_owners,
                    "distinct daemon owners with account_scope=None must never merge on instance='local'"
                );
                prop_assert_eq!(
                    deduped.iter().filter(|fp| fp.row.instance == "local").count(),
                    k
                );

                // Verify each daemon's local capacity/ledger/owned accounting stays isolated.
                let req = Requirements::read(json!({ "memory_mib": 1024, "locality": "fleet" }))
                    .expect("req");
                let plan = compose_fleet(
                    req,
                    &rows,
                    DAEMONS[0],
                    &ledgers,
                    &owned,
                    Timestamp::UNIX_EPOCH,
                    1,
                )
                .expect("plan");

                for i in 0..k {
                    let owner = DAEMONS[i];
                    let cap = local_caps[i % local_caps.len()];
                    let own_mib = local_owned[i % local_owned.len()];
                    let res_mib = local_reserved[i % local_reserved.len()];
                    let expected_avail = cap.saturating_sub(own_mib).saturating_sub(res_mib);

                    let cand = plan
                        .candidates
                        .iter()
                        .find(|c| c.owner == owner && c.instance == "local")
                        .expect("each daemon's local instance must remain in plan candidates");
                    prop_assert_eq!(
                        cand.available_mib,
                        expected_avail,
                        "daemon {} local available_mib was contaminated by peer local usage",
                        owner
                    );
                }
            }
        }
    }
}
