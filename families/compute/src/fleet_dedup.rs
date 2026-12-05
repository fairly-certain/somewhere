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
    rank: (u8, u8),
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

fn dedup_rank(fp: &FleetProvider, preferred_owner: &str, strict_owner: bool) -> (u8, u8) {
    let owner_rank = u8::from(fp.owner != preferred_owner);
    let h = health_rank(fp.row.health);
    if strict_owner {
        (owner_rank, h)
    } else {
        (h, owner_rank)
    }
}

/// Deduplicates federated provider rows that mirror the same remote cloud instance profile
/// across different daemons: when rows share a non-empty `economics.account_scope` as well as
/// `(kind, instance)`, keeps one representative (preferring `me` when healthy, or the pinned
/// owner when `locality` asks for a specific daemon) so shared cloud capacity is never
/// double-counted across peers.
///
/// Distinct named profiles on the same daemon (for example `boat-small` and `boat-large`) have
/// distinct `instance` names and are never collapsed.
pub fn deduplicate_fleet_rows(
    rows: &[FleetProvider],
    me: &str,
    locality: Option<&Locality>,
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
        let rank = dedup_rank(fp, &preferred_owner, strict_owner);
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

/// Aggregates owned memory across all `(owner, instance)` rows sharing each non-empty
/// `account_scope`, deduplicating identical machine names.
pub(crate) fn aggregate_scope_owned(
    rows: &[FleetProvider],
    owned: &BTreeMap<(String, String), Owned>,
) -> BTreeMap<String, Owned> {
    let mut keys_by_scope: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for fp in rows {
        let Some(scope) = account_scope(&fp.row) else {
            continue;
        };
        let key = (fp.owner.clone(), fp.row.instance.clone());
        let list = keys_by_scope.entry(scope.to_owned()).or_default();
        if !list.contains(&key) {
            list.push(key);
        }
    }

    let mut out = BTreeMap::new();
    for (scope, keys) in keys_by_scope {
        let mut agg = Owned::default();
        let mut seen_machines: BTreeSet<String> = BTreeSet::new();
        let mut seen_unsized: BTreeSet<String> = BTreeSet::new();
        for key in keys {
            let Some(entry) = owned.get(&key) else {
                continue;
            };
            let already_accounted = !entry.machines.is_empty()
                && entry.machines.iter().all(|m| seen_machines.contains(m));
            if !already_accounted {
                agg.memory_mib = agg.memory_mib.saturating_add(entry.memory_mib);
            }
            for m in &entry.machines {
                if seen_machines.insert(m.clone()) {
                    agg.machines.push(m.clone());
                }
            }
            for m in &entry.unsized_machines {
                if seen_unsized.insert(m.clone()) {
                    agg.unsized_machines.push(m.clone());
                }
            }
        }
        out.insert(scope, agg);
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
