//! Legacy observer stamp migration, dropped subtree retirement, deterministic expiry
//! pruning, and secondary index maintenance for dynamic claim Views.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::{Value, json};

use super::{OBSERVER_CLAIM_RETENTION, compute_row_key, parse_observer_source};
use crate::fold::KeyedLatest;
use crate::kernel::ViewDecl;
use crate::packet::HeldRow;

/// Normalizes legacy `observer:<cap>@<digest>|<subject>` sources and keys in a restored
/// `DynamicFeed` snapshot to canonical `observer:<cap>|<subject>`, deduplicating superseded
/// per-digest sets (finding F206).
pub(crate) fn migrate_legacy_observer_stamps(
    decl: &ViewDecl,
    latest: &mut KeyedLatest<String, Value>,
) {
    if decl.dynamic.is_none() {
        return;
    }
    latest.normalize_sources(
        |src| {
            let (cap, bundle, subject) = parse_observer_source(src)?;
            bundle.map(|_| format!("observer:{cap}|{subject}"))
        },
        |_old_key, val, canon_source| {
            let (cap, _, _) = parse_observer_source(canon_source)?;
            let stamp_id = format!("observer:{cap}");
            let obj = val.as_object_mut()?;
            let (_, _, key) = compute_row_key(obj, &stamp_id)?;
            obj.insert("key".into(), json!(key));
            Some(key)
        },
    );
}

/// Extracts `child` from `row["object"]` when it targets a sub-subject below `parent` (`"{parent}/..."`).
fn child_subject_of<'a>(parent: &str, row: &'a Value) -> Option<&'a str> {
    if row.pointer("/object/kind").and_then(Value::as_str) != Some("subject") {
        return None;
    }
    let target = row.pointer("/object/subject")?.as_str()?;
    target
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('/'))
        .then_some(target)
}

/// Retires legacy per-digest observer sources on observed subjects and any observer sub-subjects
/// whose parent subject dropped its link in this complete read (never touching principal claims).
pub(super) fn retire_dropped_observer_subtrees(
    latest: &mut KeyedLatest<String, Value>,
    cap: &str,
    by_subject: &BTreeMap<String, Vec<(String, Value)>>,
) -> bool {
    if by_subject.is_empty() {
        return false;
    }
    // Build parent-to-child links once. Each old claim has exactly one source
    // subject, so scanning the entire fold for each new subject is redundant.
    let kept: BTreeSet<(&str, &str)> = by_subject
        .iter()
        .flat_map(|(subject, rows)| {
            rows.iter().filter_map(move |(_, row)| {
                child_subject_of(subject, row).map(|child| (subject.as_str(), child))
            })
        })
        .collect();
    let mut dropped_children = BTreeSet::new();
    for (_, existing) in latest.values() {
        let Some((writer, _, subject)) = parse_observer_source(&existing.source) else {
            continue;
        };
        if writer != cap
            || !by_subject.contains_key(subject)
            || existing
                .current
                .get("ended_at")
                .is_some_and(|v| !v.is_null())
        {
            continue;
        }
        if let Some(child) = child_subject_of(subject, &existing.current)
            && !kept.contains(&(subject, child))
            && !by_subject.contains_key(child)
        {
            dropped_children.insert(child.to_owned());
        }
    }
    let in_dropped_subtree = |sub: &str| {
        !dropped_children.is_empty()
            && !by_subject.contains_key(sub)
            && (dropped_children.contains(sub)
                || sub
                    .match_indices('/')
                    .any(|(i, _)| dropped_children.contains(&sub[..i])))
    };
    latest.retire_where(
        |_, row| {
            parse_observer_source(&row.source).is_some_and(|(c, bundle, sub)| {
                c == cap
                    && ((bundle.is_some() && by_subject.contains_key(sub))
                        || in_dropped_subtree(sub))
            })
        },
        |src| {
            parse_observer_source(src).is_some_and(|(c, bundle, sub)| {
                c == cap
                    && ((bundle.is_some() && by_subject.contains_key(sub))
                        || in_dropped_subtree(sub))
            })
        },
    ) > 0
}

/// Rebuilds `latest`'s secondary index from `decl.index` when declared.
pub(crate) fn rebuild_view_index(decl: &ViewDecl, latest: &mut KeyedLatest<String, Value>) {
    let Some(pointer) = decl.index.as_deref() else {
        return;
    };
    latest.rebuild_index(|val| {
        if val.get("ended_at").is_some_and(|v| !v.is_null()) {
            return None;
        }
        val.pointer(pointer)
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
}

fn parse_timestamp(val: Option<&Value>) -> Option<Timestamp> {
    val?.as_str()?.parse::<Timestamp>().ok()
}

fn is_expired_dynamic_claim(source: &str, current: &Value, cutoff: Timestamp) -> bool {
    if let Some(ended) = current.get("ended_at").filter(|v| !v.is_null()) {
        return parse_timestamp(Some(ended)).is_some_and(|t| t < cutoff);
    }
    parse_observer_source(source).is_some()
        && parse_timestamp(current.get("stale_at")).is_some_and(|t| t < cutoff)
}

/// Retires expired observer claims (> [`OBSERVER_CLAIM_RETENTION`] past `stale_at`), old ended
/// claims (> [`OBSERVER_CLAIM_RETENTION`] past `ended_at`), expired resource write fences, and
/// orphaned `sources` entries backing those retired rows, and drops duplicate `previous` trees
/// on remaining observer rows. Expired observer parent links (without `ended_at`) are
/// preserved while any descendant under their linked child subject remains live.
/// Never retires `principal:*` claims without an expired `ended_at`.
/// Returns `(removed_rows_sources_and_fences, cleared_previous_rows)`.
pub(super) type SubjectRows = BTreeMap<String, Vec<(String, Value)>>;

pub(super) fn prune_expired_dynamic_claims_no_reindex(
    decl: &ViewDecl,
    latest: &mut KeyedLatest<String, Value>,
    now: Timestamp,
    incoming_live: Option<(&str, &SubjectRows)>,
) -> (usize, usize) {
    if decl.dynamic.is_none() {
        return (0, 0);
    }
    let Ok(cutoff) = now.checked_sub(OBSERVER_CLAIM_RETENTION) else {
        return (0, 0);
    };
    let mut live_descendant_prefixes: BTreeSet<(String, String)> = BTreeSet::new();
    let record_live_prefixes =
        |prefixes: &mut BTreeSet<(String, String)>, cap: &str, subject: &str| {
            prefixes.insert((cap.to_owned(), subject.to_owned()));
            for (i, _) in subject.match_indices('/') {
                prefixes.insert((cap.to_owned(), subject[..i].to_owned()));
            }
        };
    for (_, row) in latest.values() {
        if row.current.get("ended_at").is_some_and(|v| !v.is_null()) {
            continue;
        }
        let Some((cap, _, subject)) = parse_observer_source(&row.source) else {
            continue;
        };
        if is_expired_dynamic_claim(&row.source, &row.current, cutoff) {
            continue;
        }
        record_live_prefixes(&mut live_descendant_prefixes, cap, subject);
    }
    if let Some((cap, by_subject)) = incoming_live {
        for (subject, rows) in by_subject {
            let source = format!("observer:{cap}|{subject}");
            let has_live_incoming = rows.iter().any(|(_, val)| {
                val.get("ended_at").is_none_or(Value::is_null)
                    && !is_expired_dynamic_claim(&source, val, cutoff)
            });
            if has_live_incoming {
                record_live_prefixes(&mut live_descendant_prefixes, cap, subject);
            }
        }
    }
    let is_protected = |row: &crate::fold::Latest<Value>| {
        row.current.get("ended_at").is_none_or(Value::is_null)
            && parse_observer_source(&row.source).is_some_and(|(cap, _, subject)| {
                child_subject_of(subject, &row.current).is_some_and(|child| {
                    live_descendant_prefixes.contains(&(cap.to_owned(), child.to_owned()))
                })
            })
    };
    let mut prunable_keys: BTreeSet<String> = BTreeSet::new();
    let mut retired_sources: BTreeSet<String> = BTreeSet::new();
    for (key, row) in latest.values() {
        if is_expired_dynamic_claim(&row.source, &row.current, cutoff) && !is_protected(row) {
            prunable_keys.insert(key.clone());
            retired_sources.insert(row.source.clone());
        }
    }
    let mut removed = if prunable_keys.is_empty() {
        0
    } else {
        latest.retire_where(
            |key, _| prunable_keys.contains(key),
            |src| retired_sources.contains(src),
        )
    };
    removed += latest.prune_resource_fences(cutoff);
    let cleared_prev =
        latest.clear_previous_where(|_, row| parse_observer_source(&row.source).is_some());
    (removed, cleared_prev)
}

/// Prunes expired observer claims, old ended claims, orphaned sources, and observer `previous`
/// snapshots, rebuilding the View's secondary index when rows were retired.
pub(crate) fn prune_expired_dynamic_claims(
    decl: &ViewDecl,
    latest: &mut KeyedLatest<String, Value>,
    now: Timestamp,
) -> usize {
    let (removed, cleared_prev) = prune_expired_dynamic_claims_no_reindex(decl, latest, now, None);
    if removed > 0 {
        rebuild_view_index(decl, latest);
    }
    removed + cleared_prev
}

/// Builds the packet's `HeldView::by_index` map from the View's maintained secondary index.
pub(crate) fn held_index(
    decl: &ViewDecl,
    latest: &KeyedLatest<String, Value>,
    rows: &[HeldRow<'_>],
) -> BTreeMap<String, Vec<usize>> {
    let Some(pointer) = decl.index.as_deref() else {
        return BTreeMap::new();
    };
    let mut out: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    if !latest.index_all().is_empty() {
        let positions: BTreeMap<&str, usize> = rows
            .iter()
            .enumerate()
            .map(|(i, row)| (row.key, i))
            .collect();
        for (val, keys) in latest.index_all() {
            let mut idx = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(&pos) = positions.get(key.as_str()) {
                    idx.push(pos);
                }
            }
            if !idx.is_empty() {
                idx.sort_unstable();
                out.insert(val.clone(), idx);
            }
        }
        return out;
    }
    // Fallback if restored from a snapshot before rebuild_view_index ran.
    for (i, row) in rows.iter().enumerate() {
        if row
            .latest
            .current
            .get("ended_at")
            .is_some_and(|v| !v.is_null())
        {
            continue;
        }
        if let Some(val) = row.latest.current.pointer(pointer).and_then(Value::as_str) {
            out.entry(val.to_owned()).or_default().push(i);
        }
    }
    out
}
