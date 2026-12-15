//! Dynamic claim folding, kernel writer stamping, resource-release cleanup, and secondary
//! indexing for Views declaring [`crate::DynamicFeed`] or `index` (edges.md, "The kernel change").

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_digest::Payload;

use crate::DynamicFeed;
use crate::cursor::Seq;
use crate::entry::ResultRecorded;
use crate::error::{Code, Refusal};
use crate::fold::{CoverageStatus, KeyedLatest, SourceRead};
use crate::kernel::{Artifacts, ViewDecl, Views};
use crate::operation::Operation;
use crate::packet::HeldRow;
use crate::reason;
use crate::registry::Registry;
use crate::state::TerminalKind;

/// The rows at `pointer` in a result's output: the array there, or the one object there.
pub(crate) fn rows_at(
    result: &ResultRecorded,
    pointer: &str,
    artifact: &Artifacts<'_>,
) -> Vec<Value> {
    rows_named(result, pointer, artifact).unwrap_or_default()
}

/// The rows at `pointer`, or `None` when the output holds nothing there: a whole update
/// without its rows must not read as a source that lists nothing.
pub(crate) fn rows_named(
    result: &ResultRecorded,
    pointer: &str,
    artifact: &Artifacts<'_>,
) -> Option<Vec<Value>> {
    let rows = |output: &Value| match output.pointer(pointer) {
        Some(Value::Array(rows)) => Some(rows.clone()),
        Some(row @ Value::Object(_)) => Some(vec![row.clone()]),
        _ => None,
    };
    rows(&Value::Object(result.output.clone())).or_else(|| {
        result
            .artifacts
            .iter()
            .rev()
            .find_map(|a| rows(&artifact(a.reference)?))
    })
}

/// Computes the authoritative writer object, deterministic stamp ID, and whether this Operation
/// writes as a principal (rather than an observer).
///
/// An observer's row still stamps its pinned `bundle` digest in `writer`, which
/// [`check_dynamic_writers`] enforces (`SW_CLAIM_WRITER_FORBIDDEN`), while its key/source
/// `stamp_id` is `observer:<capability>` so rebuilding or repinning a bundle updates its claims
/// in place rather than accumulating per-digest copies (finding F206).
fn authoritative_writer(feed: &DynamicFeed, record: &Operation) -> (Value, String, bool) {
    if feed.principal_capabilities.contains(&record.capability) {
        let principal = record.principal.to_string();
        let writer = json!({
            "kind": "principal",
            "principal": principal,
        });
        let stamp_id = format!("principal:{principal}");
        (writer, stamp_id, true)
    } else {
        let cap = record.capability.as_str();
        let stamp_id = format!("observer:{cap}");
        let writer = match record.pinned.bundle.as_ref().map(ToString::to_string) {
            Some(bundle) => json!({
                "kind": "observer",
                "capability": cap,
                "bundle": bundle,
            }),
            None => json!({
                "kind": "observer",
                "capability": cap,
            }),
        };
        (writer, stamp_id, false)
    }
}

/// Parses an observer source string `observer:<cap>[@<bundle>]|<subject>`.
fn parse_observer_source(source: &str) -> Option<(&str, Option<&str>, &str)> {
    let rest = source.strip_prefix("observer:")?;
    let (writer_part, subject) = rest.split_once('|')?;
    match writer_part.split_once('@') {
        Some((cap, bundle)) => Some((cap, Some(bundle), subject)),
        None => Some((writer_part, None, subject)),
    }
}

/// Checks a succeeded [`crate::pipeline::Conclusion`]'s output (whether from a receipt or a
/// checked/bundle answer) and turns it into a permanent `SW_CLAIM_WRITER_FORBIDDEN` failure
/// if any dynamic claim row names another writer than the Operation itself (edges.md, decision 14).
pub(crate) fn guard_conclusion(
    views: &Views,
    record: Option<&Operation>,
    conclusion: crate::pipeline::Conclusion,
) -> crate::pipeline::Conclusion {
    if conclusion.state != TerminalKind::Succeeded {
        return conclusion;
    }
    let output = conclusion
        .receipt
        .as_ref()
        .map(|(receipt, _)| &receipt.output)
        .or_else(|| conclusion.stated.as_ref().map(|checked| &checked.output));
    let Some(output) = output else {
        return conclusion;
    };
    match check_dynamic_writers(views, record, output) {
        Ok(()) => conclusion,
        Err(refusal) => {
            let mut failed = crate::pipeline::Conclusion::failed(
                TerminalKind::Failed,
                refusal.code,
                refusal.reason,
                refusal.message,
            );
            failed.receipt = conclusion.receipt;
            failed
        }
    }
}

/// Checks that no dynamic claim row in `output` names a writer other than the Operation's own
/// authoritative writer stamp. Both compiled families and bundles are refused if they attempt
/// to forge another writer's claim (edges.md, decision 14).
fn check_dynamic_writers(
    views: &Views,
    record: Option<&Operation>,
    output: &Map<String, Value>,
) -> Result<(), Refusal> {
    let Some(record) = record else {
        return Ok(());
    };
    let root = Value::Object(output.clone());
    for folded in views.values() {
        let Some(feed) = &folded.decl.dynamic else {
            continue;
        };
        let Some(Value::Array(rows)) = root.pointer(&feed.rows) else {
            continue;
        };
        let (expected, _, _) = authoritative_writer(feed, record);
        for row in rows {
            if let Some(claimed) = row.get("writer")
                && !claimed.is_null()
                && *claimed != expected
            {
                return Err(Refusal::new(
                    Code::Failed,
                    reason::SW_CLAIM_WRITER_FORBIDDEN,
                    format!(
                        "{} attempted to write a claim as {claimed}, not its own writer {expected}",
                        record.capability
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Canonical object key matching `sw_claims::object_key`.
fn canonical_object_key(object: &Value) -> Option<String> {
    let kind = object.get("kind").and_then(Value::as_str)?;
    match kind {
        "subject" => {
            let subject = object.get("subject").and_then(Value::as_str)?;
            Some(format!("subject:{subject}"))
        }
        "reference" => {
            let source = object.get("source").and_then(Value::as_str)?;
            let id = object.get("id").and_then(Value::as_str)?;
            Some(format!("reference:{source}:{id}"))
        }
        "value" => {
            let value = object.get("value")?;
            let canonical = sw_digest::canonicalize(&value.to_string()).ok()?;
            Some(format!("value:{canonical}"))
        }
        _ => None,
    }
}

/// Computes `(subject, obj_key, key)` for a claim row object under `stamp_id`.
fn compute_row_key(row: &Map<String, Value>, stamp_id: &str) -> Option<(String, String, String)> {
    let subject = row.get("subject")?.as_str()?.to_owned();
    let claim_type = row.get("type")?.as_str()?.to_owned();
    let cardinality = row
        .get("cardinality")
        .and_then(Value::as_str)
        .unwrap_or("many");
    let obj_key = canonical_object_key(row.get("object")?)?;
    let payload = if cardinality == "one" {
        json!({
            "cardinality": "one",
            "subject": subject,
            "type": claim_type,
            "writer": stamp_id,
        })
    } else {
        json!({
            "cardinality": "many",
            "subject": subject,
            "type": claim_type,
            "object": obj_key,
            "writer": stamp_id,
        })
    };
    let key = sw_digest::digest::<Payload>(&payload.to_string())
        .ok()?
        .to_string();
    Some((subject, obj_key, key))
}

/// Stamps authoritative `writer`, `resource`, `object_key`, `observed_at`, and canonical `key`
/// onto one claim row object. Returns `(subject, key)` when valid.
fn stamp_row(
    row: &mut Map<String, Value>,
    writer: &Value,
    stamp_id: &str,
    at: Timestamp,
) -> Option<(String, String)> {
    // Reject mismatched writer defensively on replay/replication too.
    if let Some(claimed) = row.get("writer")
        && !claimed.is_null()
        && claimed != writer
    {
        return None;
    }
    let (subject, obj_key, key) = compute_row_key(row, stamp_id)?;
    let resource = row
        .get("resource")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| subject.split('/').next().unwrap_or(&subject).to_owned());
    row.insert("key".into(), json!(key));
    row.insert("resource".into(), json!(resource));
    row.insert("object_key".into(), json!(obj_key));
    row.insert("writer".into(), writer.clone());
    row.entry("observed_at".to_owned())
        .or_insert_with(|| json!(at));
    Some((subject, key))
}

/// Extracts candidate resource identifiers released by a succeeded `releases: true` capability.
fn released_resources(
    registry: &Registry,
    record: &Operation,
    result: &ResultRecorded,
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let Some(decl) = registry.get(&record.capability) else {
        return targets;
    };
    if !decl.releases {
        return targets;
    }
    if let Some(pointer) = decl.resource.as_ref().and_then(|r| r.pointer())
        && let Some(val) = record.arguments.pointer(pointer).and_then(Value::as_str)
        && !val.is_empty()
    {
        targets.insert(val.to_owned());
        if let Some((_, bare)) = val.rsplit_once('/') {
            targets.insert(bare.to_owned());
        }
    }
    for key in ["resource", "machine", "id"] {
        if let Some(val) = result.output.get(key).and_then(Value::as_str)
            && !val.is_empty()
        {
            targets.insert(val.to_owned());
        }
        if let Some(val) = result
            .output
            .get(key)
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            && !val.is_empty()
        {
            targets.insert(val.to_owned());
        }
    }
    targets
}

fn resource_matches(row: &Value, released: &BTreeSet<String>) -> bool {
    let Some(res) = row.get("resource").and_then(Value::as_str) else {
        return false;
    };
    if released.contains(res) {
        return true;
    }
    // Also match `res_<kind>_<name>` or `<instance>/<name>` against bare machine name or vice versa.
    for target in released {
        if let Some(suffix) = res.strip_prefix("res_")
            && suffix.ends_with(&format!("_{target}"))
        {
            return true;
        }
        if res.ends_with(&format!("/{target}")) {
            return true;
        }
    }
    false
}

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
fn retire_dropped_observer_subtrees(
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

/// Folds a result into a View declaring `DynamicFeed`.
#[expect(
    clippy::too_many_arguments,
    reason = "matches fold_views context cleanly without a one-off wrapper struct"
)]
pub(crate) fn fold_dynamic(
    decl: &ViewDecl,
    feed: &DynamicFeed,
    latest: &mut KeyedLatest<String, Value>,
    registry: &Registry,
    record: &Operation,
    result: &ResultRecorded,
    (at, seq, began): (Timestamp, Seq, Option<Seq>),
    artifact: &Artifacts<'_>,
) {
    if result.state != TerminalKind::Succeeded {
        return;
    }
    let mut mutated = false;

    // 1. If this succeeded Operation released a resource (e.g. machine.delete.v1), end all live
    // claims owned by that resource.
    let released = released_resources(registry, record, result);
    if !released.is_empty() {
        let ended = latest.update_where(
            |_, row| {
                row.current.get("ended_at").is_none_or(Value::is_null)
                    && resource_matches(&row.current, &released)
            },
            |val| {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("ended_at".into(), json!(at));
                }
            },
            at,
            seq,
        );
        if ended > 0 {
            mutated = true;
        }
    }

    // 2. Fold any claim rows emitted at `feed.rows` (and empty observed sets at `feed.subjects`).
    let raw_rows = rows_named(result, &feed.rows, artifact);
    let observed_subjects = feed.subjects.as_deref().and_then(|ptr| {
        let vals = rows_named(result, ptr, artifact)?;
        Some(
            vals.into_iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect::<Vec<_>>(),
        )
    });

    if raw_rows.is_none() && observed_subjects.is_none() {
        if mutated {
            rebuild_view_index(decl, latest);
        }
        return;
    }

    let (writer, stamp_id, is_principal) = authoritative_writer(feed, record);
    let mut by_subject: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
    if !is_principal && let Some(subjects) = observed_subjects {
        for subject in subjects {
            by_subject.entry(subject).or_default();
        }
    }
    if let Some(rows) = raw_rows {
        for mut row in rows {
            let Some(obj) = row.as_object_mut() else {
                continue;
            };
            let Some((subject, key)) = stamp_row(obj, &writer, &stamp_id, at) else {
                continue;
            };
            by_subject.entry(subject).or_default().push((key, row));
        }
    }

    if !is_principal {
        mutated |=
            retire_dropped_observer_subtrees(latest, record.capability.as_str(), &by_subject);
    }

    mutated |= !by_subject.is_empty();
    let reads = by_subject
        .iter_mut()
        .map(|(subject, keyed_rows)| SourceRead {
            source: format!("{stamp_id}|{subject}"),
            observed_at: at,
            received_at: at,
            status: CoverageStatus::Checked,
            complete: !is_principal,
            rows: std::mem::take(keyed_rows),
            detail: None,
            evidence: None,
        });
    if is_principal {
        for read in reads {
            latest.update(read, seq);
        }
    } else {
        latest.replace_batch(reads.collect(), seq, began);
    }

    // When an unscoped RepeatableRead observer (recurring schedule, extension bundle, or
    // fleet-wide read) runs under a new pinned bundle digest, retire any remaining claims it
    // wrote under superseded `@sha256:old` digests on subjects it no longer emits (F206).
    if !is_principal
        && record.effect == crate::state::EffectClass::RepeatableRead
        && let Some(current_bundle) = record.pinned.bundle.as_ref().map(ToString::to_string)
        && (record.schedule.is_some()
            || registry.get(&record.capability).is_none()
            || record.arguments.as_object().is_some_and(|m| {
                !m.contains_key("machine")
                    && !m.contains_key("subject")
                    && !m.contains_key("resource")
            }))
    {
        let cap = record.capability.as_str();
        let retired = latest.retire_where(
            |_, row| {
                parse_observer_source(&row.source).is_some_and(|(c, bundle, _)| {
                    c == cap
                        && (bundle.is_some_and(|b| b != current_bundle)
                            || row
                                .current
                                .pointer("/writer/bundle")
                                .and_then(Value::as_str)
                                .is_some_and(|b| b != current_bundle))
                })
            },
            |src| {
                parse_observer_source(src)
                    .is_some_and(|(c, _, sub)| c == cap && !by_subject.contains_key(sub))
            },
        );
        if retired > 0 {
            mutated = true;
        }
    }

    if mutated {
        rebuild_view_index(decl, latest);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Spec;

    #[test]
    fn dropped_links_retire_only_the_matching_observer_subtree() {
        let mut latest = KeyedLatest::new(Spec {
            replace: true,
            stale: None,
            unavailable: None,
        });
        let link = |child: &str| json!({"object": {"kind": "subject", "subject": child}});
        let mut ended = link("r/ended");
        ended["ended_at"] = json!("done");
        let parent = vec![
            ("drop".into(), link("r/ł")),
            ("keep".into(), link("r/keep")),
            ("ended".into(), ended),
        ];
        let removed = [
            "observer:poll|r/ł",
            "observer:poll@old|r/ł/deeper/leaf",
            "observer:poll|r/ł/observed/leaf",
            "observer:poll@old|r/empty",
            "observer:poll@old|r",
        ];
        let kept = [
            "observer:poll|r/ł2",
            "observer:poll|r/ł/observed",
            "observer:other|r/ł",
            "principal:user|r/ł",
            "observer:poll|r/keep",
            "observer:poll|r/ended",
        ];
        for source in removed.into_iter().chain(kept).chain(["observer:poll|r"]) {
            latest.apply(SourceRead {
                source: source.to_owned(),
                observed_at: Timestamp::UNIX_EPOCH,
                received_at: Timestamp::UNIX_EPOCH,
                status: CoverageStatus::Checked,
                complete: true,
                rows: if source == "observer:poll|r" {
                    parent.clone()
                } else if source == "observer:poll@old|r/empty" {
                    vec![]
                } else {
                    vec![(source.to_owned(), json!({}))]
                },
                detail: None,
                evidence: None,
            });
        }
        let unchanged = latest.clone();
        assert!(!retire_dropped_observer_subtrees(
            &mut latest,
            "poll",
            &BTreeMap::new()
        ));
        assert_eq!(latest, unchanged);
        let observed = BTreeMap::from([
            ("r".to_owned(), vec![("keep".to_owned(), link("r/keep"))]),
            ("r/ł/observed".to_owned(), vec![]),
            ("r/empty".to_owned(), vec![]),
        ]);
        assert!(retire_dropped_observer_subtrees(
            &mut latest,
            "poll",
            &observed
        ));
        let coverage = latest.coverage(Timestamp::UNIX_EPOCH);
        for source in removed.into_iter().chain(kept) {
            let expected = kept.contains(&source);
            assert_eq!(
                latest.get(&source.to_owned()).is_some(),
                expected,
                "{source}"
            );
            assert_eq!(
                coverage.iter().any(|c| c.source == source),
                expected,
                "{source}"
            );
        }
    }
}
