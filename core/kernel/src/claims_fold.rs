//! Dynamic claim folding, kernel writer stamping, resource-release cleanup, and secondary
//! indexing for Views declaring [`crate::DynamicFeed`] or `index` (edges.md, "The kernel change").

use std::collections::{BTreeMap, BTreeSet};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_digest::Payload;

/// How long expired observer claims and ended claims remain folded before deterministic pruning.
pub(crate) const OBSERVER_CLAIM_RETENTION: SignedDuration = SignedDuration::from_hours(24);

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

fn resource_matches_target(res: &str, target: &str) -> bool {
    if res == target {
        return true;
    }
    // Also match `res_<kind>_<name>` or `<instance>/<name>` against bare machine name or vice versa.
    if let Some(suffix) = res.strip_prefix("res_")
        && suffix.ends_with(&format!("_{target}"))
    {
        return true;
    }
    res.ends_with(&format!("/{target}"))
}

fn resource_matches(row: &Value, released: &BTreeSet<String>) -> bool {
    let Some(res) = row.get("resource").and_then(Value::as_str) else {
        return false;
    };
    if released.contains(res) {
        return true;
    }
    released
        .iter()
        .any(|target| resource_matches_target(res, target))
}

fn is_resource_fenced(
    row: &Value,
    latest: &KeyedLatest<String, Value>,
    began: Seq,
    at: Timestamp,
) -> bool {
    let Some(res) = row.get("resource").and_then(Value::as_str) else {
        return false;
    };
    let cutoff = at.checked_sub(OBSERVER_CLAIM_RETENTION).ok();
    latest
        .resource_fences()
        .iter()
        .any(|(target, &(released_at, release_seq))| {
            cutoff.is_none_or(|c| released_at >= c)
                && release_seq > began
                && resource_matches_target(res, target)
        })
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
type SubjectRows = BTreeMap<String, Vec<(String, Value)>>;

fn prune_expired_dynamic_claims_no_reindex(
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

/// Folds a result into a View declaring `DynamicFeed`. Returns `true` when the fold changed.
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
) -> bool {
    if result.state != TerminalKind::Succeeded {
        return false;
    }
    let mut mutated = false;

    // 1. If this succeeded Operation released a resource (e.g. machine.delete.v1), prune
    // already-expired claims first (so live, reopened, and raw-log-refolded authorities agree
    // on which rows are still live), record resource-level write fences so overlapping older
    // reads cannot resurrect pruned claims, and end any still-live matching claims.
    let mut pre_cleared_prev = 0usize;
    let released = released_resources(registry, record, result);
    if !released.is_empty() {
        let (removed, cleared) = prune_expired_dynamic_claims_no_reindex(decl, latest, at, None);
        if removed > 0 {
            mutated = true;
        }
        pre_cleared_prev += cleared;
        if latest.record_resource_fences(released.iter().cloned(), at, seq) {
            mutated = true;
        }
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
            // Clear `previous` trees created by `update_where` on observer rows so release-only
            // results match reopened and raw-log-refolded folds identically.
            pre_cleared_prev +=
                latest.clear_previous_where(|_, row| parse_observer_source(&row.source).is_some());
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
        return mutated || pre_cleared_prev > 0;
    }

    let (writer, stamp_id, is_principal) = authoritative_writer(feed, record);
    let mut by_subject: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
    if !is_principal && let Some(subjects) = observed_subjects {
        for subject in subjects {
            by_subject.entry(subject).or_default();
        }
    }
    let mut fenced_subjects: BTreeSet<String> = BTreeSet::new();
    if let Some(rows) = raw_rows {
        for mut row in rows {
            let Some(obj) = row.as_object_mut() else {
                continue;
            };
            let Some((subject, key)) = stamp_row(obj, &writer, &stamp_id, at) else {
                continue;
            };
            if !is_principal
                && let Some(began_seq) = began
                && !latest.written_after(&key, began_seq)
                && is_resource_fenced(&row, latest, began_seq, at)
            {
                fenced_subjects.insert(subject);
                continue;
            }
            by_subject.entry(subject).or_default().push((key, row));
        }
    }
    // If every emitted row for a subject was filtered out by a delete fence, drop any empty
    // placeholder seeded from `feed.subjects` so a stale fenced read cannot become a complete
    // empty replacement and wipe unrelated claims on that subject.
    for subject in fenced_subjects {
        if by_subject.get(&subject).is_some_and(Vec::is_empty) {
            by_subject.remove(&subject);
        }
    }

    // Reconcile dropped observer subtrees BEFORE expiry pruning so an expired parent link
    // retained to guard live descendants can retire those descendants first, and only then
    // become eligible for pruning before inserting `by_subject`.
    if !is_principal {
        mutated |=
            retire_dropped_observer_subtrees(latest, record.capability.as_str(), &by_subject);
    }

    // Prune expired claims BEFORE inserting/updating the new `by_subject` rows so refreshing a
    // key that expired >24h ago resets to `runs = 1, changes = 0` identically in live,
    // reopened, and raw-log-refolded authorities. Newly stamped `ended_at = at` rows from step 1
    // keep their write-fence because `ended_at` takes precedence over `stale_at`, and incoming
    // live observer subjects keep their ancestor parent links protected across subtree updates.
    let incoming_live = (!is_principal).then_some((record.capability.as_str(), &by_subject));
    let (pre_removed, cleared_before_insert) =
        prune_expired_dynamic_claims_no_reindex(decl, latest, at, incoming_live);
    if pre_removed > 0 {
        mutated = true;
    }
    pre_cleared_prev += cleared_before_insert;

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

    // Clear `previous` trees created by updates in this fold on observer rows so live fold,
    // reopen pruning, and raw-log refold remain identical.
    let post_cleared_prev =
        latest.clear_previous_where(|_, row| parse_observer_source(&row.source).is_some());

    if mutated {
        rebuild_view_index(decl, latest);
    }
    mutated || pre_cleared_prev > 0 || post_cleared_prev > 0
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

    fn dynamic_decl() -> ViewDecl {
        ViewDecl {
            fold: crate::FoldSpec {
                view: "claims".into(),
                key: "/key".into(),
                replace: true,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            capability: crate::CapabilityName::new("claims.assert.v1").unwrap(),
            rows: "/claims".into(),
            source: None,
            updates: Vec::new(),
            completeness: None,
            resources: None,
            dynamic: Some(DynamicFeed {
                rows: "/claims".into(),
                subjects: Some("/subjects".into()),
                principal_capabilities: vec![
                    crate::CapabilityName::new("claims.assert.v1").unwrap(),
                ],
            }),
            index: Some("/object_key".into()),
            partition: sw_kernel_types::ViewPartition::Context,
        }
    }

    #[test]
    fn prune_expired_dynamic_claims_respects_retention_and_preserves_principals() {
        let decl = dynamic_decl();
        let mut latest = KeyedLatest::new(decl.fold.spec());
        let now: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let fresh_stale = now - SignedDuration::from_hours(23);
        let expired_stale = now - SignedDuration::from_hours(25);
        let fresh_ended = now - SignedDuration::from_hours(12);
        let expired_ended = now - SignedDuration::from_hours(48);

        let put = |latest: &mut KeyedLatest<String, Value>, source: &str, key: &str, val: Value| {
            latest.apply(SourceRead {
                source: source.to_owned(),
                observed_at: expired_ended,
                received_at: expired_ended,
                status: CoverageStatus::Checked,
                complete: true,
                rows: vec![(key.to_owned(), val)],
                detail: None,
                evidence: None,
            });
        };

        // 1. Fresh observer claim (< 24h past stale_at) stays intact.
        put(
            &mut latest,
            "observer:git.observe.v1|m1",
            "obs_fresh",
            json!({"object_key": "value:fresh", "stale_at": fresh_stale}),
        );
        // 2. Observer claim > 24h past stale_at retires along with its orphaned source.
        put(
            &mut latest,
            "observer:git.observe.v1|m_old",
            "obs_expired",
            json!({"object_key": "value:old", "stale_at": expired_stale}),
        );
        // 3. Observer claim updated twice so `previous` is populated; pruning clears `previous`.
        put(
            &mut latest,
            "observer:git.observe.v1|m_mut",
            "obs_mut",
            json!({"object_key": "value:v1", "stale_at": fresh_stale}),
        );
        put(
            &mut latest,
            "observer:git.observe.v1|m_mut",
            "obs_mut",
            json!({"object_key": "value:v2", "stale_at": fresh_stale}),
        );
        // 4. Ended claims: fresh stays, expired retires.
        put(
            &mut latest,
            "principal:alice@mac|m_end_fresh",
            "end_fresh",
            json!({"object_key": "value:ef", "ended_at": fresh_ended}),
        );
        put(
            &mut latest,
            "principal:alice@mac|m_end_old",
            "end_old",
            json!({"object_key": "value:eo", "ended_at": expired_ended}),
        );
        // 5. Principal claim without ended_at NEVER retires even if stale_at is ancient.
        put(
            &mut latest,
            "principal:alice@mac|m_keep",
            "prin_v1",
            json!({"object_key": "value:p1", "stale_at": expired_stale}),
        );
        put(
            &mut latest,
            "principal:alice@mac|m_keep",
            "prin_v1",
            json!({"object_key": "value:p2", "stale_at": expired_stale}),
        );
        // 6. Deliberately empty observed source stays intact.
        latest.apply(SourceRead {
            source: "observer:git.observe.v1|m_empty".to_owned(),
            observed_at: now,
            received_at: now,
            status: CoverageStatus::Checked,
            complete: true,
            rows: vec![],
            detail: None,
            evidence: None,
        });

        let pruned = prune_expired_dynamic_claims(&decl, &mut latest, now);
        assert!(pruned > 0);
        assert!(latest.get(&"obs_fresh".to_owned()).is_some());
        assert!(latest.get(&"obs_expired".to_owned()).is_none());
        assert!(latest.get(&"end_fresh".to_owned()).is_some());
        assert!(latest.get(&"end_old".to_owned()).is_none());
        assert!(latest.get(&"prin_v1".to_owned()).is_some());

        // Observer `previous` cleared; principal `previous` preserved.
        assert!(
            latest
                .get(&"obs_mut".to_owned())
                .unwrap()
                .previous
                .is_none()
        );
        assert!(
            latest
                .get(&"prin_v1".to_owned())
                .unwrap()
                .previous
                .is_some()
        );

        // Orphaned sources retired, active and empty sources retained.
        let coverage = latest.coverage(now);
        assert!(
            coverage
                .iter()
                .any(|c| c.source == "observer:git.observe.v1|m1")
        );
        assert!(
            !coverage
                .iter()
                .any(|c| c.source == "observer:git.observe.v1|m_old")
        );
        assert!(
            coverage
                .iter()
                .any(|c| c.source == "principal:alice@mac|m_end_fresh")
        );
        assert!(
            !coverage
                .iter()
                .any(|c| c.source == "principal:alice@mac|m_end_old")
        );
        assert!(
            coverage
                .iter()
                .any(|c| c.source == "principal:alice@mac|m_keep")
        );
        assert!(
            coverage
                .iter()
                .any(|c| c.source == "observer:git.observe.v1|m_empty")
        );

        // Secondary index rebuilt without retired keys.
        assert!(latest.index_lookup("value:old").is_none());
        assert!(latest.index_lookup("value:fresh").is_some());
        assert!(latest.index_lookup("value:p2").is_some());
    }

    #[test]
    fn ended_at_takes_precedence_over_stale_at_and_preserves_delete_write_fence() {
        use std::sync::Arc;

        use crate::effect::{Effect, EffectCall, EffectFuture, Execute, Receipt};
        use crate::entry::{Body, Entry};
        use crate::registry::{CapabilityDecl, RegistryBuilder};
        use crate::schema::SchemaDoc;
        use sw_kernel_types::ResourceAt;

        struct Noop;
        impl Execute for Noop {
            fn execute<'a>(
                &'a self,
                _call: EffectCall<'a>,
            ) -> EffectFuture<'a, Result<Receipt, crate::EffectError>> {
                Box::pin(async { unreachable!() })
            }
        }

        let decl = dynamic_decl();
        let feed = decl.dynamic.as_ref().unwrap().clone();
        let mut latest = KeyedLatest::new(decl.fold.spec());

        let schema = SchemaDoc::parse(r#"{"type":"object"}"#).unwrap();
        let mut delete_decl = CapabilityDecl::new(
            crate::CapabilityName::new("machine.delete.v1").unwrap(),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(Arc::new(Noop)),
            "fake",
        );
        delete_decl.leases.push(sw_kernel_types::LeaseDecl {
            kind: sw_kernel_types::ResourceKind::Resource,
            mode: sw_kernel_types::Mode::ExclusiveWrite,
            on: sw_kernel_types::LeaseOn::Member("/machine".into()),
            ttl: SignedDuration::from_mins(5),
            names: "machine".into(),
            waits: false,
            owned: true,
            scope: sw_kernel_types::LeaseScope::Host,
        });
        delete_decl.releases = true;
        delete_decl.resource = Some(ResourceAt::Member("/machine".into()));
        let mut builder = RegistryBuilder::new(1);
        builder.register(delete_decl).unwrap();
        builder
            .register(CapabilityDecl::new(
                crate::CapabilityName::new("git.observe.v1").unwrap(),
                schema.clone(),
                schema,
                Effect::RepeatableRead(Arc::new(Noop)),
                "fake",
            ))
            .unwrap();
        let registry = builder.build().unwrap();

        let t0: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let make_op = |op_id: &str, cap: &str, effect: &str, args: Value| {
            let digest = format!("sha256:{}", "0".repeat(64));
            let accepted = Entry::from_json(json!({
                "seq": 1,
                "operation": op_id,
                "kind": "accepted",
                "at": t0.to_string(),
                "decision": "dec_01M6G4SN3EDVQ0Q013B4DMDYM3",
                "principal": "dmn_01M6G4SN3EDVQ0Q013B4DMDYMW",
                "key": op_id,
                "capability": cap,
                "payload_digest": digest,
            }))
            .unwrap();
            let intent = Entry::from_json(json!({
                "seq": 2,
                "operation": op_id,
                "kind": "intent",
                "at": t0.to_string(),
                "effect": effect,
                "arguments": args,
                "parent": null,
            }))
            .unwrap();
            crate::operation::fold(&[accepted, intent]).unwrap()
        };
        let make_result = |output: Value| {
            let entry = Entry::from_json(json!({
                "seq": 3,
                "operation": "op_01M6G4SN3EDVQ0Q013B4DMDYM1",
                "kind": "result",
                "at": t0.to_string(),
                "state": "succeeded",
                "artifacts": [],
            }))
            .unwrap();
            let Body::Result(mut res) = entry.body else {
                unreachable!()
            };
            res.output = output.as_object().unwrap().clone();
            res
        };

        let old_observed = t0 - SignedDuration::from_hours(48);
        let old_stale = t0 - SignedDuration::from_hours(30); // >24h stale at t0!

        let obs_op = make_op(
            "op_01M6G4SN3EDVQ0Q013B4DMDYM1",
            "git.observe.v1",
            "repeatable_read",
            json!({}),
        );
        let obs_res = make_result(json!({
            "claims": [{
                "subject": "m1",
                "resource": "m1",
                "type": "branch",
                "cardinality": "one",
                "object": {"kind": "value", "value": "main"},
                "stale_at": old_stale,
            }]
        }));
        let no_artifact = |_: crate::id::EvidenceId| None;
        assert!(fold_dynamic(
            &decl,
            &feed,
            &mut latest,
            &registry,
            &obs_op,
            &obs_res,
            (old_observed, Seq::new(1), Some(Seq::new(1))),
            &no_artifact,
        ));
        let (key, _) = latest.values().next().unwrap();
        let key = key.clone();

        // 1. Already-expired claim on m1 (>24h stale at t0): deleting m1 prunes it first AND
        // records a resource-level write fence so an overlapping older refresh (began=5 < 10)
        // cannot resurrect it.
        let del_op = make_op(
            "op_01M6G4SN3EDVQ0Q013B4DMDYM2",
            "machine.delete.v1",
            "idempotent_write",
            json!({"machine": "m1"}),
        );
        let del_res = make_result(json!({"machine": "m1"}));
        assert!(fold_dynamic(
            &decl,
            &feed,
            &mut latest,
            &registry,
            &del_op,
            &del_res,
            (t0, Seq::new(10), Some(Seq::new(9))),
            &no_artifact,
        ));
        assert!(
            latest.get(&key).is_none(),
            "already-expired claim should be pruned before delete stamps ended_at"
        );
        assert_eq!(
            latest.resource_fences().get("m1"),
            Some(&(t0, Seq::new(10))),
            "delete must record a resource write fence even when prior rows were pruned"
        );

        // Stale overlapping refresh (began at seq 5 < 10) arrives at t0 + 1s (seq 11).
        let refresh_res = make_result(json!({
            "claims": [{
                "subject": "m1",
                "resource": "m1",
                "type": "branch",
                "cardinality": "one",
                "object": {"kind": "value", "value": "resurrected"},
                "stale_at": t0 + SignedDuration::from_hours(1),
            }]
        }));
        let _ = fold_dynamic(
            &decl,
            &feed,
            &mut latest,
            &registry,
            &obs_op,
            &refresh_res,
            (
                t0 + SignedDuration::from_secs(1),
                Seq::new(11),
                Some(Seq::new(5)),
            ),
            &no_artifact,
        );
        assert!(
            latest.get(&key).is_none(),
            "stale refresh must not resurrect pruned deleted resource claim"
        );

        // 2. Live (non-expired) claim on m2: deleting m2 stamps ended_at = t0, which takes
        // precedence over stale_at (even once stale_at ages >24h) until >24h past ended_at.
        let m2_res = make_result(json!({
            "claims": [{
                "subject": "m2",
                "resource": "m2",
                "type": "branch",
                "cardinality": "one",
                "object": {"kind": "value", "value": "release"},
                "stale_at": t0 - SignedDuration::from_hours(1),
            }]
        }));
        assert!(fold_dynamic(
            &decl,
            &feed,
            &mut latest,
            &registry,
            &obs_op,
            &m2_res,
            (
                t0 - SignedDuration::from_hours(2),
                Seq::new(12),
                Some(Seq::new(12))
            ),
            &no_artifact,
        ));
        let (m2_key, _) = latest.values().next().unwrap();
        let m2_key = m2_key.clone();
        let del_m2_op = make_op(
            "op_01M6G4SN3EDVQ0Q013B4DMDYM3",
            "machine.delete.v1",
            "idempotent_write",
            json!({"machine": "m2"}),
        );
        let del_m2_res = make_result(json!({"machine": "m2"}));
        assert!(fold_dynamic(
            &decl,
            &feed,
            &mut latest,
            &registry,
            &del_m2_op,
            &del_m2_res,
            (t0, Seq::new(13), Some(Seq::new(12))),
            &no_artifact,
        ));
        let ended_row = latest
            .get(&m2_key)
            .expect("ended live claim kept for write-fence");
        assert_eq!(ended_row.current.get("ended_at"), Some(&json!(t0)));
        assert_eq!(ended_row.written_seq(), Some(Seq::new(13)));
        assert_eq!(
            prune_expired_dynamic_claims_no_reindex(&decl, &mut latest, t0, None).0,
            0
        );

        // Unparseable non-null ended_at also does not fall back to stale_at pruning.
        let _ = latest.update_where(
            |k, _| k == &m2_key,
            |v| {
                v.as_object_mut()
                    .unwrap()
                    .insert("ended_at".into(), json!("not-a-timestamp"));
            },
            t0,
            Seq::new(14),
        );
        // `update_where` populates `previous` on the observer row, so check `removed == 0`.
        assert_eq!(
            prune_expired_dynamic_claims_no_reindex(&decl, &mut latest, t0, None).0,
            0
        );
        assert!(latest.get(&m2_key).is_some());

        // Restore valid ended_at = t0; once >24h past ended_at, row and resource fences prune cleanly.
        let _ = latest.update_where(
            |k, _| k == &m2_key,
            |v| {
                v.as_object_mut()
                    .unwrap()
                    .insert("ended_at".into(), json!(t0));
            },
            t0,
            Seq::new(15),
        );
        assert!(
            prune_expired_dynamic_claims(&decl, &mut latest, t0 + SignedDuration::from_hours(25))
                > 0
        );
        assert!(latest.get(&m2_key).is_none());
        assert!(latest.resource_fences().is_empty());
    }

    #[test]
    fn expired_parent_link_preserved_while_descendant_live_and_retired_on_drop() {
        let decl = dynamic_decl();
        let mut latest = KeyedLatest::new(decl.fold.spec());
        let now: Timestamp = "2026-12-26T12:00:00Z".parse().unwrap();
        let expired_stale = now - SignedDuration::from_hours(25);
        let fresh_stale = now + SignedDuration::from_hours(1);

        let put = |latest: &mut KeyedLatest<String, Value>, source: &str, key: &str, val: Value| {
            latest.apply(SourceRead {
                source: source.to_owned(),
                observed_at: expired_stale,
                received_at: expired_stale,
                status: CoverageStatus::Checked,
                complete: true,
                rows: vec![(key.to_owned(), val)],
                detail: None,
                evidence: None,
            });
        };

        // Expired parent link (no ended_at), expired ended link, and expired non-link row all
        // on `observer:git.observe.v1|parent` (one complete SourceRead so `replace: true` keeps
        // them together before pruning).
        latest.apply(SourceRead {
            source: "observer:git.observe.v1|parent".to_owned(),
            observed_at: expired_stale,
            received_at: expired_stale,
            status: CoverageStatus::Checked,
            complete: true,
            rows: vec![
                (
                    "link_child".to_owned(),
                    json!({
                        "object": {"kind": "subject", "subject": "parent/child"},
                        "stale_at": expired_stale,
                    }),
                ),
                (
                    "link_ended".to_owned(),
                    json!({
                        "object": {"kind": "subject", "subject": "parent/child"},
                        "stale_at": expired_stale,
                        "ended_at": expired_stale,
                    }),
                ),
                (
                    "expired_note".to_owned(),
                    json!({
                        "object": {"kind": "value", "value": "old"},
                        "stale_at": expired_stale,
                    }),
                ),
            ],
            detail: None,
            evidence: None,
        });
        // Expired parent link under a different capability must NOT be protected by git.observe.v1's child.
        put(
            &mut latest,
            "observer:other.observe.v1|parent",
            "link_other_cap",
            json!({
                "object": {"kind": "subject", "subject": "parent/child"},
                "stale_at": expired_stale,
            }),
        );
        // Live grandchild keeps parent -> parent/child protected!
        put(
            &mut latest,
            "observer:git.observe.v1|parent/child/grandchild",
            "gc_row",
            json!({
                "object": {"kind": "value", "value": "alive"},
                "stale_at": fresh_stale,
            }),
        );

        let _ = prune_expired_dynamic_claims(&decl, &mut latest, now);
        assert!(
            latest.get(&"link_child".to_owned()).is_some(),
            "expired parent link must stay while descendant is live"
        );
        assert!(latest.get(&"gc_row".to_owned()).is_some());
        assert!(latest.get(&"link_other_cap".to_owned()).is_none());
        assert!(latest.get(&"link_ended".to_owned()).is_none());
        assert!(latest.get(&"expired_note".to_owned()).is_none());

        // Reconciling parent without the link retires the grandchild subtree BEFORE expiry pruning
        // removes the now-unprotected expired link.
        let by_subject = BTreeMap::from([("parent".to_owned(), vec![])]);
        assert!(retire_dropped_observer_subtrees(
            &mut latest,
            "git.observe.v1",
            &by_subject
        ));
        assert!(latest.get(&"gc_row".to_owned()).is_none());

        let _ = prune_expired_dynamic_claims(&decl, &mut latest, now);
        assert!(
            latest.get(&"link_child".to_owned()).is_none(),
            "unprotected expired parent link must prune once descendants are retired"
        );
    }
}
