//! Reverse-walk builder using the kernel's secondary object index (`HeldView::indexed`).

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::{Map, Value, json};
use sw_claims::{ClaimRow, ClaimType, NamedWalk, Reference};
use sw_kernel_types::{ContextId, Coverage, Freshness, HeldView, Packed, PacketRow};

use crate::ReferenceSnapshots;

/// Formats a [`Reference`] with optional resolved external snapshot fields marked `"content": "external"`.
pub(super) fn format_reference(
    reference: &Reference,
    context: &ContextId,
    snapshots: &dyn ReferenceSnapshots,
) -> Value {
    let mut map = Map::new();
    map.insert("ref".into(), json!(reference.canonical()));
    if !reference.aliases.is_empty() {
        map.insert("aliases".into(), json!(reference.aliases));
    }
    if let Some(snap) = snapshots.resolve_in(context, reference) {
        if let Some(title) = snap.title {
            map.insert("title".into(), json!(title));
        }
        if let Some(url) = snap.url {
            map.insert("url".into(), json!(url));
        }
        if let Some(state) = snap.state {
            map.insert("state".into(), json!(state));
        }
        if let Some(summary) = snap.summary {
            map.insert("summary".into(), json!(summary));
        }
        map.insert("content".into(), json!("external"));
    }
    Value::Object(map)
}

#[expect(
    clippy::too_many_arguments,
    reason = "pure reverse-walk builder using kernel's HeldView secondary index"
)]
pub(super) fn build_reverse(
    walk: &NamedWalk,
    root: &str,
    claims_view: Option<&HeldView<'_>>,
    types: &BTreeMap<String, ClaimType>,
    parents: &BTreeMap<String, Vec<(String, String)>>,
    context: &ContextId,
    snapshots: &dyn ReferenceSnapshots,
    now: Timestamp,
    coverage: Vec<Coverage>,
    arguments: Map<String, Value>,
) -> Packed {
    let target_key = if root.starts_with("reference:") || root.starts_with("subject:") {
        root.to_owned()
    } else if root.contains(':') {
        format!("reference:{root}")
    } else {
        format!("subject:{root}")
    };

    let mut matched_claims: Vec<ClaimRow> = Vec::new();
    if let Some(view) = claims_view {
        for &pos in view.indexed(&target_key) {
            if let Some(held) = view.rows.get(pos)
                && let Ok(row) = serde_json::from_value::<ClaimRow>(held.latest.current.clone())
                && row.is_live()
            {
                matched_claims.push(row);
            }
        }
    }

    let mut by_subject: BTreeMap<String, Vec<ClaimRow>> = BTreeMap::new();
    for claim in matched_claims {
        by_subject
            .entry(claim.subject.as_str().to_owned())
            .or_default()
            .push(claim);
    }

    let snapshot = root
        .strip_prefix("reference:")
        .unwrap_or(root)
        .split_once(':')
        .and_then(|(src, id)| Reference::new(src, id).ok())
        .map(|r| format_reference(&r, context, snapshots));

    let mut rows = Vec::new();
    for (subject, claims) in by_subject {
        let path = trace_path_to_resource(&subject, parents);
        let resource = subject.split('/').next().unwrap_or(&subject).to_owned();
        let rendered_claims: Vec<Value> = claims
            .iter()
            .map(|c| {
                let freshness = types.get(&c.claim_type).map_or(Freshness::Current, |t| {
                    c.freshness(now, Some(&t.stale), None)
                });
                json!({
                    "type": c.claim_type,
                    "writer": c.writer,
                    "derived": c.derived,
                    "freshness": freshness,
                    "evidence": c.evidence,
                    "note": c.note,
                })
            })
            .collect();
        let mut row = json!({
            "walk": walk.name,
            "target": root,
            "subject": subject,
            "resource": resource,
            "path": path,
            "claims": rendered_claims,
            "more": walk.more,
        });
        if let (Some(snap), Some(obj)) = (&snapshot, row.as_object_mut()) {
            obj.insert("reference".into(), snap.clone());
        }
        rows.push(PacketRow {
            row,
            pinned: false,
            evidence: None,
        });
    }

    Packed {
        rows,
        contradictions: Vec::new(),
        coverage,
        arguments,
        cut: Some("Additional reverse-walk rows were omitted to stay within the budget.".into()),
    }
}

/// Traces structure parent edges back to the owning resource (cycle-safe).
fn trace_path_to_resource(
    subject: &str,
    parents: &BTreeMap<String, Vec<(String, String)>>,
) -> Vec<String> {
    let mut path = vec![subject.to_owned()];
    let mut current = subject.to_owned();
    let mut seen = BTreeSet::from([current.clone()]);
    while let Some(list) = parents.get(&current) {
        let Some((parent, _)) = list.first() else {
            break;
        };
        if !seen.insert(parent.clone()) {
            break;
        }
        path.push(parent.clone());
        current = parent.clone();
    }
    path.reverse();
    path
}
