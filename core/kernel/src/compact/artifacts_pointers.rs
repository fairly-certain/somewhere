//! Dynamic View pointer and spill-marker guards for settled-artifact retention pruning.

use std::collections::BTreeSet;

use serde_json::Value;
use sw_store::{Full, Txn};

use crate::entry::ResultRecorded;

use super::guard::ViewProtections;

fn extract_spill_marker(val: &Value) -> Result<Option<String>, ()> {
    match val {
        Value::Null => Ok(None),
        Value::String(s) if !s.is_empty() => Ok(Some(s.clone())),
        Value::Object(obj) => match obj.get("artifact").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => Ok(Some(s.to_owned())),
            Some(_) | None => Err(()),
        },
        Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => Err(()),
    }
}

pub(super) fn result_protects_artifacts(
    tx: &Txn<'_, Full>,
    res: &ResultRecorded,
    protections: &ViewProtections<'_>,
    keeps_evidence: bool,
) -> bool {
    if keeps_evidence {
        return true;
    }
    let Some(dynamic_pointers) = protections.dynamic.as_deref() else {
        return false;
    };
    if dynamic_pointers
        .iter()
        .any(|ptr| pointer_present_in_map(&res.output, ptr))
    {
        return true;
    }
    let mut candidate_refs = BTreeSet::new();
    for art in &res.artifacts {
        candidate_refs.insert(art.reference.to_string());
    }
    if let Some(id) = res.output_artifact {
        candidate_refs.insert(id.to_string());
    }
    for key in ["output_artifact", "_output_artifact"] {
        if let Some(val) = res.output.get(key) {
            match extract_spill_marker(val) {
                Ok(Some(art_ref)) => {
                    candidate_refs.insert(art_ref);
                }
                Ok(None) => {}
                Err(()) => return true,
            }
        }
    }
    if candidate_refs.is_empty() {
        return false;
    }
    retained_artifacts_hold_dynamic_pointer(tx, &candidate_refs, dynamic_pointers)
}

/// Checks SQLite-side whether any retained artifact in `candidate_refs` carries a non-null
/// value at any pointer in `dynamic_pointers`, without loading `artifacts.body` into Rust
/// memory. Fails closed (returns `true`) on root/unconvertible pointers or SQL errors.
fn retained_artifacts_hold_dynamic_pointer(
    tx: &Txn<'_, Full>,
    candidate_refs: &BTreeSet<String>,
    dynamic_pointers: &[String],
) -> bool {
    let Some(json_paths) = dynamic_pointers
        .iter()
        .map(|ptr| rfc6901_to_sqlite_path(ptr))
        .collect::<Option<Vec<_>>>()
    else {
        return true;
    };
    let Ok(mut stmt) = tx.prepare_cached(
        "SELECT CASE
           WHEN json_valid(CAST(body AS TEXT))
            AND json_type(CAST(body AS TEXT), ?2) IS NOT NULL
            AND json_type(CAST(body AS TEXT), ?2) != 'null'
           THEN 1 ELSE 0
         END
         FROM artifacts WHERE ref = ?1",
    ) else {
        return true;
    };
    for art_ref in candidate_refs {
        for json_path in &json_paths {
            match stmt.query_row(rusqlite::params![art_ref, json_path], |row| {
                row.get::<_, i64>(0)
            }) {
                Ok(0) | Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Ok(_) | Err(_) => return true,
            }
        }
    }
    false
}

fn unescape_rfc6901_token(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

pub(in crate::compact) fn rfc6901_to_sqlite_path(pointer: &str) -> Option<String> {
    let rest = pointer.strip_prefix('/')?;
    let mut path = String::from("$");
    for raw in rest.split('/') {
        let token = unescape_rfc6901_token(raw)?;
        if token.bytes().any(|b| b < 0x20) {
            return None;
        }
        // Fail closed on array-index tokens since SQLite `$."0"` only matches object keys.
        if token == "0"
            || (!token.is_empty()
                && token.bytes().all(|b| b.is_ascii_digit())
                && !token.starts_with('0'))
        {
            return None;
        }
        path.push_str(".\"");
        for ch in token.chars() {
            match ch {
                '\\' => path.push_str("\\\\"),
                '"' => path.push_str("\\\""),
                _ => path.push(ch),
            }
        }
        path.push('"');
    }
    Some(path)
}

fn pointer_present_in_map(map: &serde_json::Map<String, Value>, pointer: &str) -> bool {
    if pointer.is_empty() {
        return true;
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        return false;
    };
    let (head, tail) = match rest.split_once('/') {
        Some((h, t)) => (h, Some(t)),
        None => (rest, None),
    };
    let key = head.replace("~1", "/").replace("~0", "~");
    let Some(val) = map.get(&key) else {
        return false;
    };
    match tail {
        None => !val.is_null(),
        Some(t) => {
            let sub = format!("/{t}");
            val.pointer(&sub).is_some_and(|v| !v.is_null())
        }
    }
}
