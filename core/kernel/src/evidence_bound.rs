//! Inline size bounding for `evidence` View rows so oversized object/array selectors
//! (such as `/steps` containing large stdout strings) stay within the View byte budget
//! and surface an explicit truncation notice pointing to narrower selectors.

use serde_json::Value;

use crate::evidence::EvidenceRow;
use crate::fold::Omissions;
use crate::id::EvidenceId;

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn evidence_row_canonical_len(row: &EvidenceRow) -> usize {
    serde_json::to_string(row)
        .ok()
        .and_then(|t| sw_digest::canonical_len(&t).ok())
        .unwrap_or(usize::MAX / 2)
}

fn find_deepest_selector(selector: &str, value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            let (largest_key, _) = map
                .iter()
                .max_by_key(|(_, v)| crate::fold::canonical_value_len(v))?;
            Some(format!(
                "{selector}/{}",
                escape_json_pointer_token(largest_key)
            ))
        }
        Value::Array(items) if !items.is_empty() => Some(format!("{selector}/0")),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            (!selector.is_empty()).then(|| selector.to_owned())
        }
    }
}

fn truncate_string_with_notice(text: &str, ptr: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let half = (max_bytes / 2).max(32);
    let mut head_end = half.min(text.len());
    while head_end > 0 && !text.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = text.len().saturating_sub(half);
    while tail_start < text.len() && !text.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    if tail_start <= head_end {
        return text.to_owned();
    }
    let omitted = tail_start - head_end;
    let head = text.get(..head_end).unwrap_or_default();
    let tail = text.get(tail_start..).unwrap_or_default();
    let sel_hint = if ptr.is_empty() {
        String::new()
    } else {
        format!(" — read selector {ptr} for chunked output")
    };
    format!("{head}\n... [truncated; {omitted} bytes omitted{sel_hint}] ...\n{tail}")
}

fn compact_evidence_value(
    value: &Value,
    ptr: &str,
    max_str_bytes: usize,
    max_array_items: usize,
) -> Value {
    match value {
        Value::String(s) if s.len() > max_str_bytes => {
            Value::String(truncate_string_with_notice(s, ptr, max_str_bytes))
        }
        Value::Array(items) => {
            let mut out: Vec<Value> = items
                .iter()
                .take(max_array_items)
                .enumerate()
                .map(|(i, item)| {
                    compact_evidence_value(
                        item,
                        &format!("{ptr}/{i}"),
                        max_str_bytes,
                        max_array_items,
                    )
                })
                .collect();
            if items.len() > max_array_items {
                out.push(serde_json::json!({
                    "truncated": true,
                    "omitted_items": items.len() - max_array_items,
                    "selector": ptr,
                }));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let child_ptr = format!("{ptr}/{}", escape_json_pointer_token(k));
                out.insert(
                    k.clone(),
                    compact_evidence_value(v, &child_ptr, max_str_bytes, max_array_items),
                );
            }
            Value::Object(out)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => value.clone(),
    }
}

/// Bounds an oversized inline `EvidenceRow` to stay within `budget_bytes`, returning
/// `Some((omitted_bytes, suggested_selector))` when truncation occurred.
pub(crate) fn bound_row(
    row: &mut EvidenceRow,
    budget_bytes: usize,
) -> Option<(usize, Option<String>)> {
    let raw_len = evidence_row_canonical_len(row);
    if raw_len <= budget_bytes {
        return None;
    }
    let original = row.value.take()?;
    let hint_selector = find_deepest_selector(&row.selector, &original);
    let pass1_str = (budget_bytes / 4).clamp(128, 1024);
    row.value = Some(compact_evidence_value(
        &original,
        &row.selector,
        pass1_str,
        8,
    ));
    if evidence_row_canonical_len(row) > budget_bytes {
        row.value = Some(compact_evidence_value(&original, &row.selector, 128, 3));
    }
    if evidence_row_canonical_len(row) > budget_bytes {
        let hint = match &hint_selector {
            Some(sel) if sel != &row.selector => format!(
                "Value exceeds the {budget_bytes}-byte inline budget; read narrower selector {sel}."
            ),
            _ => format!(
                "Value exceeds the {budget_bytes}-byte inline budget; read a narrower selector."
            ),
        };
        row.value = Some(serde_json::json!({
            "truncated": true,
            "original_bytes": raw_len,
            "omitted_bytes": raw_len,
            "hint": hint,
        }));
    }
    let final_len = evidence_row_canonical_len(row);
    Some((raw_len.saturating_sub(final_len), hint_selector))
}

/// Bounds every row in `rows` to `budget_bytes` and returns per-row truncation metadata.
pub(crate) fn bound_rows(
    rows: &mut [EvidenceRow],
    budget_bytes: usize,
) -> Vec<Option<(usize, Option<String>)>> {
    rows.iter_mut()
        .map(|row| bound_row(row, budget_bytes))
        .collect()
}

/// Records truncated inline bytes and a clear truncation notice on `omissions`, returning
/// whether the returned page is complete (no continuation and no inline truncation).
pub(crate) fn record_omissions(
    omissions: &mut Omissions,
    truncated: &[Option<(usize, Option<String>)>],
    kept: &[usize],
    reference: EvidenceId,
    budget_bytes: usize,
) -> bool {
    let mut kept_omitted = 0usize;
    let mut hint_selector: Option<String> = None;
    for &i in kept {
        if let Some(Some((omitted, hint))) = truncated.get(i) {
            kept_omitted = kept_omitted.saturating_add(*omitted);
            if hint_selector.is_none() {
                hint_selector.clone_from(hint);
            }
        }
    }
    if omissions.continuation.is_some() {
        omissions.detail = Some(format!(
            "Parts of {reference} past the budget; read on from the continuation."
        ));
    }
    if kept_omitted > 0 {
        omissions.bytes = omissions.bytes.saturating_add(kept_omitted);
        let notice = match hint_selector {
            Some(sel) => format!(
                "Inline evidence exceeded the {budget_bytes}-byte budget ({kept_omitted} bytes omitted); read sw://evidence/{reference}?selector={sel} for chunked output."
            ),
            None => format!(
                "Inline evidence exceeded the {budget_bytes}-byte budget ({kept_omitted} bytes omitted); read sw://evidence/{reference} with a narrower selector for chunked output."
            ),
        };
        omissions.detail = Some(match omissions.detail.take() {
            Some(existing) => format!("{existing} {notice}"),
            None => notice,
        });
    }
    omissions.continuation.is_none() && kept_omitted == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_row_caps_oversized_step_objects_and_leaves_small_rows_alone() {
        let mut small = EvidenceRow {
            selector: "/steps/0".into(),
            value: Some(serde_json::json!({"argv": ["echo", "hi"], "stdout": "hi\n"})),
            offset: None,
            text: None,
        };
        assert!(bound_row(&mut small, 8192).is_none());

        let huge_stdout = format!(
            "HEAD_START\n{}\nTAIL_END\n",
            "0123456789abcdef0123456789abcdef\n".repeat(4200)
        );
        assert!(huge_stdout.len() > 130_000);
        let mut huge = EvidenceRow {
            selector: "/steps/0".into(),
            value: Some(serde_json::json!({
                "argv": ["cargo", "test"],
                "exit_code": 0,
                "stdout": huge_stdout,
                "stderr": "",
            })),
            offset: None,
            text: None,
        };
        let (omitted, hint) = bound_row(&mut huge, 8192).expect("must truncate");
        assert!(omitted > 120_000, "omitted={omitted}");
        assert_eq!(hint.as_deref(), Some("/steps/0/stdout"));
        let serialized = serde_json::to_string(&huge).unwrap();
        assert!(
            serialized.len() <= 8192,
            "capped row must fit budget, got {}",
            serialized.len()
        );
        assert!(serialized.contains("HEAD_START"), "{serialized}");
        assert!(serialized.contains("TAIL_END"), "{serialized}");
        assert!(serialized.contains("truncated"), "{serialized}");
        assert!(serialized.contains("/steps/0/stdout"), "{serialized}");
    }
}
