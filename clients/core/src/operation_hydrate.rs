//! Evidence fallback hydration for [`crate::core::Inner::operation`] when `swd` still
//! leaves an `output_artifact` pointer on a terminal Operation (payloads exceeding
//! `hydrate_max_bytes`, F33 `derived_from` lineage outputs, or older daemons).
//!
//! Mirrors Go's `clients/cli/pkg/cli/evidence_read.go` + `mergeSpilledOutput`: never
//! merges truncated >8 KiB row previews over `output_artifact`, re-reads shortened
//! members via their narrower JSON-pointer selector across continuation pages, relocates
//! envelope-colliding keys under `_output`, and leaves the original `OperationRecord`
//! untouched if evidence reading fails or remains incomplete.

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::core::{Inner, OperationRecord, operation_record};
use crate::http::escape;

const RESULT_OUTPUT_KEY: &str = "_output";
const EVIDENCE_READ_BUDGETS: [usize; 3] = [1 << 20, 2 << 10, 512];
const EVIDENCE_DEPTH_LIMIT: usize = 128;
const EVIDENCE_PAGE_LIMIT: usize = 1 << 16;

fn is_result_envelope_key(key: &str) -> bool {
    matches!(
        key,
        "state"
            | "summary"
            | "artifacts"
            | "error"
            | "last_entry"
            | "sealed"
            | "output_artifact"
            | "diagnostic_artifact"
            | RESULT_OUTPUT_KEY
    )
}

fn unescape_json_pointer_token(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// Rebuilds the `Result` object `swd` would have sent inline: preserves envelope keys,
/// flattens non-colliding verb output members beside them, relocates colliding output
/// keys under `_output`, and removes `output_artifact`.
pub(crate) fn merge_spilled_output(envelope: &mut Map<String, Value>, output: Map<String, Value>) {
    envelope.remove("output_artifact");
    let mut relocated = match envelope.remove(RESULT_OUTPUT_KEY) {
        Some(Value::Object(existing)) => existing,
        _ => Map::new(),
    };
    for (key, value) in output {
        if !is_result_envelope_key(&key) {
            envelope.insert(key, value);
        } else {
            relocated.insert(key, value);
        }
    }
    if !relocated.is_empty() {
        envelope.insert(RESULT_OUTPUT_KEY.to_owned(), Value::Object(relocated));
    }
}

#[derive(Debug, Deserialize)]
struct EvidenceRow {
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    value: Option<Value>,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CoverageEntry {
    #[serde(default)]
    complete: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct EvidenceOmissions {
    #[serde(default)]
    bytes: Option<u64>,
    #[serde(default)]
    rows: Option<u64>,
    #[serde(default)]
    continuation: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    truncated: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct EvidencePage {
    #[serde(default)]
    coverage: Vec<CoverageEntry>,
    #[serde(default)]
    rows: Vec<EvidenceRow>,
    #[serde(default)]
    omissions: Option<EvidenceOmissions>,
}

struct EvidencePart {
    row: EvidenceRow,
    partial: bool,
}

fn evidence_paged_only(ref_id: &str) -> String {
    format!("Parts of {ref_id} past the budget; read on from the continuation.")
}

fn evidence_own_row(row_selector: &str, selector: &str) -> bool {
    let normalized = if selector == "/" { "" } else { selector };
    row_selector == normalized
}

fn evidence_narrowable(value: &Value) -> bool {
    matches!(value, Value::String(_) | Value::Array(_) | Value::Object(_))
}

fn evidence_is_preview(partial: bool, value: &Value) -> bool {
    match value {
        Value::Object(_) | Value::Array(_) => true,
        Value::String(_) => partial,
        _ => false,
    }
}

fn evidence_is_array(preview: &Value, tokens: &[String]) -> bool {
    for (i, token) in tokens.iter().enumerate() {
        if token != &i.to_string() {
            return false;
        }
    }
    match preview {
        Value::Array(_) => true,
        Value::Object(map) => tokens.iter().any(|t| !map.contains_key(t)),
        _ => true,
    }
}

fn evidence_page_is_partial(ref_id: &str, page: &EvidencePage) -> bool {
    let omissions = page.omissions.as_ref();
    let continuation = omissions
        .and_then(|o| o.continuation.as_deref())
        .unwrap_or("");
    let detail = omissions.and_then(|o| o.detail.as_deref()).unwrap_or("");
    if !continuation.is_empty() {
        return detail != evidence_paged_only(ref_id);
    }
    let omitted_bytes = omissions.and_then(|o| o.bytes).unwrap_or(0);
    let omitted_rows = omissions.and_then(|o| o.rows).unwrap_or(0);
    let truncated = omissions.and_then(|o| o.truncated).unwrap_or(false);
    if omitted_bytes > 0 || omitted_rows > 0 || !detail.is_empty() || truncated {
        return true;
    }
    page.coverage.iter().any(|c| c.complete == Some(false))
}

fn assemble_evidence_chunks(parts: &[EvidencePart]) -> Option<String> {
    let mut chunks: Vec<(usize, &str)> = Vec::with_capacity(parts.len());
    let mut numbered = 0usize;
    for part in parts {
        let text = part.row.text.as_deref()?;
        let offset = match part.row.offset {
            Some(off) => {
                numbered += 1;
                off
            }
            None => chunks.len(),
        };
        chunks.push((offset, text));
    }
    chunks.sort_by_key(|(offset, _)| *offset);
    let mut out = String::new();
    for (offset, text) in &chunks {
        if numbered == chunks.len() && *offset != out.len() {
            return None;
        }
        out.push_str(text);
    }
    Some(out)
}

impl Inner {
    /// Attempts to hydrate a terminal Operation's remaining `output_artifact` pointer via
    /// `/v1/views/evidence`. Leaves `op` untouched if `output_artifact` is absent, unreadable,
    /// truncated, or empty.
    pub(crate) fn hydrate_output_artifact(&self, op: &mut OperationRecord) {
        if !op.terminal {
            return;
        }
        let Ok(mut doc) = serde_json::from_str::<Value>(&op.body) else {
            return;
        };
        let Some(ref_id) = doc
            .get("result")
            .and_then(Value::as_object)
            .and_then(|r| r.get("output_artifact"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
        else {
            return;
        };

        let Some(output) = self.read_evidence_object(&ref_id) else {
            return;
        };
        if output.is_empty() {
            return;
        }

        if let Some(result_map) = doc.get_mut("result").and_then(Value::as_object_mut) {
            merge_spilled_output(result_map, output);
        } else {
            return;
        }

        let Ok(updated_body) = serde_json::to_string(&doc) else {
            return;
        };
        if let Ok(updated_op) = operation_record(updated_body) {
            *op = updated_op;
        }
    }

    fn read_evidence_parts(
        &self,
        ref_id: &str,
        selector: &str,
        budget: usize,
    ) -> Option<Vec<EvidencePart>> {
        let normalized = if selector.is_empty() { "/" } else { selector };
        let mut parts = Vec::new();
        let mut continuation = String::new();

        for _ in 0..EVIDENCE_PAGE_LIMIT {
            let mut target = format!(
                "/v1/views/evidence?rows=1000&bytes={budget}&ref={}&selector={}",
                escape(ref_id),
                escape(normalized)
            );
            if !continuation.is_empty() {
                target.push_str("&cursor=");
                target.push_str(&escape(&continuation));
            }
            let (response, _) = self.session.json("GET", &target, None).ok()?;
            self.answered();
            let page: EvidencePage = serde_json::from_slice(&response.body).ok()?;
            let partial = evidence_page_is_partial(ref_id, &page);
            let next = page
                .omissions
                .as_ref()
                .and_then(|o| o.continuation.clone())
                .unwrap_or_default();
            let row_count = page.rows.len();
            for row in page.rows {
                parts.push(EvidencePart { row, partial });
            }
            if next.is_empty() {
                return Some(parts);
            }
            if row_count == 0 || next == continuation {
                return None;
            }
            continuation = next;
        }
        None
    }

    fn read_evidence_value(
        &self,
        ref_id: &str,
        selector: &str,
        preview: &Value,
        depth: usize,
    ) -> Option<Value> {
        if depth > EVIDENCE_DEPTH_LIMIT {
            return None;
        }
        for budget in EVIDENCE_READ_BUDGETS {
            let parts = self.read_evidence_parts(ref_id, selector, budget)?;
            if parts.is_empty() {
                return match preview {
                    Value::Array(arr) if arr.is_empty() => Some(Value::Array(Vec::new())),
                    Value::Object(map) if map.is_empty() => Some(Value::Object(Map::new())),
                    _ => None,
                };
            }
            if parts[0].row.text.is_some() {
                for part in &parts {
                    part.row.text.as_ref()?;
                    if let Some(sel) = part.row.selector.as_deref()
                        && !evidence_own_row(sel, selector)
                    {
                        return None;
                    }
                }
                return assemble_evidence_chunks(&parts).map(Value::String);
            }
            if parts.len() == 1
                && evidence_own_row(parts[0].row.selector.as_deref().unwrap_or(""), selector)
            {
                let value = parts[0].row.value.as_ref()?;
                if !evidence_is_preview(parts[0].partial, value) {
                    return Some(value.clone());
                }
                continue;
            }

            let prefix = if selector == "/" {
                "/".to_owned()
            } else {
                format!("{selector}/")
            };
            let mut tokens = Vec::with_capacity(parts.len());
            let mut values = Vec::with_capacity(parts.len());
            for part in parts {
                let sel = part.row.selector.as_deref()?;
                let token = sel.strip_prefix(&prefix)?;
                if token.contains('/') || part.row.text.is_some() {
                    return None;
                }
                let mut val = part.row.value?;
                if part.partial && evidence_narrowable(&val) {
                    val = self.read_evidence_value(ref_id, sel, &val, depth + 1)?;
                }
                tokens.push(token.to_owned());
                values.push(val);
            }
            if evidence_is_array(preview, &tokens) {
                return Some(Value::Array(values));
            }
            let mut obj = Map::with_capacity(tokens.len());
            for (token, val) in tokens.into_iter().zip(values) {
                obj.insert(unescape_json_pointer_token(&token), val);
            }
            return Some(Value::Object(obj));
        }
        None
    }

    fn read_evidence_object(&self, ref_id: &str) -> Option<Map<String, Value>> {
        let parts = self.read_evidence_parts(ref_id, "/", EVIDENCE_READ_BUDGETS[0])?;
        if parts.is_empty() {
            return None;
        }
        if parts.iter().all(|p| p.row.text.is_some()) {
            let text = assemble_evidence_chunks(&parts)?;
            return serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| match v {
                    Value::Object(map) => Some(map),
                    _ => None,
                });
        }
        if parts.len() == 1 {
            let sel = parts[0].row.selector.as_deref().unwrap_or("");
            if (sel.is_empty() || sel == "/")
                && let Some(Value::Object(map)) = &parts[0].row.value
            {
                if parts[0].partial {
                    return None;
                }
                return Some(map.clone());
            }
        }

        let mut out = Map::new();
        for part in parts {
            let Some(sel) = part.row.selector.as_deref() else {
                continue;
            };
            let Some(token) = sel.strip_prefix('/') else {
                continue;
            };
            if token.is_empty() || token.contains('/') {
                continue;
            }
            let Some(mut val) = part.row.value else {
                continue;
            };
            if part.partial && evidence_narrowable(&val) {
                val = self.read_evidence_value(ref_id, sel, &val, 1)?;
            }
            out.insert(unescape_json_pointer_token(token), val);
        }
        if out.is_empty() { None } else { Some(out) }
    }
}
