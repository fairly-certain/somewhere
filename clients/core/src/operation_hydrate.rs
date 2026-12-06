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

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize)]
struct EvidenceRow {
    #[serde(default)]
    selector: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_value")]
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

    fn decode_evidence_members(
        &self,
        ref_id: &str,
        selector: &str,
        parts: Vec<EvidencePart>,
        preview: Option<&Value>,
        depth: usize,
    ) -> Option<Value> {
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
            if (selector == prefix && token.is_empty())
                || token.contains('/')
                || part.row.text.is_some()
            {
                return None;
            }
            let mut val = part.row.value?;
            if part.partial && evidence_narrowable(&val) {
                val = self.read_evidence_value(ref_id, sel, &val, depth + 1)?;
            }
            tokens.push(token.to_owned());
            values.push(val);
        }
        if let Some(prev) = preview
            && evidence_is_array(prev, &tokens)
        {
            return Some(Value::Array(values));
        }
        let mut obj = Map::with_capacity(tokens.len());
        for (token, val) in tokens.into_iter().zip(values) {
            obj.insert(unescape_json_pointer_token(&token), val);
        }
        Some(Value::Object(obj))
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

            return self.decode_evidence_members(ref_id, selector, parts, Some(preview), depth);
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

        match self.decode_evidence_members(ref_id, "/", parts, None, 0)? {
            Value::Object(map) if !map.is_empty() => Some(map),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    use serde_json::json;

    use super::*;
    use crate::core::default_config;

    #[test]
    fn merge_spilled_output_relocates_all_reserved_envelope_keys() {
        let mut envelope = json!({
            "state": "succeeded",
            "summary": "envelope summary",
            "artifacts": [{"reference": "ev_1"}],
            "output_artifact": "ev_1",
            "_output": {"last_entry": "prior"}
        })
        .as_object()
        .unwrap()
        .clone();

        let output = json!({
            "stdout": "ok",
            "state": "verb-state",
            "summary": "verb-summary",
            "artifacts": ["user-art"],
            "error": "verb-error",
            "last_entry": "verb-entry",
            "sealed": true,
            "output_artifact": "user-ptr",
            "diagnostic_artifact": "user-diag",
            "_output": "user-stash"
        })
        .as_object()
        .unwrap()
        .clone();

        merge_spilled_output(&mut envelope, output);
        let merged = Value::Object(envelope);

        assert!(merged.get("output_artifact").is_none());
        assert_eq!(merged["state"], "succeeded");
        assert_eq!(merged["summary"], "envelope summary");
        assert_eq!(merged["artifacts"], json!([{"reference": "ev_1"}]));
        assert_eq!(merged["stdout"], "ok");
        assert_eq!(merged["_output"]["state"], "verb-state");
        assert_eq!(merged["_output"]["summary"], "verb-summary");
        assert_eq!(merged["_output"]["artifacts"], json!(["user-art"]));
        assert_eq!(merged["_output"]["error"], "verb-error");
        assert_eq!(merged["_output"]["last_entry"], "verb-entry");
        assert_eq!(merged["_output"]["sealed"], true);
        assert_eq!(merged["_output"]["output_artifact"], "user-ptr");
        assert_eq!(merged["_output"]["diagnostic_artifact"], "user-diag");
        assert_eq!(merged["_output"]["_output"], "user-stash");
    }

    #[test]
    fn hydrate_output_artifact_unescapes_json_pointer_keys_and_leaves_truncated_intact() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sw.sock");
        let store = dir.path().join("store.db");
        let listener = UnixListener::bind(&sock).unwrap();

        let sample_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-operation-start-settled.json"
        );
        let sample: Value =
            serde_json::from_str(&std::fs::read_to_string(sample_path).unwrap()).unwrap();
        let op_id = sample["id"].as_str().unwrap().to_string();
        let full_text = format!("{}{}", "A".repeat(5000), "B".repeat(5000));
        let full_text_srv = full_text.clone();
        let sample_clone = sample.clone();

        // Pass 1: 4 requests (op GET, root "/", /dir~1file~01 page 1, page 2).
        // Pass 2: 3 requests (op GET, root "/", /dir~1file~01 stuck continuation).
        let server = std::thread::spawn(move || {
            for idx in 0..7 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).unwrap();
                    if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                        break;
                    }
                }
                let body_val = if target.starts_with("/v1/operations/") {
                    let mut b = sample_clone.clone();
                    b["result"] = json!({
                        "summary": "spilled",
                        "output_artifact": "ev_ptr_1",
                        "artifacts": [{"reference": "ev_ptr_1"}]
                    });
                    b
                } else if target.contains("selector=%2Fdir~1file~01")
                    && target.contains("cursor=p2")
                {
                    if idx < 4 {
                        json!({
                            "contract_version": sw_contract::CONTRACT_VERSION,
                            "cursor": "dmn_t:1:12",
                            "rows": [{"selector": "/dir~1file~01", "offset": 5000, "text": &full_text_srv[5000..]}]
                        })
                    } else {
                        json!({
                            "contract_version": sw_contract::CONTRACT_VERSION,
                            "cursor": "dmn_t:1:22",
                            "rows": [],
                            "omissions": {"continuation": "p2", "detail": "Parts of ev_ptr_1 past the budget; read on from the continuation."}
                        })
                    }
                } else if target.contains("selector=%2Fdir~1file~01") {
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:11",
                        "rows": [{"selector": "/dir~1file~01", "offset": 0, "text": &full_text_srv[..5000]}],
                        "omissions": {"continuation": "p2", "detail": "Parts of ev_ptr_1 past the budget; read on from the continuation."}
                    })
                } else {
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:10",
                        "coverage": [{"source": "evidence", "complete": false}],
                        "omissions": {"bytes": 2000, "detail": "Inline evidence exceeded the 8192-byte budget"},
                        "rows": [
                            {"selector": "/dir~1file~01", "value": "A...[truncated]...B"}
                        ]
                    })
                };
                let body = body_val.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let core = crate::Core::new(default_config(
            sock.to_string_lossy().into_owned(),
            store.to_string_lossy().into_owned(),
            "test-client".into(),
        ))
        .unwrap();

        let ok = core.operation(op_id.clone()).unwrap();
        let ok_json: Value = serde_json::from_str(&ok.body).unwrap();
        assert_eq!(ok_json["result"]["dir/file~1"], full_text);
        assert!(ok_json["result"].get("output_artifact").is_none());

        let intact = core.operation(op_id).unwrap();
        let intact_json: Value = serde_json::from_str(&intact.body).unwrap();
        assert_eq!(intact_json["result"]["output_artifact"], "ev_ptr_1");
        assert!(intact_json["result"].get("dir/file~1").is_none());

        server.join().unwrap();
    }

    #[test]
    fn hydrate_output_artifact_preserves_null_members_and_nested_empty_keys() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sw.sock");
        let store = dir.path().join("store.db");
        let listener = UnixListener::bind(&sock).unwrap();

        let sample_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contract/samples/kernel-operation-start-settled.json"
        );
        let sample: Value =
            serde_json::from_str(&std::fs::read_to_string(sample_path).unwrap()).unwrap();
        let op_id = sample["id"].as_str().unwrap().to_string();
        let big_empty_val = format!("{}{}", "N".repeat(5000), "M".repeat(5000));
        let big_empty_srv = big_empty_val.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).unwrap();
                    if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                        break;
                    }
                }
                let body_val = if target.starts_with("/v1/operations/") {
                    let mut b = sample.clone();
                    b["result"] = json!({
                        "summary": "spilled",
                        "output_artifact": "ev_null_1",
                        "artifacts": [{"reference": "ev_null_1"}]
                    });
                    b
                } else if target.contains("selector=%2Fstdout") {
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:14",
                        "rows": [{"selector": "/stdout", "value": "ok"}]
                    })
                } else if target.contains("selector=%2Fouter%2F") {
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:13",
                        "rows": [{"selector": "/outer/", "offset": 0, "text": big_empty_srv}]
                    })
                } else if target.contains("selector=%2Fouter") {
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:12",
                        "coverage": [{"source": "evidence", "complete": false}],
                        "omissions": {"bytes": 1000, "detail": "Inline evidence exceeded the 8192-byte budget"},
                        "rows": [
                            {"selector": "/outer/", "value": "N...[truncated]...M"},
                            {"selector": "/outer/inner", "value": 1}
                        ]
                    })
                } else {
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:11",
                        "coverage": [{"source": "evidence", "complete": false}],
                        "omissions": {"bytes": 1000, "detail": "Inline evidence exceeded the 8192-byte budget"},
                        "rows": [
                            {"selector": "/stdout", "value": "ok"},
                            {"selector": "/error", "value": null},
                            {"selector": "/nullable", "value": null},
                            {"selector": "/outer", "value": {"": "N...[truncated]...M", "inner": 1}}
                        ]
                    })
                };
                let body = body_val.to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
                stream.flush().unwrap();
            }
        });

        let core = crate::Core::new(default_config(
            sock.to_string_lossy().into_owned(),
            store.to_string_lossy().into_owned(),
            "test-client".into(),
        ))
        .unwrap();

        let hydrated = core.operation(op_id).unwrap();
        let json_val: Value = serde_json::from_str(&hydrated.body).unwrap();
        assert_eq!(json_val["result"]["stdout"], "ok");
        assert_eq!(json_val["result"]["nullable"], Value::Null);
        assert_eq!(json_val["result"]["_output"]["error"], Value::Null);
        assert_eq!(json_val["result"]["outer"][""], big_empty_val);
        assert_eq!(json_val["result"]["outer"]["inner"], 1);
        assert!(json_val["result"].get("output_artifact").is_none());

        server.join().unwrap();
    }
}
