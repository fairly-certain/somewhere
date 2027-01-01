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
use crate::exec_output::{EvidenceHydrator, artifact_matches, parse_exec_stream_field};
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
        if part.partial || part.row.value.is_some() {
            return None;
        }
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
    if numbered != 0 && numbered != chunks.len() {
        return None;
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

fn output_matches(result: &Value, id: &str, output: &Map<String, Value>) -> bool {
    let Some(entries) = result.get("artifacts") else {
        // Older daemons only returned a pointer.
        return true;
    };
    let Some(entries) = entries.as_array() else {
        return false;
    };
    if let Some(entry) = entries
        .iter()
        .find(|row| row.get("ref").and_then(Value::as_str) == Some(id))
    {
        return serde_json::to_string(output)
            .is_ok_and(|body| artifact_matches(&body, None, Some(entry)));
    }
    // Old references had no content digest or byte count.
    entries.iter().any(|entry| {
        entry.get("reference").and_then(Value::as_str) == Some(id)
            && entry.get("content").is_none()
            && entry.get("bytes").is_none()
    })
}

impl Inner {
    /// Resolve whole output first, then any stream stubs it contains. The GET
    /// already decoded the document. Inline results need no further I/O or parsing.
    pub(crate) fn hydrate_output_artifact(
        &self,
        op: &mut OperationRecord,
        mut doc: Value,
        max_bytes: usize,
    ) {
        let Some(result) = doc.get("result") else {
            return;
        };
        if !result.get("output_artifact").is_some_and(Value::is_string)
            && !["stdout", "stderr"]
                .iter()
                .any(|field| result.get(field).is_some_and(Value::is_object))
        {
            return;
        }
        // A fresh client can read an operation before it negotiates a daemon.
        // On a carried read, establish the local identity before consulting evidence.
        if doc.pointer("/delegation/via").is_some_and(Value::is_string) {
            let Ok(local) = self.session.daemon(self.now()) else {
                return;
            };
            if op.authority.as_deref() != Some(local.id.as_str()) {
                return;
            }
        } else if let Some(authority) = op.authority.as_deref()
            && self
                .session
                .current()
                .is_some_and(|local| local.id != authority)
        {
            return;
        }
        let mut changed = self.merge_output_artifact(&mut doc, max_bytes);
        changed |= self.hydrate_bulk_members(&mut doc, max_bytes);
        if !changed {
            return;
        }

        let Ok(updated_body) = serde_json::to_string(&doc) else {
            return;
        };
        if let Ok(updated_op) = operation_record(updated_body) {
            *op = updated_op;
        }
    }

    /// Rebuilds `result` from the whole-document `output_artifact` pointer, when it is present
    /// and readable. Answers whether `doc` changed.
    fn merge_output_artifact(&self, doc: &mut Value, max_bytes: usize) -> bool {
        let Some(ref_id) = doc
            .get("result")
            .and_then(Value::as_object)
            .and_then(|r| r.get("output_artifact"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s == s.trim())
        else {
            return false;
        };
        let Some(output) = self.read_evidence_object(ref_id, max_bytes) else {
            return false;
        };
        if output.is_empty() || !output_matches(&doc["result"], ref_id, &output) {
            return false;
        }
        let Some(result_map) = doc.get_mut("result").and_then(Value::as_object_mut) else {
            return false;
        };
        merge_spilled_output(result_map, output);
        true
    }

    /// Only stream fields are eligible. On a failed read keep the pointer intact so
    /// consumers can report the artifact that was unavailable.
    fn hydrate_bulk_members(&self, doc: &mut Value, max_bytes: usize) -> bool {
        let Some(result) = doc.get_mut("result") else {
            return false;
        };
        let reader = EvidenceHydrator {
            inner: self,
            max_bytes,
        };
        let mut changed = false;
        for field in ["stdout", "stderr"] {
            if result.get(field).is_some_and(Value::is_object)
                && let Ok(text) = parse_exec_stream_field(result, field, Some(&reader))
                && let Some(slot) = result.get_mut(field)
            {
                *slot = Value::String(text);
                changed = true;
            }
        }
        changed
    }

    fn read_evidence_parts(
        &self,
        ref_id: &str,
        selector: &str,
        budget: usize,
        max_bytes: usize,
    ) -> Option<Vec<EvidencePart>> {
        let normalized = if selector.is_empty() { "/" } else { selector };
        let page_budget = budget.min(max_bytes);
        if page_budget == 0 {
            return None;
        }
        let mut parts = Vec::new();
        let mut continuation = String::new();
        let mut accumulated_bytes = 0usize;

        let headers = self.context_headers();
        let extra: Vec<_> = headers
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        for _ in 0..EVIDENCE_PAGE_LIMIT {
            let mut target = format!(
                "/v1/views/evidence?rows=1000&bytes={page_budget}&ref={}&selector={}",
                escape(ref_id),
                escape(normalized)
            );
            if !continuation.is_empty() {
                target.push_str("&cursor=");
                target.push_str(&escape(&continuation));
            }
            let (response, _) = self
                .session
                .json_with_headers("GET", &target, None, &extra)
                .ok()?;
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
                let row_bytes = row.text.as_ref().map_or(0, String::len);
                accumulated_bytes = accumulated_bytes.saturating_add(row_bytes);
                if accumulated_bytes > max_bytes {
                    return None;
                }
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
        max_bytes: usize,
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
                val = self.read_evidence_value(ref_id, sel, &val, depth + 1, max_bytes)?;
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

    pub(crate) fn read_evidence_value(
        &self,
        ref_id: &str,
        selector: &str,
        preview: &Value,
        depth: usize,
        max_bytes: usize,
    ) -> Option<Value> {
        if depth > EVIDENCE_DEPTH_LIMIT {
            return None;
        }
        for budget in EVIDENCE_READ_BUDGETS {
            let parts = self.read_evidence_parts(ref_id, selector, budget, max_bytes)?;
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
                    if !evidence_own_row(part.row.selector.as_deref()?, selector) {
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

            return self.decode_evidence_members(
                ref_id,
                selector,
                parts,
                Some(preview),
                depth,
                max_bytes,
            );
        }
        None
    }

    fn read_evidence_object(&self, ref_id: &str, max_bytes: usize) -> Option<Map<String, Value>> {
        let parts = self.read_evidence_parts(ref_id, "/", EVIDENCE_READ_BUDGETS[0], max_bytes)?;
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

        match self.decode_evidence_members(ref_id, "/", parts, None, 0, max_bytes)? {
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
    fn a_changed_or_unlisted_whole_spill_cannot_replace_the_pointer() {
        let mut output = Map::from_iter([("status".to_owned(), json!(7))]);
        let body = r#"{"status":7}"#;
        let digest = sw_digest::digest::<sw_digest::Payload>(body).expect("payload");
        let mut result = json!({"artifacts":[{"ref":"ev_whole", "bytes":body.len(), "content":digest.to_string()}]});
        assert!(output_matches(&result, "ev_whole", &output));
        assert!(!output_matches(&result, "ev_other", &output));
        output.insert("status".into(), json!(0));
        assert!(!output_matches(&result, "ev_whole", &output));
        output.insert("status".into(), json!(7));
        result["artifacts"][0]["bytes"] = json!(1);
        assert!(!output_matches(&result, "ev_whole", &output));
    }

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

    #[test]
    fn evidence_chunks_must_be_complete_and_contiguous() {
        let part = |offset, partial| EvidencePart {
            row: EvidenceRow {
                text: Some("λ".into()),
                selector: Some("/stdout".into()),
                offset,
                value: None,
            },
            partial,
        };
        let first = || part(Some(0), false);
        assert_eq!(
            assemble_evidence_chunks(&[part(Some(2), false), first()]).as_deref(),
            Some("λλ")
        );
        for bad in [
            part(Some(3), false),
            part(Some(1), false),
            part(None, false),
            part(Some(2), true),
        ] {
            assert_eq!(assemble_evidence_chunks(&[first(), bad]), None);
        }
    }

    #[test]
    fn fresh_client_never_reads_carried_artifacts_from_local_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("sw.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let daemon = include_str!("../../../contract/samples/kernel-view-daemon.json");
        let mut sample: Value = serde_json::from_str(include_str!(
            "../../../contract/samples/kernel-operation-start-settled.json"
        ))
        .unwrap();
        let id = sample["id"].as_str().unwrap().to_owned();
        let local = "dmn_00000000000000000000000001";
        sample["authority"]["daemon"] = json!("dmn_00000000000000000000000002");
        sample["delegation"] = json!({"kind":"proxy", "via":local});
        sample["capability"] = json!(sw_names::MACHINE_EXEC_V1);
        sample["result"] = json!({"stdout":{"ref":"ev_same_local_id"}});
        let body = sample.to_string();
        let server = std::thread::spawn(move || {
            // The final raw read is a barrier. A local evidence lookup, even one
            // whose error the best-effort hydrator ignores, must fail this test.
            for (expected, answer) in [
                ("/v1/operations/", body.as_str()),
                ("/v1/daemon", daemon),
                ("/v1/operations/", body.as_str()),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                let path = request.split_whitespace().nth(1).unwrap();
                assert!(path.starts_with(expected), "unexpected request {path}");
                for line in reader.lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len()).unwrap();
            }
        });
        let core = crate::Core::new(default_config(
            sock.to_string_lossy().into_owned(),
            dir.path().join("store.db").to_string_lossy().into_owned(),
            "test-client".into(),
        ))
        .unwrap();
        assert!(core.inner.session.current().is_none());
        let op = core.operation(id.clone()).unwrap();
        assert_eq!(core.inner.session.current().unwrap().id, local);
        assert_eq!(op.body, core.operation_raw(id).unwrap().body);
        server.join().unwrap();
    }

    #[test]
    fn hydrate_output_artifact_rehydrates_nested_bulk_member_stubs() {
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
        let out = format!("HEAD-{}-TAIL", "S".repeat(3_500));
        let err = format!("ERR-{}-END", "E".repeat(2_600));
        let out_srv = out.clone();
        let err_srv = err.clone();

        let server = std::thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let target = line.split_whitespace().nth(1).unwrap_or("").to_string();
                let mut saw_context = false;
                loop {
                    let mut hdr = String::new();
                    reader.read_line(&mut hdr).unwrap();
                    saw_context |= hdr.trim().eq_ignore_ascii_case("X-Sw-Context: project");
                    if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
                        break;
                    }
                }
                assert!(saw_context, "missing context on {target}");
                let body_val = if target.starts_with("/v1/operations/") {
                    let mut b = sample.clone();
                    b["capability"] = json!(sw_names::MACHINE_EXEC_V1);
                    b["result"] = json!({
                        "summary": "bulk spilled",
                        "stdout": {
                            "artifact": "ev_out_1",
                            "omitted_bytes": out_srv.len(),
                            "selector": "/stdout"
                        },
                        "stderr": {"ref": "ev_err_1"},
                        "ticket": {"ref":"ev_other_1"},
                        "truncated": true
                    });
                    b
                } else if target.contains("selector=%2Fstdout") {
                    assert!(target.contains("ref=ev_out_1"));
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:21",
                        "rows": [{"selector": "/stdout", "value": out_srv}]
                    })
                } else if target.contains("selector=%2Fstderr") {
                    assert!(target.contains("ref=ev_err_1"));
                    json!({
                        "contract_version": sw_contract::CONTRACT_VERSION,
                        "cursor": "dmn_t:1:22",
                        "rows": [{"selector": "/stderr", "value": err_srv}]
                    })
                } else {
                    panic!("unexpected evidence request {target}");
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

        core.set_context(Some("project".into())).unwrap();
        let hydrated = core.operation(op_id).unwrap();
        let json_val: Value = serde_json::from_str(&hydrated.body).unwrap();
        assert_eq!(json_val["result"]["stdout"], out);
        assert_eq!(json_val["result"]["stderr"], err);
        // A reference in an unrelated member stays untouched.
        assert_eq!(json_val["result"]["ticket"], json!({"ref":"ev_other_1"}));
        assert_eq!(json_val["result"]["truncated"], true);

        server.join().unwrap();
    }
}
