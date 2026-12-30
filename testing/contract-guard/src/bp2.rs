//! Bundle Protocol 2 corpus guard rules (`P1`–`P6`).
//!
//! Verifies the published data-only `contract/bp2/` corpus against repository sources:
//! - `P1`: exact set equality between `frames.json` methods and `Method` enum variants.
//! - `P2`: NDJSON framing bounds/exclusivity and `index.json` canonical SHA-256 digest.
//! - `P3`: `Detail` struct and error frames match `contract/openapi.yaml`'s `ErrorDetail`.
//! - `P4`: bidirectional set equality of `reasons.json` against BP2 `SW_*` reason definitions.
//! - `P5`: every non-test `"sw.<key>"` literal across Rust/TS surfaces is listed in `metadata.json`
//!   (and zero bare `"sw.ttl"`).
//! - `P6`: every role manifest in `contract/bp2/manifest.json` validates schema digest, `caps`,
//!   `IngressActuator` separation, and recognized `BundleManifest` + extension keys.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

use crate::GuardError;
use crate::bp2_ast::{
    extract_detail_fields, extract_method_enum_names, extract_reason_all, extract_wire_reasons,
};
use crate::bp2_manifest::{check_p5, check_p6};
use crate::model::{Finding, Severity};

/// Rules evaluated by the BP2 corpus checker.
pub const RULES: &[&str] = &["P1", "P2", "P3", "P4", "P5", "P6"];

const CORPUS_DIR: &str = "contract/bp2";
const MAX_FRAME_BYTES: usize = 4 << 20;
const REQUIRED_FILES: &[&str] = &[
    "frames.json",
    "manifest.json",
    "metadata.json",
    "reasons.json",
    "wire.md",
];

fn read_text(path: &Path) -> Result<String, GuardError> {
    std::fs::read_to_string(path).map_err(|source| GuardError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_json(path: &Path) -> Result<Value, GuardError> {
    let text = read_text(path)?;
    serde_json::from_str(&text)
        .map_err(|e| GuardError::JsonParse(format!("{}: {e}", path.display())))
}

/// Computes the canonical `contract/bp2/index.json` SHA-256 digest over corpus files.
pub fn compute_corpus_digest(bp2_dir: &Path, files: &[String]) -> Result<String, GuardError> {
    let mut sorted = files.to_vec();
    sorted.sort();
    let mut per_file = BTreeMap::new();
    for name in &sorted {
        let bytes = std::fs::read(bp2_dir.join(name)).map_err(|source| GuardError::Io {
            path: bp2_dir.join(name),
            source,
        })?;
        let file_digest = format!("sha256:{}", sw_digest::sha256_hex(&bytes));
        per_file.insert(name.as_str(), file_digest);
    }
    let map_json = serde_json::to_string(&per_file)
        .map_err(|e| GuardError::JsonParse(format!("corpus digest map: {e}")))?;
    let canon =
        sw_digest::canonicalize(&map_json).map_err(|e| GuardError::Canonical(e.to_string()))?;
    Ok(format!(
        "sha256:{}",
        sw_digest::sha256_hex(canon.as_bytes())
    ))
}

/// Runs BP2 rules `P1`–`P6` against `root`.
pub fn check(root: &Path) -> Result<Vec<Finding>, GuardError> {
    let bp2_dir = root.join(CORPUS_DIR);
    if !bp2_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut findings = Vec::new();
    let frames_val = read_json(&bp2_dir.join("frames.json"))?;
    check_p1(root, &frames_val, &mut findings)?;
    check_p2(&bp2_dir, &frames_val, &mut findings)?;
    check_p3(root, &frames_val, &mut findings)?;
    check_p4(root, &bp2_dir, &frames_val, &mut findings)?;
    check_p5(root, &bp2_dir, &mut findings)?;
    check_p6(&bp2_dir, &mut findings)?;
    Ok(findings)
}

fn check_p1(
    root: &Path,
    frames_val: &Value,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let method_rs = root.join("daemon/bundle/src/method.rs");
    if !method_rs.is_file() {
        return Ok(());
    }
    let enum_methods = extract_method_enum_names(&method_rs)?;
    let mut frame_methods = BTreeSet::new();
    if let Some(arr) = frames_val.get("frames").and_then(Value::as_array) {
        for entry in arr {
            if let Some(m) = entry
                .get("frame")
                .and_then(|f| f.get("method"))
                .and_then(Value::as_str)
            {
                frame_methods.insert(m.to_owned());
            }
        }
    }
    let missing: Vec<_> = enum_methods.difference(&frame_methods).cloned().collect();
    let extra: Vec<_> = frame_methods.difference(&enum_methods).cloned().collect();
    if !missing.is_empty() {
        findings.push(Finding::new(
            "P1",
            "bp2-methods-exact",
            Severity::Error,
            "contract/bp2/frames.json",
            format!("methods missing from frames.json: {}", missing.join(", ")),
        ));
    }
    if !extra.is_empty() {
        findings.push(Finding::new(
            "P1",
            "bp2-methods-exact",
            Severity::Error,
            "contract/bp2/frames.json",
            format!("unknown methods in frames.json: {}", extra.join(", ")),
        ));
    }
    Ok(())
}

fn check_p2(
    bp2_dir: &Path,
    frames_val: &Value,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let frames = frames_val
        .get("frames")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            GuardError::JsonParse("contract/bp2/frames.json: missing frames array".into())
        })?;
    for (idx, entry) in frames.iter().enumerate() {
        let Some(frame) = entry.get("frame").and_then(Value::as_object) else {
            findings.push(Finding::new(
                "P2",
                "bp2-ndjson-framing",
                Severity::Error,
                format!("contract/bp2/frames.json#{idx}"),
                "entry is missing object member 'frame'",
            ));
            continue;
        };
        let line = serde_json::to_string(frame)
            .map_err(|e| GuardError::JsonParse(format!("frame #{idx}: {e}")))?;
        if line.contains('\n') || line.contains('\r') {
            findings.push(Finding::new(
                "P2",
                "bp2-ndjson-framing",
                Severity::Error,
                format!("contract/bp2/frames.json#{idx}"),
                "canonical frame serialization contains CR or LF",
            ));
        }
        if line.len() + 1 > MAX_FRAME_BYTES {
            findings.push(Finding::new(
                "P2",
                "bp2-ndjson-framing",
                Severity::Error,
                format!("contract/bp2/frames.json#{idx}"),
                format!(
                    "frame length {} + 1 exceeds MAX_FRAME {MAX_FRAME_BYTES}",
                    line.len()
                ),
            ));
        }
        if frame.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            findings.push(Finding::new(
                "P2",
                "bp2-ndjson-framing",
                Severity::Error,
                format!("contract/bp2/frames.json#{idx}"),
                "jsonrpc must equal \"2.0\"",
            ));
        }
        let has_id = frame.contains_key("id");
        let has_method = frame.contains_key("method");
        let has_result = frame.contains_key("result");
        let has_error = frame.contains_key("error");
        match (has_id, has_method) {
            (true, true) => {
                if !frame.get("id").is_some_and(Value::is_i64) || has_result || has_error {
                    findings.push(Finding::new(
                        "P2",
                        "bp2-ndjson-framing",
                        Severity::Error,
                        format!("contract/bp2/frames.json#{idx}"),
                        "request must have integer id, method, and neither result nor error",
                    ));
                }
            }
            (false, true) => {
                if has_result || has_error {
                    findings.push(Finding::new(
                        "P2",
                        "bp2-ndjson-framing",
                        Severity::Error,
                        format!("contract/bp2/frames.json#{idx}"),
                        "notification must not carry result or error",
                    ));
                }
            }
            (true, false) => {
                if !frame.get("id").is_some_and(Value::is_i64) || has_result == has_error {
                    findings.push(Finding::new(
                        "P2",
                        "bp2-ndjson-framing",
                        Severity::Error,
                        format!("contract/bp2/frames.json#{idx}"),
                        "response must have integer id and exactly one of result or error",
                    ));
                }
            }
            (false, false) => findings.push(Finding::new(
                "P2",
                "bp2-ndjson-framing",
                Severity::Error,
                format!("contract/bp2/frames.json#{idx}"),
                "frame must have id or method",
            )),
        }
    }

    let index_path = bp2_dir.join("index.json");
    let index = read_json(&index_path)?;
    if index.get("protocol").and_then(Value::as_i64) != Some(2)
        || index.get("min").and_then(Value::as_i64) != Some(1)
    {
        findings.push(Finding::new(
            "P2",
            "bp2-ndjson-framing",
            Severity::Error,
            "contract/bp2/index.json",
            "index.json must declare protocol=2 and min=1",
        ));
    }
    if index.get("frames").and_then(Value::as_u64) != Some(frames.len() as u64) {
        findings.push(Finding::new(
            "P2",
            "bp2-ndjson-framing",
            Severity::Error,
            "contract/bp2/index.json",
            format!(
                "index.json frames count does not match frames.json ({})",
                frames.len()
            ),
        ));
    }
    let files: Vec<String> = index
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let file_set: BTreeSet<&str> = files.iter().map(String::as_str).collect();
    for req in REQUIRED_FILES {
        if !file_set.contains(req) {
            findings.push(Finding::new(
                "P2",
                "bp2-ndjson-framing",
                Severity::Error,
                "contract/bp2/index.json",
                format!("index.json files missing required entry {req}"),
            ));
        }
    }
    let actual_digest = compute_corpus_digest(bp2_dir, &files)?;
    let recorded_digest = index.get("digest").and_then(Value::as_str).unwrap_or("");
    if actual_digest != recorded_digest {
        findings.push(Finding::new(
            "P2",
            "bp2-ndjson-framing",
            Severity::Error,
            "contract/bp2/index.json",
            format!(
                "corpus digest mismatch: index has {recorded_digest}, computed {actual_digest}"
            ),
        ));
    }
    Ok(())
}

fn extract_wire_error_extensions(root: &Path) -> Result<BTreeSet<String>, GuardError> {
    let wire_md = root.join(CORPUS_DIR).join("wire.md");
    if !wire_md.is_file() {
        return Ok(BTreeSet::new());
    }
    let text = read_text(&wire_md)?;
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line
            .trim()
            .strip_prefix("- Documented BP2 `ErrorDetail.code` extensions:")
        {
            let mut in_quote = false;
            let mut cur = String::new();
            for ch in rest.chars() {
                if ch == '"' {
                    if in_quote && !cur.is_empty() {
                        out.insert(std::mem::take(&mut cur));
                    }
                    in_quote = !in_quote;
                } else if in_quote {
                    cur.push(ch);
                }
            }
        }
    }
    Ok(out)
}

fn check_p3(
    root: &Path,
    frames_val: &Value,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let openapi_path = root.join("contract/openapi.yaml");
    let frame_rs = root.join("daemon/bundle/src/frame.rs");
    let mut allowed_codes = extract_wire_error_extensions(root)?;
    if openapi_path.is_file() {
        let yaml = read_text(&openapi_path)?;
        let doc: Value = serde_saphyr::from_str(&yaml)
            .map_err(|e| GuardError::YamlParse(format!("contract/openapi.yaml: {e}")))?;
        let ed = doc.pointer("/components/schemas/ErrorDetail");
        let req_ok = ed
            .and_then(|v| v.get("required"))
            .and_then(Value::as_array)
            .is_some_and(|r| {
                let names: BTreeSet<&str> = r.iter().filter_map(Value::as_str).collect();
                names.contains("code") && names.contains("message")
            });
        let prov_ok = ed
            .and_then(|v| v.pointer("/properties/provider/properties"))
            .and_then(Value::as_object)
            .is_some_and(|p| {
                p.contains_key("action")
                    && p.contains_key("resource")
                    && p.contains_key("constraint")
            });
        if !req_ok || !prov_ok {
            findings.push(Finding::new(
                "P3",
                "bp2-detail-matches-contract",
                Severity::Error,
                "contract/openapi.yaml",
                "ErrorDetail must require [code, message] and nest provider.{action,resource,constraint}",
            ));
        }
        let error_code_enum = doc
            .pointer("/components/schemas/ErrorCode/enum")
            .and_then(Value::as_array);
        match error_code_enum {
            Some(arr) if !arr.is_empty() => {
                allowed_codes.extend(arr.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            _ => findings.push(Finding::new(
                "P3",
                "bp2-detail-matches-contract",
                Severity::Error,
                "contract/openapi.yaml",
                "ErrorCode.enum must be a non-empty array",
            )),
        }
    }
    if frame_rs.is_file() {
        let fields = extract_detail_fields(&frame_rs)?;
        let (detail, provider_detail) = (fields.detail, fields.provider_detail);
        let expected_detail: BTreeSet<String> = [
            "code",
            "reason",
            "message",
            "hint",
            "retryable",
            "next_action",
            "provider",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let expected_provider: BTreeSet<String> = ["action", "resource", "constraint"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        if detail.as_ref() != Some(&expected_detail) {
            findings.push(Finding::new(
                "P3",
                "bp2-detail-matches-contract",
                Severity::Error,
                "daemon/bundle/src/frame.rs",
                format!(
                    "Detail fields {detail:?} diverge from ErrorDetail contract {expected_detail:?}"
                ),
            ));
        }
        if provider_detail.as_ref() != Some(&expected_provider) {
            findings.push(Finding::new(
                "P3",
                "bp2-detail-matches-contract",
                Severity::Error,
                "daemon/bundle/src/frame.rs",
                format!(
                    "ProviderDetail fields {provider_detail:?} diverge from {expected_provider:?}"
                ),
            ));
        }
    }
    if let Some(frames) = frames_val.get("frames").and_then(Value::as_array) {
        for (idx, entry) in frames.iter().enumerate() {
            let Some(data) = entry
                .pointer("/frame/error/data")
                .and_then(Value::as_object)
            else {
                continue;
            };
            let code = data.get("code").and_then(Value::as_str).unwrap_or("");
            if !allowed_codes.contains(code) {
                findings.push(Finding::new(
                    "P3",
                    "bp2-detail-matches-contract",
                    Severity::Error,
                    format!("contract/bp2/frames.json#{idx}"),
                    format!(
                        "error.data.code {code:?} is not in OpenAPI ErrorCode or documented BP2 extensions in wire.md"
                    ),
                ));
            }
            for flat in ["action", "resource", "constraint"] {
                if data.contains_key(flat) {
                    findings.push(Finding::new(
                        "P3",
                        "bp2-detail-matches-contract",
                        Severity::Error,
                        format!("contract/bp2/frames.json#{idx}"),
                        format!(
                            "flat error.data.{flat} is forbidden; nest under error.data.provider"
                        ),
                    ));
                }
            }
            if !data.get("reason").is_some_and(Value::is_string)
                || !data.get("message").is_some_and(Value::is_string)
            {
                findings.push(Finding::new(
                    "P3",
                    "bp2-detail-matches-contract",
                    Severity::Error,
                    format!("contract/bp2/frames.json#{idx}"),
                    "error.data must include string reason and message",
                ));
            }
            if let Some(prov) = data.get("provider").and_then(Value::as_object) {
                for key in prov.keys() {
                    if !matches!(key.as_str(), "action" | "resource" | "constraint") {
                        findings.push(Finding::new(
                            "P3",
                            "bp2-detail-matches-contract",
                            Severity::Error,
                            format!("contract/bp2/frames.json#{idx}"),
                            format!("unexpected error.data.provider.{key}"),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn check_p4(
    root: &Path,
    bp2_dir: &Path,
    frames_val: &Value,
    findings: &mut Vec<Finding>,
) -> Result<(), GuardError> {
    let error_rs = root.join("core/compute/src/error.rs");
    let transfer_rs = root.join("core/compute/src/transfer.rs");
    let wire_rs = root.join("daemon/bundle/src/wire.rs");
    if !error_rs.is_file() || !transfer_rs.is_file() || !wire_rs.is_file() {
        return Ok(());
    }
    let mut source_reasons = extract_reason_all(&error_rs)?;
    source_reasons.extend(extract_reason_all(&transfer_rs)?);
    source_reasons.extend(extract_wire_reasons(&wire_rs)?);

    let reasons_val = read_json(&bp2_dir.join("reasons.json"))?;
    let mut corpus_reasons = BTreeSet::new();
    for entry in reasons_val
        .get("reasons")
        .and_then(Value::as_array)
        .unwrap_or(&Vec::new())
    {
        let Some(name) = entry.get("reason").and_then(Value::as_str) else {
            findings.push(Finding::new(
                "P4",
                "bp2-reasons-closed",
                Severity::Error,
                "contract/bp2/reasons.json",
                "reason entry missing string 'reason' field",
            ));
            continue;
        };
        let class = entry.get("class").and_then(Value::as_str).unwrap_or("");
        if !matches!(class, "Permanent" | "Transient")
            || !entry.get("retryable").is_some_and(Value::is_boolean)
        {
            findings.push(Finding::new(
                "P4",
                "bp2-reasons-closed",
                Severity::Error,
                "contract/bp2/reasons.json",
                format!(
                    "{name}: must declare class in {{Permanent, Transient}} and boolean retryable"
                ),
            ));
        }
        corpus_reasons.insert(name.to_owned());
    }

    let missing: Vec<_> = source_reasons
        .difference(&corpus_reasons)
        .cloned()
        .collect();
    let stale: Vec<_> = corpus_reasons
        .difference(&source_reasons)
        .cloned()
        .collect();
    if !missing.is_empty() {
        findings.push(Finding::new(
            "P4",
            "bp2-reasons-closed",
            Severity::Error,
            "contract/bp2/reasons.json",
            format!("BP2 reasons missing from corpus: {}", missing.join(", ")),
        ));
    }
    if !stale.is_empty() {
        findings.push(Finding::new(
            "P4",
            "bp2-reasons-closed",
            Severity::Error,
            "contract/bp2/reasons.json",
            format!(
                "stale BP2 reasons not defined in source: {}",
                stale.join(", ")
            ),
        ));
    }
    if let Some(frames) = frames_val.get("frames").and_then(Value::as_array) {
        for (idx, entry) in frames.iter().enumerate() {
            let Some(data) = entry
                .pointer("/frame/error/data")
                .and_then(Value::as_object)
            else {
                continue;
            };
            let reason = data.get("reason").and_then(Value::as_str).unwrap_or("");
            if !corpus_reasons.contains(reason) {
                findings.push(Finding::new(
                    "P4",
                    "bp2-reasons-closed",
                    Severity::Error,
                    format!("contract/bp2/frames.json#{idx}"),
                    format!(
                        "error.data.reason {reason:?} is not listed in contract/bp2/reasons.json"
                    ),
                ));
            }
        }
    }
    Ok(())
}
