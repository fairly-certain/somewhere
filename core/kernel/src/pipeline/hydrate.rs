//! Result output hydration from SQLite `artifacts`, both unbounded (for composite
//! resumption) and bounded (for server-side HTTP `?hydrate_max_bytes` and MCP results).

use rusqlite::Connection;
use serde_json::Value;

use crate::entry::{ArtifactRef, ResultRecorded};
use crate::error::{Code, Refusal};
use crate::id::EvidenceId;
use crate::kernel::Abort;
use crate::reason;
use crate::state::TerminalKind;

/// Safe upper ceiling for bounded server-side output hydration (16 MiB).
pub const MAX_HYDRATE_BYTES: usize = 16 * 1024 * 1024;

/// Outcome of a bounded result-output hydration attempt.
#[derive(Debug, Clone, PartialEq)]
pub enum HydratedOutput {
    /// Output (top-level and any bulk-spilled members) fit within the byte budget and was
    /// hydrated. `hydrated_bytes` is the total artifact bytes read from SQLite (`0` when
    /// already inline).
    Hydrated {
        output: serde_json::Map<String, Value>,
        hydrated_bytes: usize,
    },
    /// A required artifact exceeded the caller's remaining byte budget; `partial_output`
    /// carries the already-hydrated top-level map (with compact bulk stubs intact) when only a
    /// nested bulk member exceeded budget.
    Oversized {
        reference: EvidenceId,
        bytes: u64,
        partial_output: Option<serde_json::Map<String, Value>>,
    },
    /// A required artifact was missing or unreadable; caller should leave `output_artifact`
    /// intact.
    Unavailable,
}

fn refuse(code: Code, reason: crate::Reason, message: impl Into<String>) -> Abort {
    Abort::Refused(Box::new(Refusal::new(code, reason, message)))
}

/// Finds a bulk-spilled output member's referenced [`EvidenceId`] when `value` carries the
/// canonical spill stub `{"artifact", "omitted_bytes", "selector": "/<member>"}` matching an
/// entry in `artifacts`.
fn spilled_member_ref(
    member: &str,
    value: &Value,
    artifacts: &[ArtifactRef],
) -> Option<EvidenceId> {
    let expected_selector = format!("/{member}");
    let obj = value.as_object()?;
    obj.get("omitted_bytes")?;
    if obj.get("selector").and_then(Value::as_str) != Some(expected_selector.as_str()) {
        return None;
    }
    let reference = obj.get("artifact").and_then(Value::as_str)?;
    artifacts
        .iter()
        .find(|a| a.reference.to_string() == reference)
        .map(|a| a.reference)
}

/// Replaces any bulk-spilled output members (`{"artifact", "omitted_bytes", "selector": "/<m>"}`)
/// referenced in `artifacts` with their full values from the SQLite `artifacts` table.
fn hydrate_spilled_bulk_members(
    conn: &Connection,
    artifacts: &[ArtifactRef],
    map: &mut serde_json::Map<String, Value>,
) -> Result<(), Abort> {
    if artifacts.is_empty() {
        return Ok(());
    }
    let keys: Vec<String> = map.keys().cloned().collect();
    for member in keys {
        let Some(art_ev) = map
            .get(&member)
            .and_then(|val| spilled_member_ref(&member, val, artifacts))
        else {
            continue;
        };
        let art_ref = art_ev.to_string();
        let body: Vec<u8> = conn
            .query_row(
                "SELECT body FROM artifacts WHERE ref = ?1",
                [&art_ref],
                |row| row.get(0),
            )
            .map_err(|_| {
                refuse(
                    Code::Failed,
                    reason::SW_RECOVERY_BLOCKED,
                    format!("retained bulk output artifact {art_ref} for {member} is missing"),
                )
            })?;
        if let Ok(Value::Object(mut whole)) = serde_json::from_slice::<Value>(&body)
            && let Some(full) = whole.remove(&member)
        {
            map.insert(member, full);
        } else {
            return Err(refuse(
                Code::Failed,
                reason::SW_RECOVERY_BLOCKED,
                format!("retained bulk output artifact {art_ref} for {member} is unreadable"),
            ));
        }
    }
    Ok(())
}

/// Hydrates a settled Operation's full JSON object output from SQLite `artifacts` when:
/// - `keeps_evidence` is `true` and the Operation succeeded (the whole document is retained at
///   `result.artifacts[0]`, even when `result.output` carries a non-empty `brief`), OR
/// - `result.output` is empty and a whole-document retained output artifact is present, AND
/// - any bulk-spilled members (`stdout`, `stderr`, etc.) inside the inline or whole-retained
///   document are rehydrated from their referenced bulk artifacts.
///
/// Surfaces missing or corrupt retained output artifacts as `Abort` (`SW_RECOVERY_BLOCKED`)
/// rather than silently returning `{}`.
pub(crate) fn hydrate_result_output(
    conn: &Connection,
    result: &ResultRecorded,
    keeps_evidence: bool,
    native_artifact: Option<&str>,
) -> Result<serde_json::Map<String, Value>, Abort> {
    if keeps_evidence
        && result.state == TerminalKind::Succeeded
        && let Some(first) = result.artifacts.first()
        && result.diagnostic_artifact != Some(first.reference)
    {
        let reference = first.reference.to_string();
        let body: Vec<u8> = conn
            .query_row(
                "SELECT body FROM artifacts WHERE ref = ?1",
                [&reference],
                |row| row.get(0),
            )
            .map_err(|_| {
                refuse(
                    Code::Failed,
                    reason::SW_RECOVERY_BLOCKED,
                    format!("retained evidence output artifact {reference} is missing"),
                )
            })?;
        return match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(mut map)) => {
                hydrate_spilled_bulk_members(conn, &result.artifacts, &mut map)?;
                Ok(map)
            }
            _ => Err(refuse(
                Code::Failed,
                reason::SW_RECOVERY_BLOCKED,
                format!("retained evidence output artifact {reference} is unreadable"),
            )),
        };
    }
    if !result.output.is_empty() {
        let mut map = result.output.clone();
        hydrate_spilled_bulk_members(conn, &result.artifacts, &mut map)?;
        return Ok(map);
    }
    if let Some(out_ev) = result.output_artifact {
        let reference = out_ev.to_string();
        let body: Vec<u8> = conn
            .query_row(
                "SELECT body FROM artifacts WHERE ref = ?1",
                [&reference],
                |row| row.get(0),
            )
            .map_err(|_| {
                refuse(
                    Code::Failed,
                    reason::SW_RECOVERY_BLOCKED,
                    format!("retained result output artifact {reference} is missing"),
                )
            })?;
        return match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(mut map)) => {
                hydrate_spilled_bulk_members(conn, &result.artifacts, &mut map)?;
                Ok(map)
            }
            _ => Err(refuse(
                Code::Failed,
                reason::SW_RECOVERY_BLOCKED,
                format!("retained result output artifact {reference} is unreadable"),
            )),
        };
    }
    if result.artifacts.is_empty() {
        return Ok(result.output.clone());
    }
    for artifact in result.artifacts.iter().rev() {
        if result.diagnostic_artifact == Some(artifact.reference) {
            continue;
        }
        let reference = artifact.reference.to_string();
        if native_artifact.is_some_and(|native| native == reference) {
            continue;
        }
        let body: Vec<u8> = conn
            .query_row(
                "SELECT body FROM artifacts WHERE ref = ?1",
                [&reference],
                |row| row.get(0),
            )
            .map_err(|_| {
                refuse(
                    Code::Failed,
                    reason::SW_RECOVERY_BLOCKED,
                    format!("retained result output artifact {reference} is missing"),
                )
            })?;
        match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(mut map)) => {
                if is_flight_recorder(&map) {
                    continue;
                }
                if result.output_artifact.is_none()
                    && result.diagnostic_artifact.is_none()
                    && is_legacy_truncated_result_envelope(result, artifact.reference, &map)
                {
                    if let Some(Value::Object(mut inner)) = map.remove("output")
                        && !inner.is_empty()
                    {
                        hydrate_spilled_bulk_members(conn, &result.artifacts, &mut inner)?;
                        return Ok(inner);
                    }
                    continue;
                }
                hydrate_spilled_bulk_members(conn, &result.artifacts, &mut map)?;
                return Ok(map);
            }
            _ => {
                return Err(refuse(
                    Code::Failed,
                    reason::SW_RECOVERY_BLOCKED,
                    format!("retained result output artifact {reference} is unreadable"),
                ));
            }
        }
    }
    Ok(result.output.clone())
}

/// Reads an artifact's body only when its SQLite byte length fits within `budget - *used`,
/// charging `*used` on success. Checks SQLite `LENGTH(CAST(body AS BLOB))` first so an
/// oversized blob is never loaded into RAM.
fn read_bounded_artifact(
    conn: &Connection,
    reference: EvidenceId,
    used: &mut usize,
    budget: usize,
) -> Result<Vec<u8>, HydratedOutput> {
    let ref_str = reference.to_string();
    let (raw_len, derived_from): (i64, Option<String>) = conn
        .query_row(
            "SELECT LENGTH(body), derived_from FROM artifacts WHERE ref = ?1",
            [&ref_str],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| HydratedOutput::Unavailable)?;
    // Artifacts carrying F33 `derived_from` lineage must be read through `sw://views/evidence`
    // so source-access revocation and non-recallable delivery receipts are enforced.
    if derived_from.is_some() {
        return Err(HydratedOutput::Unavailable);
    }
    let byte_len_u64 = u64::try_from(raw_len).unwrap_or(u64::MAX);
    let byte_len = usize::try_from(raw_len).unwrap_or(usize::MAX);
    if used.saturating_add(byte_len) > budget {
        return Err(HydratedOutput::Oversized {
            reference,
            bytes: byte_len_u64,
            partial_output: None,
        });
    }
    let body: Vec<u8> = conn
        .query_row(
            "SELECT body FROM artifacts WHERE ref = ?1",
            [&ref_str],
            |row| row.get(0),
        )
        .map_err(|_| HydratedOutput::Unavailable)?;
    if used.saturating_add(body.len()) > budget {
        return Err(HydratedOutput::Oversized {
            reference,
            bytes: body.len() as u64,
            partial_output: None,
        });
    }
    *used = used.saturating_add(body.len());
    Ok(body)
}

/// Bounded counterpart to [`hydrate_spilled_bulk_members`]: rehydrates all bulk-spilled
/// members in `map` as long as cumulative artifact bytes stay within `budget`.
fn hydrate_spilled_bulk_members_bounded(
    conn: &Connection,
    artifacts: &[ArtifactRef],
    map: &mut serde_json::Map<String, Value>,
    used: &mut usize,
    budget: usize,
) -> Result<(), HydratedOutput> {
    if artifacts.is_empty() {
        return Ok(());
    }
    let keys: Vec<String> = map.keys().cloned().collect();
    for member in keys {
        let Some(art_ev) = map
            .get(&member)
            .and_then(|val| spilled_member_ref(&member, val, artifacts))
        else {
            continue;
        };
        let body = read_bounded_artifact(conn, art_ev, used, budget)?;
        let Ok(Value::Object(mut whole)) = serde_json::from_slice::<Value>(&body) else {
            return Err(HydratedOutput::Unavailable);
        };
        let Some(full) = whole.remove(&member) else {
            return Err(HydratedOutput::Unavailable);
        };
        map.insert(member, full);
    }
    Ok(())
}

/// Hydrates a settled Operation's output (both top-level `output_artifact`/evidence and any
/// bulk-spilled members) when total artifact bytes fit within `max_bytes` (clamped to
/// [`MAX_HYDRATE_BYTES`]).
///
/// Mirrors [`hydrate_result_output`]'s exact artifact resolution rules without loading
/// oversized artifacts into memory or failing on missing/oversized blobs.
pub(crate) fn hydrate_result_output_bounded(
    conn: &Connection,
    result: &ResultRecorded,
    keeps_evidence: bool,
    native_artifact: Option<&str>,
    max_bytes: usize,
) -> HydratedOutput {
    let budget = max_bytes.min(MAX_HYDRATE_BYTES);
    let mut used = 0usize;

    let finalize = |map: serde_json::Map<String, Value>, mut used: usize| -> HydratedOutput {
        let mut expanded = map.clone();
        match hydrate_spilled_bulk_members_bounded(
            conn,
            &result.artifacts,
            &mut expanded,
            &mut used,
            budget,
        ) {
            Ok(()) => HydratedOutput::Hydrated {
                output: expanded,
                hydrated_bytes: used,
            },
            Err(HydratedOutput::Oversized {
                reference, bytes, ..
            }) => HydratedOutput::Oversized {
                reference,
                bytes,
                partial_output: Some(map),
            },
            Err(outcome) => outcome,
        }
    };

    if !result.output.is_empty() {
        return finalize(result.output.clone(), used);
    }
    if keeps_evidence
        && result.state == TerminalKind::Succeeded
        && let Some(first) = result.artifacts.first()
        && result.diagnostic_artifact != Some(first.reference)
    {
        let body = match read_bounded_artifact(conn, first.reference, &mut used, budget) {
            Ok(body) => body,
            Err(outcome) => return outcome,
        };
        return match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(map)) => finalize(map, used),
            _ => HydratedOutput::Unavailable,
        };
    }
    if let Some(out_ev) = result.output_artifact {
        let body = match read_bounded_artifact(conn, out_ev, &mut used, budget) {
            Ok(body) => body,
            Err(outcome) => return outcome,
        };
        return match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(map)) => finalize(map, used),
            _ => HydratedOutput::Unavailable,
        };
    }
    if result.artifacts.is_empty() {
        return HydratedOutput::Hydrated {
            output: result.output.clone(),
            hydrated_bytes: 0,
        };
    }
    for artifact in result.artifacts.iter().rev() {
        if result.diagnostic_artifact == Some(artifact.reference) {
            continue;
        }
        let reference = artifact.reference.to_string();
        if native_artifact.is_some_and(|native| native == reference) {
            continue;
        }
        let prev_used = used;
        let body = match read_bounded_artifact(conn, artifact.reference, &mut used, budget) {
            Ok(body) => body,
            Err(outcome) => return outcome,
        };
        match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(mut map)) => {
                if is_flight_recorder(&map) {
                    used = prev_used;
                    continue;
                }
                if result.output_artifact.is_none()
                    && result.diagnostic_artifact.is_none()
                    && is_legacy_truncated_result_envelope(result, artifact.reference, &map)
                {
                    if let Some(Value::Object(inner)) = map.remove("output")
                        && !inner.is_empty()
                    {
                        return finalize(inner, used);
                    }
                    used = prev_used;
                    continue;
                }
                return finalize(map, used);
            }
            _ => return HydratedOutput::Unavailable,
        }
    }
    HydratedOutput::Hydrated {
        output: result.output.clone(),
        hydrated_bytes: 0,
    }
}

fn is_flight_recorder(map: &serde_json::Map<String, Value>) -> bool {
    map.contains_key("flight_recorder")
        || map.get("kind").and_then(Value::as_str) == Some("flight_recorder")
}

/// Detects a pre-R6 `bounded_result_entry` envelope stored when neither `output_artifact` nor
/// `diagnostic_artifact` was recorded structurally on `ResultRecorded`. Historical
/// `bounded_result_entry` ALWAYS wrote `"state"`, `"summary"`, `"output"` (object), `"error"`,
/// and `"artifacts"`. Requires those envelope fields plus provenance: either
/// `result.summary`/`result.error.message` explicitly names this exact artifact's truncation
/// suffix, or the artifact contains only the exact legacy truncated-result envelope keys with a
/// matching `state` and valid inner `ArtifactRef` list that does not reference itself.
fn is_legacy_truncated_result_envelope(
    result: &ResultRecorded,
    artifact_ref: EvidenceId,
    map: &serde_json::Map<String, Value>,
) -> bool {
    if !map.contains_key("state")
        || !map.contains_key("summary")
        || !map.contains_key("artifacts")
        || !map.get("output").is_some_and(Value::is_object)
        || !map.contains_key("error")
    {
        return false;
    }
    let exact_marker = format!(" [truncated; see artifact {artifact_ref}]");
    let named_in_text = result.summary.contains(&exact_marker)
        || result
            .error
            .as_ref()
            .is_some_and(|e| e.message.contains(&exact_marker));
    if named_in_text {
        return true;
    }
    map.get("kind").and_then(Value::as_str) == Some("truncated_result")
        && map.keys().all(|k| {
            matches!(
                k.as_str(),
                "kind" | "state" | "summary" | "output" | "error" | "artifacts"
            )
        })
        && map.get("state") == Some(&serde_json::json!(result.state))
        && map
            .get("artifacts")
            .and_then(|v| serde_json::from_value::<Vec<ArtifactRef>>(v.clone()).ok())
            .is_some_and(|arts| arts.iter().all(|a| a.reference != artifact_ref))
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Map, Value, json};

    use super::{
        HydratedOutput, MAX_HYDRATE_BYTES, hydrate_result_output, hydrate_result_output_bounded,
    };
    use crate::entry::{ArtifactRef, ResultRecorded};
    use crate::id::EvidenceId;
    use crate::kernel::Abort;
    use crate::reason;
    use crate::state::TerminalKind;

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute(
            "CREATE TABLE artifacts (ref TEXT PRIMARY KEY, body BLOB NOT NULL, derived_from TEXT)",
            [],
        )
        .expect("create artifacts table");
        conn
    }

    fn store_artifact(conn: &Connection, seq: u128, body: &Value) -> ArtifactRef {
        let ts: jiff::Timestamp = "2026-11-28T16:00:00Z".parse().expect("ts");
        let id = EvidenceId::from_parts(ts, seq);
        let text = body.to_string();
        let content = sw_digest::digest::<sw_digest::Payload>(&text).expect("digest payload");
        let bytes = u64::try_from(text.len()).expect("len");
        conn.execute(
            "INSERT INTO artifacts (ref, body) VALUES (?1, ?2)",
            (id.to_string(), text.as_bytes()),
        )
        .expect("insert artifact");
        ArtifactRef {
            reference: id,
            content,
            bytes,
        }
    }

    fn spill_marker(member: &str, text: &str, art: &ArtifactRef) -> Value {
        json!({
            "head": &text[..16],
            "tail": &text[text.len() - 16..],
            "omitted_bytes": text.len().saturating_sub(32),
            "bytes": text.len(),
            "artifact": art.reference.to_string(),
            "content": art.content.to_string(),
            "selector": format!("/{member}"),
        })
    }

    struct DoubleSpillFixture {
        inline_result: ResultRecorded,
        whole_result: ResultRecorded,
        art_stdout: ArtifactRef,
        art_stderr: ArtifactRef,
        art_whole: ArtifactRef,
        stdout: String,
        stderr: String,
    }

    fn build_double_spill_fixture(conn: &Connection) -> DoubleSpillFixture {
        let stdout = format!("OUT-{}-END", "A".repeat(3_500));
        let stderr = format!("ERR-{}-END", "B".repeat(3_500));

        let art_stdout = store_artifact(conn, 1, &json!({ "stdout": stdout }));
        let art_stderr = store_artifact(conn, 2, &json!({ "stderr": stderr }));

        let mut post_spill = Map::new();
        post_spill.insert("status".into(), json!(0));
        post_spill.insert(
            "stdout".into(),
            spill_marker("stdout", &stdout, &art_stdout),
        );
        post_spill.insert(
            "stderr".into(),
            spill_marker("stderr", &stderr, &art_stderr),
        );

        let art_whole = store_artifact(conn, 3, &Value::Object(post_spill.clone()));
        let art_flight = store_artifact(
            conn,
            4,
            &json!({
                "kind": "flight_recorder",
                "operation": "op_test",
                "state": "succeeded",
                "captured_at": "2026-11-28T16:00:00Z",
                "events": [],
            }),
        );

        let inline_result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "inline".into(),
            artifacts: vec![art_stdout.clone(), art_stderr.clone(), art_flight.clone()],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: post_spill,
        };
        let whole_result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "whole".into(),
            artifacts: vec![
                art_stdout.clone(),
                art_stderr.clone(),
                art_whole.clone(),
                art_flight,
            ],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: Some(art_whole.reference),
            diagnostic_artifact: None,
            output: Map::new(),
        };
        DoubleSpillFixture {
            inline_result,
            whole_result,
            art_stdout,
            art_stderr,
            art_whole,
            stdout,
            stderr,
        }
    }

    #[test]
    fn hydrate_result_output_rehydrates_whole_retained_document_with_spilled_stdout_and_stderr() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);

        let hydrated = hydrate_result_output(&conn, &fx.whole_result, false, None)
            .expect("hydrate whole+bulk");
        assert_eq!(hydrated["status"], json!(0));
        assert_eq!(hydrated["stdout"], json!(fx.stdout));
        assert_eq!(hydrated["stderr"], json!(fx.stderr));
    }

    #[test]
    fn hydrate_result_output_bounded_respects_budget_and_hydrates_double_spill() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);
        let total = (fx.art_whole.bytes + fx.art_stdout.bytes + fx.art_stderr.bytes) as usize;

        // Exact total bytes succeeds and hydrates both top-level and bulk members.
        match hydrate_result_output_bounded(&conn, &fx.whole_result, false, None, total) {
            HydratedOutput::Hydrated {
                output,
                hydrated_bytes,
            } => {
                assert_eq!(hydrated_bytes, total);
                assert_eq!(output["status"], json!(0));
                assert_eq!(output["stdout"], json!(fx.stdout));
                assert_eq!(output["stderr"], json!(fx.stderr));
            }
            other => panic!("expected Hydrated, got {other:?}"),
        }

        // One byte below total reports Oversized without mutating anything (BTreeMap visits
        // "stderr" before "stdout", so "stdout" is the second bulk member that crosses budget).
        match hydrate_result_output_bounded(&conn, &fx.whole_result, false, None, total - 1) {
            HydratedOutput::Oversized {
                reference,
                bytes,
                partial_output,
            } => {
                assert_eq!(reference, fx.art_stdout.reference);
                assert_eq!(bytes, fx.art_stdout.bytes);
                assert!(partial_output.is_some());
            }
            other => panic!("expected Oversized on second bulk member, got {other:?}"),
        }

        // Budget below whole artifact reports Oversized on top-level artifact immediately.
        match hydrate_result_output_bounded(
            &conn,
            &fx.whole_result,
            false,
            None,
            (fx.art_whole.bytes - 1) as usize,
        ) {
            HydratedOutput::Oversized {
                reference,
                bytes,
                partial_output,
            } => {
                assert_eq!(reference, fx.art_whole.reference);
                assert_eq!(bytes, fx.art_whole.bytes);
                assert!(partial_output.is_none());
            }
            other => panic!("expected Oversized on whole artifact, got {other:?}"),
        }

        // Inline result with spilled bulk members hydrates within budget and reports Oversized below.
        let bulk_total = (fx.art_stdout.bytes + fx.art_stderr.bytes) as usize;
        match hydrate_result_output_bounded(&conn, &fx.inline_result, false, None, bulk_total) {
            HydratedOutput::Hydrated {
                output,
                hydrated_bytes,
            } => {
                assert_eq!(hydrated_bytes, bulk_total);
                assert_eq!(output["stdout"], json!(fx.stdout));
                assert_eq!(output["stderr"], json!(fx.stderr));
            }
            other => panic!("expected inline bulk Hydrated, got {other:?}"),
        }
        assert!(matches!(
            hydrate_result_output_bounded(&conn, &fx.inline_result, false, None, bulk_total - 1),
            HydratedOutput::Oversized { .. }
        ));

        // Values above MAX_HYDRATE_BYTES are clamped safely.
        assert!(matches!(
            hydrate_result_output_bounded(&conn, &fx.whole_result, false, None, usize::MAX),
            HydratedOutput::Hydrated { hydrated_bytes, .. } if hydrated_bytes == total
        ));
        assert_eq!(MAX_HYDRATE_BYTES, 16 * 1024 * 1024);

        // Artifact carrying F33 `derived_from` lineage is refused (`Unavailable`) so callers
        // must go through `sw://views/evidence` (enforcing source revocation & delivery logs).
        conn.execute(
            "UPDATE artifacts SET derived_from = ?1 WHERE ref = ?2",
            (
                r#"{"instance":"gdocs","object":"doc-1"}"#,
                fx.art_whole.reference.to_string(),
            ),
        )
        .expect("set derived_from");
        assert_eq!(
            hydrate_result_output_bounded(&conn, &fx.whole_result, false, None, total),
            HydratedOutput::Unavailable
        );
        conn.execute(
            "UPDATE artifacts SET derived_from = NULL WHERE ref = ?1",
            [fx.art_whole.reference.to_string()],
        )
        .expect("clear derived_from");

        // Missing artifact returns Unavailable.
        conn.execute(
            "DELETE FROM artifacts WHERE ref = ?1",
            [fx.art_whole.reference.to_string()],
        )
        .expect("delete whole");
        assert_eq!(
            hydrate_result_output_bounded(&conn, &fx.whole_result, false, None, total),
            HydratedOutput::Unavailable
        );
    }

    #[test]
    fn hydrate_result_output_returns_recovery_blocked_when_bulk_artifact_is_missing() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);
        conn.execute(
            "DELETE FROM artifacts WHERE ref = ?1",
            [fx.art_stdout.reference.to_string()],
        )
        .expect("delete bulk stdout artifact");

        for (label, result) in [("inline", &fx.inline_result), ("whole", &fx.whole_result)] {
            let err = hydrate_result_output(&conn, result, false, None)
                .expect_err("missing bulk artifact must abort");
            match err {
                Abort::Refused(refusal) => {
                    assert_eq!(
                        refusal.reason,
                        reason::SW_RECOVERY_BLOCKED,
                        "{label}: expected SW_RECOVERY_BLOCKED, got {:?}",
                        refusal.reason
                    );
                    assert!(
                        refusal.message.contains("stdout"),
                        "{label}: expected error naming stdout, got {}",
                        refusal.message
                    );
                }
                other => panic!("{label}: expected Abort::Refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn hydrate_result_output_returns_recovery_blocked_when_bulk_artifact_is_corrupt() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);
        conn.execute(
            "UPDATE artifacts SET body = ?2 WHERE ref = ?1",
            (
                fx.art_stdout.reference.to_string(),
                b"{not valid json".as_slice(),
            ),
        )
        .expect("corrupt bulk stdout artifact");

        for (label, result) in [("inline", &fx.inline_result), ("whole", &fx.whole_result)] {
            let err = hydrate_result_output(&conn, result, false, None)
                .expect_err("corrupt bulk artifact must abort");
            match err {
                Abort::Refused(refusal) => {
                    assert_eq!(
                        refusal.reason,
                        reason::SW_RECOVERY_BLOCKED,
                        "{label}: expected SW_RECOVERY_BLOCKED, got {:?}",
                        refusal.reason
                    );
                    assert!(
                        refusal.message.contains("unreadable"),
                        "{label}: expected unreadable error, got {}",
                        refusal.message
                    );
                }
                other => panic!("{label}: expected Abort::Refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn hydrate_result_output_aborts_when_whole_document_artifact_is_missing_or_corrupt() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);

        // Missing whole-document retained output artifact must return SW_RECOVERY_BLOCKED.
        conn.execute(
            "DELETE FROM artifacts WHERE ref = ?1",
            [fx.art_whole.reference.to_string()],
        )
        .expect("delete whole artifact");

        let err = hydrate_result_output(&conn, &fx.whole_result, false, None)
            .expect_err("missing whole artifact must abort");
        match err {
            Abort::Refused(refusal) => {
                assert_eq!(refusal.reason, reason::SW_RECOVERY_BLOCKED);
                assert!(
                    refusal.message.contains("missing"),
                    "expected missing error, got {}",
                    refusal.message
                );
            }
            other => panic!("expected Abort::Refused, got {other:?}"),
        }

        // Corrupt whole-document retained output artifact must return SW_RECOVERY_BLOCKED.
        conn.execute(
            "INSERT INTO artifacts (ref, body) VALUES (?1, ?2)",
            (
                fx.art_whole.reference.to_string(),
                b"not-valid-json".as_slice(),
            ),
        )
        .expect("insert corrupt whole artifact");

        let err = hydrate_result_output(&conn, &fx.whole_result, false, None)
            .expect_err("corrupt whole artifact must abort");
        match err {
            Abort::Refused(refusal) => {
                assert_eq!(refusal.reason, reason::SW_RECOVERY_BLOCKED);
                assert!(
                    refusal.message.contains("unreadable"),
                    "expected unreadable error, got {}",
                    refusal.message
                );
            }
            other => panic!("expected Abort::Refused, got {other:?}"),
        }
    }

    #[test]
    fn hydrate_result_output_skips_flight_recorder_only_failed_result_to_empty_map() {
        let conn = test_conn();
        let art_flight = store_artifact(
            &conn,
            10,
            &json!({
                "kind": "flight_recorder",
                "operation": "op_failed",
                "state": "failed",
                "captured_at": "2026-11-28T16:00:00Z",
                "events": [],
            }),
        );
        let failed = ResultRecorded {
            state: TerminalKind::Failed,
            summary: "failed".into(),
            artifacts: vec![art_flight],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::new(),
        };

        let hydrated =
            hydrate_result_output(&conn, &failed, false, None).expect("flight recorder skipped");
        assert!(
            hydrated.is_empty(),
            "flight-recorder-only failed result must return empty map, got {hydrated:?}"
        );
    }

    #[test]
    fn hydrate_result_output_recovers_pre_r6_truncated_result_envelope_without_affecting_user_kind()
    {
        let conn = test_conn();
        let art_inner = store_artifact(
            &conn,
            20,
            &json!({
                "state": "succeeded",
                "summary": "a very long summary",
                "output": {"answer": "from-pre-r6"},
                "error": null,
                "artifacts": [],
            }),
        );
        let suffix = format!(" [truncated; see artifact {}]", art_inner.reference);
        let pre_r6_result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: format!("shortened{suffix}"),
            artifacts: vec![art_inner],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::new(),
        };
        let hydrated = hydrate_result_output(&conn, &pre_r6_result, false, None)
            .expect("pre-R6 truncated result envelope must hydrate inner output");
        assert_eq!(Value::Object(hydrated), json!({"answer": "from-pre-r6"}));
    }

    #[test]
    fn hydrate_result_output_preserves_user_output_missing_envelope_output_and_error() {
        let conn = test_conn();
        let art_user = store_artifact(
            &conn,
            30,
            &json!({
                "kind": "truncated_result",
                "state": "succeeded",
                "summary": "custom user payload",
                "artifacts": [],
            }),
        );
        let result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "ok".into(),
            artifacts: vec![art_user],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::new(),
        };
        let hydrated = hydrate_result_output(&conn, &result, false, None)
            .expect("user output lacking envelope output/error keys must hydrate intact");
        assert_eq!(
            Value::Object(hydrated),
            json!({
                "kind": "truncated_result",
                "state": "succeeded",
                "summary": "custom user payload",
                "artifacts": [],
            })
        );
    }

    #[test]
    fn hydrate_result_output_skips_empty_legacy_summary_envelope_to_find_output_spill() {
        let conn = test_conn();
        let summary_envelope = store_artifact(
            &conn,
            22,
            &json!({
                "kind": "truncated_result",
                "state": "succeeded",
                "summary": "s".repeat(4_000),
                "output": {},
                "error": null,
                "artifacts": [],
            }),
        );
        let expected_output = json!({"answer": 42, "items": ["a", "b"]});
        let output_spill = store_artifact(&conn, 23, &expected_output);

        for (label, artifacts) in [
            (
                "[envelope, output]",
                vec![summary_envelope.clone(), output_spill.clone()],
            ),
            ("[output, envelope]", vec![output_spill, summary_envelope]),
        ] {
            let result = ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts,
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: Map::new(),
            };
            let hydrated = hydrate_result_output(&conn, &result, false, None)
                .expect("multi-spill legacy result must hydrate non-empty output spill");
            assert_eq!(
                Value::Object(hydrated),
                expected_output,
                "failed for artifact order {label}"
            );
        }
    }
}
