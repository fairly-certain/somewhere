//! Intent argument compaction/hydration and bulk result text spilling helpers.

use jiff::Timestamp;
use rusqlite::Connection;
use serde_json::Value;
use sw_store::{Full, Txn};

use crate::error::{Code, Refusal};
use crate::id::OperationId;
use crate::kernel::{Abort, Core};
use crate::reason;

/// Member naming the retained artifact that holds a large Intent's full arguments.
const ARGUMENTS_ARTIFACT_KEY: &str = "_arguments_artifact";
/// Maximum serialized size of an Intent's arguments retained as an artifact (4 MiB).
const MAX_RETAINED_ARGUMENTS: usize = 4 << 20;
/// Maximum serialized size of an individual top-level field kept inline alongside the artifact ref.
const INLINE_ARGUMENT_VALUE_LIMIT: usize = 256;
/// Maximum serialized size of inline Intent arguments before spilling to an artifact.
const INLINE_ARGUMENTS_BUDGET: usize = crate::entry::MAX_PAYLOAD / 2;

/// The most bytes one member of a brief result takes.
const BRIEF_MEMBER: usize = 512;
/// The most bytes a brief result's members take together.
const BRIEF: usize = 2048;

fn refuse(code: Code, reason: crate::Reason, message: impl Into<String>) -> Abort {
    Abort::Refused(Box::new(Refusal::new(code, reason, message)))
}

/// Applies `decl.redact_journal` to a cloned copy of `arguments` (when present) before compacting
/// into the journal, stashing the live unredacted copy in `core.ephemeral_arguments` on `Intent`.
pub(crate) fn compact_journal_arguments(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    arguments: &Value,
    decl: &crate::registry::CapabilityDecl,
    kind: crate::entry::EntryKind,
    now: Timestamp,
) -> Result<Value, Abort> {
    if let Some(redact) = &decl.redact_journal {
        if kind == crate::entry::EntryKind::Intent {
            core.ephemeral_arguments
                .insert(operation, arguments.clone());
        }
        let mut redacted = arguments.clone();
        (redact.0)(&mut redacted);
        compact_arguments(core, tx, operation, &redacted, kind, now)
    } else {
        compact_arguments(core, tx, operation, arguments, kind, now)
    }
}

/// Takes in-memory ephemeral arguments (for `redact_journal` capabilities) when present, falling
/// back to hydrating the stored journal arguments.
pub(crate) fn take_live_arguments(
    core: &mut Core,
    tx: &Txn<'_, Full>,
    operation: OperationId,
    stored: &Value,
) -> Result<Value, Abort> {
    core.ephemeral_arguments
        .remove(&operation)
        .map_or_else(|| hydrate_arguments(tx, stored), Ok)
}

/// Keeps `arguments` inline when small; when larger than `INLINE_ARGUMENTS_BUDGET` (up to
/// `MAX_RETAINED_ARGUMENTS`), retains the full JSON as an Operation-owned artifact and stores
/// a compact object preserving small top-level routing/lease fields plus `_arguments_artifact`.
pub(crate) fn compact_arguments(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    arguments: &Value,
    kind: crate::entry::EntryKind,
    now: Timestamp,
) -> Result<Value, Abort> {
    let serialized = arguments.to_string();
    if serialized.len() <= INLINE_ARGUMENTS_BUDGET {
        return Ok(arguments.clone());
    }
    if serialized.len() > MAX_RETAINED_ARGUMENTS {
        return Err(crate::entry::TooLarge {
            kind,
            bytes: serialized.len(),
        }
        .into());
    }
    let id = core.new_id(now);
    let reference = core.writer.retain(tx, id, operation, now, arguments)?;
    let pointer = serde_json::json!({
        "artifact": reference.reference.to_string(),
        "content": reference.content.to_string(),
        "bytes": reference.bytes,
    });
    let mut compact = serde_json::Map::new();
    let mut used = ARGUMENTS_ARTIFACT_KEY.len() + pointer.to_string().len() + 8;
    compact.insert(ARGUMENTS_ARTIFACT_KEY.to_owned(), pointer);
    if let Some(fields) = arguments.as_object() {
        for (key, value) in fields {
            if key == ARGUMENTS_ARTIFACT_KEY {
                continue;
            }
            let value_len = value.to_string().len();
            let entry_len = key.len() + value_len + 6;
            if value_len <= INLINE_ARGUMENT_VALUE_LIMIT
                && used + entry_len <= INLINE_ARGUMENTS_BUDGET
            {
                compact.insert(key.clone(), value.clone());
                used += entry_len;
            }
        }
    }
    Ok(Value::Object(compact))
}

/// Hydrates full Intent arguments retained via `compact_arguments`, or returns `arguments`
/// unchanged when inline. Accepts any SQLite connection (including `&Txn<'_, Full>` and
/// `&sw_store::Reader` via `Deref`).
pub(crate) fn hydrate_arguments(conn: &Connection, arguments: &Value) -> Result<Value, Abort> {
    let Some(reference) = arguments
        .get(ARGUMENTS_ARTIFACT_KEY)
        .and_then(|v| v.get("artifact"))
        .and_then(Value::as_str)
    else {
        return Ok(arguments.clone());
    };
    let body: Vec<u8> = conn
        .query_row(
            "SELECT body FROM artifacts WHERE ref = ?1",
            [reference],
            |row| row.get(0),
        )
        .map_err(|_| {
            refuse(
                Code::Failed,
                reason::SW_RECOVERY_BLOCKED,
                format!("retained intent arguments artifact {reference} is missing"),
            )
        })?;
    serde_json::from_slice(&body).map_err(|_| {
        refuse(
            Code::Failed,
            reason::SW_RECOVERY_BLOCKED,
            format!("retained intent arguments artifact {reference} is unreadable"),
        )
    })
}

/// Replaces any bulk-spilled output members (`{"artifact", "omitted_bytes", "selector": "/<m>"}`)
/// referenced in `artifacts` with their full values from the SQLite `artifacts` table.
fn hydrate_spilled_bulk_members(
    conn: &Connection,
    artifacts: &[crate::entry::ArtifactRef],
    map: &mut serde_json::Map<String, Value>,
) -> Result<(), Abort> {
    if artifacts.is_empty() {
        return Ok(());
    }
    let keys: Vec<String> = map.keys().cloned().collect();
    for member in keys {
        let expected_selector = format!("/{member}");
        let Some(art_ref) = map.get(&member).and_then(|val| {
            let obj = val.as_object()?;
            obj.get("omitted_bytes")?;
            if obj.get("selector").and_then(Value::as_str) != Some(expected_selector.as_str()) {
                return None;
            }
            let reference = obj.get("artifact").and_then(Value::as_str)?;
            artifacts
                .iter()
                .any(|a| a.reference.to_string() == reference)
                .then(|| reference.to_owned())
        }) else {
            continue;
        };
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
    result: &crate::entry::ResultRecorded,
    keeps_evidence: bool,
    native_artifact: Option<&str>,
) -> Result<serde_json::Map<String, Value>, Abort> {
    if keeps_evidence
        && result.state == crate::state::TerminalKind::Succeeded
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
                if map.contains_key("flight_recorder")
                    || map.get("kind").and_then(Value::as_str) == Some("flight_recorder")
                {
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

/// Detects a pre-R6 `bounded_result_entry` envelope stored when neither `output_artifact` nor
/// `diagnostic_artifact` was recorded structurally on `ResultRecorded`. Historical
/// `bounded_result_entry` ALWAYS wrote `"state"`, `"summary"`, `"output"` (object), `"error"`,
/// and `"artifacts"`. Requires those envelope fields plus provenance: either
/// `result.summary`/`result.error.message` explicitly names this exact artifact's truncation
/// suffix, or the artifact contains only the exact legacy truncated-result envelope keys with a
/// matching `state` and valid inner `ArtifactRef` list that does not reference itself.
fn is_legacy_truncated_result_envelope(
    result: &crate::entry::ResultRecorded,
    artifact_ref: crate::id::EvidenceId,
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
            .and_then(|v| serde_json::from_value::<Vec<crate::entry::ArtifactRef>>(v.clone()).ok())
            .is_some_and(|arts| arts.iter().all(|a| a.reference != artifact_ref))
}

/// Replaces the members a steer or queue names.
pub(crate) fn merge(arguments: &mut Value, changes: &Value) {
    match (arguments.as_object_mut(), changes.as_object()) {
        (Some(into), Some(from)) => {
            for (name, value) in from {
                into.insert(name.clone(), value.clone());
            }
        }
        _ => *arguments = changes.clone(),
    }
}

/// The members of a document too large for its entry that its result keeps: each member
/// of at most [`BRIEF_MEMBER`] bytes, in order, while they total at most [`BRIEF`].
pub(crate) fn brief(whole: &serde_json::Map<String, Value>) -> serde_json::Map<String, Value> {
    let mut kept = serde_json::Map::new();
    let mut total = 0;
    for (name, value) in whole {
        let bytes = name.len() + value.to_string().len();
        if bytes <= BRIEF_MEMBER && total + bytes <= BRIEF {
            total += bytes;
            kept.insert(name.clone(), value.clone());
        }
    }
    kept
}

/// Carries one bulk text member of `output` as decision 25 spills it: a string longer than
/// [`crate::BULK_INLINE`] bytes is retained whole, as the JSON object holding the member,
/// and the member becomes its head and tail within that many bytes, the bytes left out,
/// its size and the artifact, whose selector is the member's pointer. A shorter member,
/// or one that is not text, stays as it is. Answers whether it spilled the member.
pub(crate) fn spill(
    core: &mut Core,
    tx: &mut Txn<'_, Full>,
    operation: OperationId,
    member: &str,
    output: &mut serde_json::Map<String, Value>,
    artifacts: &mut Vec<crate::entry::ArtifactRef>,
    now: Timestamp,
) -> Result<bool, Abort> {
    let Some(Value::String(text)) = output.get(member) else {
        return Ok(false);
    };
    if text.len() <= crate::BULK_INLINE {
        return Ok(false);
    }
    let text = text.clone();
    let half = crate::BULK_INLINE / 2;
    let head = text.get(..floor_char(&text, half)).unwrap_or_default();
    let tail = text
        .get(ceil_char(&text, text.len().saturating_sub(half))..)
        .unwrap_or_default();
    let whole = serde_json::json!({ member: text });
    let id = core.new_id(now);
    let reference = core.writer.retain(tx, id, operation, now, &whole)?;
    output.insert(
        member.to_owned(),
        serde_json::json!({
            "head": head,
            "tail": tail,
            "omitted_bytes": text.len().saturating_sub(head.len() + tail.len()),
            "bytes": text.len(),
            "artifact": reference.reference.to_string(),
            "content": reference.content.to_string(),
            "selector": format!("/{member}"),
        }),
    );
    artifacts.push(reference);
    Ok(true)
}

/// The largest char boundary of `text` at or below `at`.
fn floor_char(text: &str, at: usize) -> usize {
    (0..=at.min(text.len()))
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0)
}

/// The smallest char boundary of `text` at or above `at`.
fn ceil_char(text: &str, at: usize) -> usize {
    (at..=text.len())
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(text.len())
}

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::{Map, Value, json};

    use super::hydrate_result_output;
    use crate::entry::{ArtifactRef, ResultRecorded};
    use crate::id::EvidenceId;
    use crate::kernel::Abort;
    use crate::reason;
    use crate::state::TerminalKind;

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute(
            "CREATE TABLE artifacts (ref TEXT PRIMARY KEY, body BLOB NOT NULL)",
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
                art_stderr,
                art_whole.clone(),
                art_flight,
            ],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: Map::new(),
        };
        DoubleSpillFixture {
            inline_result,
            whole_result,
            art_stdout,
            art_whole,
            stdout,
            stderr,
        }
    }

    #[test]
    fn hydrate_result_output_rehydrates_whole_retained_document_with_spilled_stdout_and_stderr() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);

        assert!(fx.whole_result.output.is_empty());
        let hydrated = hydrate_result_output(&conn, &fx.whole_result, false, None)
            .expect("hydrate whole+bulk");
        assert_eq!(hydrated["status"], json!(0));
        assert_eq!(hydrated["stdout"], json!(fx.stdout));
        assert_eq!(hydrated["stderr"], json!(fx.stderr));
    }

    #[test]
    fn hydrate_result_output_returns_recovery_blocked_when_bulk_artifact_is_missing() {
        let conn = test_conn();
        let fx = build_double_spill_fixture(&conn);

        conn.execute(
            "DELETE FROM artifacts WHERE ref = ?1",
            [fx.art_stdout.reference.to_string()],
        )
        .expect("delete bulk artifact");

        for (label, result) in [("inline", &fx.inline_result), ("whole", &fx.whole_result)] {
            let err = hydrate_result_output(&conn, result, false, None)
                .expect_err("missing bulk artifact must abort");
            match err {
                Abort::Refused(refusal) => {
                    assert_eq!(
                        refusal.reason,
                        reason::SW_RECOVERY_BLOCKED,
                        "{label}: wrong reason: {refusal:?}"
                    );
                    assert!(
                        refusal.message.contains("is missing"),
                        "{label}: expected missing message, got {}",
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
            "UPDATE artifacts SET body = X'FF' WHERE ref = ?1",
            [fx.art_stdout.reference.to_string()],
        )
        .expect("corrupt bulk artifact");

        for (label, result) in [("inline", &fx.inline_result), ("whole", &fx.whole_result)] {
            let err = hydrate_result_output(&conn, result, false, None)
                .expect_err("corrupt bulk artifact must abort");
            match err {
                Abort::Refused(refusal) => {
                    assert_eq!(
                        refusal.reason,
                        reason::SW_RECOVERY_BLOCKED,
                        "{label}: wrong reason: {refusal:?}"
                    );
                    assert!(
                        refusal.message.contains("is unreadable"),
                        "{label}: expected unreadable message, got {}",
                        refusal.message
                    );
                }
                other => panic!("{label}: expected Abort::Refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn hydrate_result_output_aborts_when_whole_document_artifact_is_missing_or_corrupt() {
        // Missing whole-document artifact must abort immediately rather than falling through
        // into the preceding `stderr` bulk artifact (`{"stderr": ...}`).
        {
            let conn = test_conn();
            let fx = build_double_spill_fixture(&conn);
            conn.execute(
                "DELETE FROM artifacts WHERE ref = ?1",
                [fx.art_whole.reference.to_string()],
            )
            .expect("delete whole artifact");

            let err = hydrate_result_output(&conn, &fx.whole_result, false, None)
                .expect_err("missing whole artifact must abort, never return stderr bulk");
            match err {
                Abort::Refused(refusal) => {
                    assert_eq!(refusal.reason, reason::SW_RECOVERY_BLOCKED);
                    assert!(
                        refusal.message.contains("is missing"),
                        "expected missing message, got {}",
                        refusal.message
                    );
                }
                other => panic!("expected Abort::Refused, got {other:?}"),
            }
        }

        // Corrupt whole-document artifact must likewise abort immediately.
        {
            let conn = test_conn();
            let fx = build_double_spill_fixture(&conn);
            conn.execute(
                "UPDATE artifacts SET body = X'FF' WHERE ref = ?1",
                [fx.art_whole.reference.to_string()],
            )
            .expect("corrupt whole artifact");

            let err = hydrate_result_output(&conn, &fx.whole_result, false, None)
                .expect_err("corrupt whole artifact must abort, never return stderr bulk");
            match err {
                Abort::Refused(refusal) => {
                    assert_eq!(refusal.reason, reason::SW_RECOVERY_BLOCKED);
                    assert!(
                        refusal.message.contains("is unreadable"),
                        "expected unreadable message, got {}",
                        refusal.message
                    );
                }
                other => panic!("expected Abort::Refused, got {other:?}"),
            }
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
        // Pre-R6 truncated result: `diagnostic_artifact: None`, single envelope artifact with
        // `kind: "truncated_result"`, `state`, `summary`, `artifacts`, and `output`.
        let pre_r6_envelope = store_artifact(
            &conn,
            20,
            &json!({
                "kind": "truncated_result",
                "state": "succeeded",
                "summary": "x".repeat(5_000),
                "output": {"answer": "from-pre-r6"},
                "error": null,
                "artifacts": [],
            }),
        );
        let pre_r6_result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: format!(
                "xxx [truncated; see artifact {}]",
                pre_r6_envelope.reference
            ),
            artifacts: vec![pre_r6_envelope],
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
        let big_summary = "x".repeat(2_500);
        let user_payload = json!({
            "kind": "truncated_result",
            "state": "succeeded",
            "artifacts": [],
            "summary": big_summary,
        });
        let spilled = store_artifact(&conn, 21, &user_payload);
        let result = ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "ok".into(),
            artifacts: vec![spilled],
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
            user_payload,
            "all 4 user keys must be preserved instead of misclassifying as truncated envelope"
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
