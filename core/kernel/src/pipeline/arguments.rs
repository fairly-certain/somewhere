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
        if kind == crate::entry::EntryKind::Intent
            && core
                .ephemeral_arguments
                .insert(operation, arguments.clone())
                .is_none()
        {
            core.pending_ephemeral_arguments.push(operation);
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
