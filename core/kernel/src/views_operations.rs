//! Built-in `operations` View query: O(1) in-memory fast path using `Operation.last_seq` and
//! bounded primary-key SQLite window scan when `after_seq < core.retention.evicted_max_seq`,
//! emitting `scan_seq`/`scan_cursor`/`has_more` watermarks in `ViewPage::arguments`.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::cursor::{Cursor, Seq};
use crate::error::{Code, Refusal};
use crate::fold::ViewPage;
use crate::id::OperationId;
use crate::kernel::{Core, ViewRequest};
use crate::notify::Order;
use crate::operation::Operation;
use crate::reason;
use crate::retention::{
    DURABLE_ENTRY_WINDOW, entry_window_after_seq_conn, operation_last_seq_conn,
};
use crate::views_operations_newest::{Newest, Stopped};

const KNOWN_STATES: &[&str] = &[
    "accepted",
    "running",
    "waiting",
    "completing",
    "succeeded",
    "failed",
    "faulted",
    "outcome_unknown",
    "cancelled",
];

const DEFAULT_LIMIT: usize = 128;
const MAX_LIMIT: usize = 512;

/// An Operation record for the single-Operation `operation` View, merging any live RAM-only
/// ephemeral output (`redact_result_journal`) for the caller addressing that `op_ID`.
pub(crate) fn operation_row_live(core: &Core, record: &Operation) -> Value {
    let mut row = crate::kernel::operation_row(core, record);
    if let Some(live) = crate::pipeline_settle::result_with_ephemeral(core, record)
        && let Some(map) = row.as_object_mut()
    {
        map.insert("result".into(), json!(live));
    }
    row
}

fn parse_seq(request: &ViewRequest, name: &str) -> Result<Option<u64>, Refusal> {
    match request.arguments.get(name) {
        None => Ok(None),
        Some(raw) => raw.trim().parse::<u64>().map(Some).map_err(|_| {
            Refusal::new(
                Code::Failed,
                reason::SW_ARGUMENTS_INVALID,
                format!("{name} {raw:?} must be a non-negative integer"),
            )
        }),
    }
}

fn parse_states(request: &ViewRequest) -> Result<Option<BTreeSet<String>>, Refusal> {
    let Some(raw) = request.arguments.get("states") else {
        return Ok(None);
    };
    let mut parsed = BTreeSet::new();
    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() || !KNOWN_STATES.contains(&token) {
            return Err(Refusal::new(
                Code::Failed,
                reason::SW_ARGUMENTS_INVALID,
                format!(
                    "states contains unknown state {token:?}; valid states are {}",
                    KNOWN_STATES.join(", ")
                ),
            ));
        }
        parsed.insert(token.to_owned());
    }
    Ok(Some(parsed))
}

fn parse_limit(request: &ViewRequest) -> Result<Option<usize>, Refusal> {
    let Some(raw) = request.arguments.get("limit") else {
        return Ok(None);
    };
    let value = raw.trim().parse::<usize>().map_err(|_| {
        Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            format!("limit {raw:?} must be an integer in 1..={MAX_LIMIT}"),
        )
    })?;
    if !(1..=MAX_LIMIT).contains(&value) {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            format!("limit {value} must be in 1..={MAX_LIMIT}"),
        ));
    }
    Ok(Some(value))
}

fn is_internal_operation(core: &Core, record: &Operation) -> bool {
    record.id == core.lifetime
        || record.capability.as_str() == crate::LIFETIME
        || record.capability.as_str() == crate::compact::CAPABILITY
        || record.capability.as_str().ends_with(".owner.v1")
}

pub(crate) fn matches_filters(
    core: &Core,
    request: &ViewRequest,
    after_seq: u64,
    states: Option<&BTreeSet<String>>,
    record: &Operation,
) -> bool {
    if record.last_seq.get() <= after_seq
        || record.context != request.context
        || is_internal_operation(core, record)
    {
        return false;
    }
    if let Some(allowed) = states {
        let (displayed_state, _) = crate::views::operation_state_and_waiting(core, record);
        if !allowed.contains(displayed_state) {
            return false;
        }
    }
    true
}

pub(crate) fn min_operation_id() -> OperationId {
    OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 0)
}

/// Builds a paged built-in `operations` View in `request.context`, filtered by optional
/// `after_seq`, `states`, and `limit` (defaulting to `128` when neither `limit` nor
/// `request.budget.rows` is supplied), excluding internal lifetime/compaction/owner Operations,
/// sorted by `(last_seq, operation_id)` ascending, and carrying `scan_seq`/`scan_cursor`/`has_more`
/// watermarks on `ViewPage::arguments`. `order=newest` reads the other way, from `before_seq`
/// or the newest, as [`crate::views_operations_newest`] says.
pub(crate) fn operations_page(core: &Core, request: &ViewRequest) -> Result<ViewPage, Refusal> {
    let after_seq = parse_seq(request, "after_seq")?.unwrap_or(0);
    let before_seq = parse_seq(request, "before_seq")?;
    let order = Order::parse("operations", &request.arguments)?;
    let states = parse_states(request)?;
    let explicit_limit = parse_limit(request)?;
    // A budget of no rows still reads one, as [`crate::fold::cut`] keeps one, so a page's
    // cursor always moves on.
    let effective_limit =
        explicit_limit.unwrap_or_else(|| request.budget.rows.unwrap_or(DEFAULT_LIMIT).max(1));

    if order == Order::Newest {
        let newest = Newest {
            after_seq,
            before_seq: before_seq.unwrap_or(u64::MAX),
            states: states.as_ref(),
            limit: effective_limit,
        };
        return newest_page(core, request, &newest);
    }
    if before_seq.is_some() {
        return Err(Refusal::new(
            Code::Failed,
            reason::SW_ARGUMENTS_INVALID,
            "before_seq reads back from a seq, so it needs order=newest",
        )
        .with_hint("Read the operations View with order=newest and before_seq, or after_seq to read forwards."));
    }

    let tip_seq = core.retention.last_seq.get();
    let evicted_max = core.retention.evicted_max_seq;
    let fast_path = evicted_max == Seq::ZERO || (after_seq > 0 && after_seq >= evicted_max.get());

    let (rows, truncated_by_limit, window_end): (Vec<Value>, bool, u64) = if after_seq >= tip_seq {
        (Vec::new(), false, tip_seq)
    } else if fast_path {
        let start = (Seq::new(after_seq.saturating_add(1)), min_operation_id());
        let mut rows = Vec::new();
        let mut truncated = false;
        for &(_seq, op_id) in core.records.by_last_seq().range(start..) {
            let Some(record) = core.records.get(&op_id) else {
                continue;
            };
            if !matches_filters(core, request, after_seq, states.as_ref(), record) {
                continue;
            }
            if rows.len() == effective_limit {
                truncated = true;
                break;
            }
            rows.push(crate::kernel::operation_row(core, record));
        }
        (rows, truncated, tip_seq)
    } else {
        let (rows, truncated, window_end) = core
            .retention
            .with_reader(|reader| {
                let window =
                    entry_window_after_seq_conn(reader, Seq::new(after_seq), DURABLE_ENTRY_WINDOW)
                        .map_err(|e| {
                            Refusal::new(
                                Code::Failed,
                                reason::SW_STORE,
                                format!("durable operations query failed: {e}"),
                            )
                        })?;
                let reached_tip = window.raw_row_count < DURABLE_ENTRY_WINDOW;
                let window_end = if reached_tip {
                    tip_seq
                } else {
                    window.last_raw_seq.map_or(after_seq, Seq::get)
                };

                let mut candidates: BTreeSet<OperationId> =
                    window.entries.into_iter().map(|(_, op_id)| op_id).collect();
                let start = (Seq::new(after_seq.saturating_add(1)), min_operation_id());
                for &(seq, op_id) in core.records.by_last_seq().range(start..) {
                    if seq.get() > window_end {
                        break;
                    }
                    candidates.insert(op_id);
                }

                let mut matching: Vec<(Seq, OperationId, Cow<'_, Operation>)> = Vec::new();
                for op_id in candidates {
                    if op_id == core.lifetime || core.unreadable.contains_key(&op_id) {
                        continue;
                    }
                    let record: Cow<'_, Operation> = if let Some(record) = core.records.get(&op_id)
                    {
                        if record.last_seq.get() <= after_seq || record.last_seq.get() > window_end
                        {
                            continue;
                        }
                        Cow::Borrowed(record)
                    } else {
                        // 1-row covering-index pre-check avoids folding long-lived evicted
                        // Operations in earlier windows before their true final `last_seq` window.
                        let Some(last_seq) =
                            operation_last_seq_conn(reader, op_id).map_err(|e| {
                                Refusal::new(
                                    Code::Failed,
                                    reason::SW_STORE,
                                    format!("durable operation last_seq lookup failed: {e}"),
                                )
                            })?
                        else {
                            continue;
                        };
                        if last_seq.get() <= after_seq || last_seq.get() > window_end {
                            continue;
                        }
                        let Some(record) = core.operation_of_conn(reader, op_id) else {
                            continue;
                        };
                        record
                    };
                    // Exact `(after_seq, window_end]` rule: an Operation with a later entry past
                    // `window_end` will be emitted in its true `last_seq` window (zero duplicates/skips).
                    if record.last_seq.get() > window_end {
                        continue;
                    }
                    if !matches_filters(core, request, after_seq, states.as_ref(), &record) {
                        continue;
                    }
                    let last_seq = record.last_seq;
                    matching.push((last_seq, op_id, record));
                }
                matching.sort_by_key(|(seq, id, _)| (*seq, *id));
                let truncated = matching.len() > effective_limit;
                let rows = matching
                    .into_iter()
                    .take(effective_limit)
                    .map(|(_, _, record)| crate::kernel::operation_row(core, &record))
                    .collect();
                Ok::<_, Refusal>((rows, truncated, window_end))
            })
            .map_err(|e| {
                Refusal::new(
                    Code::Failed,
                    reason::SW_STORE,
                    format!("cannot read durable operations backlog: {e}"),
                )
            })??;
        (rows, truncated, window_end)
    };

    let mut view_page = crate::kernel::page(core, "operations", rows, request)?;
    let was_cut = truncated_by_limit || view_page.omissions.rows > 0;
    let scan_seq = if was_cut {
        view_page
            .rows
            .last()
            .and_then(|r| r["seq"].as_u64())
            .unwrap_or(after_seq)
    } else {
        window_end.max(after_seq)
    };
    let has_more = scan_seq < tip_seq;
    if let Some(cov) = view_page.coverage.first_mut() {
        cov.complete = !has_more;
        if has_more {
            cov.detail = Some(format!(
                "scanned through seq {scan_seq}; pass after_seq={scan_seq} to continue"
            ));
        }
    }
    let scan_cursor = Cursor {
        authority: core.daemon,
        epoch: core.epoch,
        seq: Seq::new(scan_seq),
    }
    .to_string();
    view_page.arguments = Some(json!({
        "after_seq": after_seq,
        "scan_seq": scan_seq,
        "scan_cursor": scan_cursor,
        "has_more": has_more,
    }));
    Ok(view_page)
}

/// The `order=newest` page. Its `scan_seq` is the lowest seq it answered for, which is the next
/// page's `before_seq`, and zero once there is nothing further back.
fn newest_page(
    core: &Core,
    request: &ViewRequest,
    newest: &Newest<'_>,
) -> Result<ViewPage, Refusal> {
    let (rows, stopped) = newest.read(core, request)?;
    let mut page = crate::kernel::page(core, "operations", rows, request)?;
    let last_row = page.rows.last().and_then(|r| r["seq"].as_u64());
    let scan_seq = match (last_row, stopped) {
        (Some(seq), _) if page.omissions.rows > 0 => seq,
        (Some(seq), Stopped::Full(_)) => seq,
        // An offset past every row read shows none of them: read on from the one that waits.
        (None, Stopped::Full(waiting)) => waiting.saturating_add(1),
        (_, Stopped::At(seq)) => seq,
        (_, Stopped::End) => 0,
    };
    let has_more = scan_seq > 0;
    if let Some(cov) = page.coverage.first_mut() {
        cov.complete = !has_more;
        if has_more {
            cov.detail = Some(format!(
                "scanned back to seq {scan_seq}; pass order=newest and before_seq={scan_seq} to continue"
            ));
        }
    }
    page.arguments = Some(json!({
        "order": Order::Newest.as_str(),
        "after_seq": newest.after_seq,
        "scan_seq": scan_seq,
        "has_more": has_more,
    }));
    Ok(page)
}
