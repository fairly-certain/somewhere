//! The `operations` View read newest first (`order=newest`): the Operation that changed last is
//! the first row, and `before_seq` reads on further back.
//!
//! What changed last is in memory, so the common read touches no SQLite. Past the oldest seq
//! memory is sure of, one page reads one bounded primary-key window of the journal, backwards,
//! however long the journal is.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::cursor::Seq;
use crate::error::{Code, Refusal};
use crate::id::OperationId;
use crate::kernel::{Core, ViewRequest};
use crate::operation::Operation;
use crate::reason;
use crate::retention::{
    DURABLE_ENTRY_WINDOW, entry_window_before_seq_conn, operation_last_seq_conn,
};
use crate::views_operations::{matches_filters, min_operation_id};

/// The states of an unsettled Operation. F202 evicts settled Operations only, so a read of
/// these alone is answered from memory, whatever the journal's length.
const LIVE_STATES: &[&str] = &["accepted", "running", "waiting", "completing"];

/// What a newest-first read asks for: Operations whose last entry is after `after_seq` and
/// before `before_seq`.
pub(crate) struct Newest<'a> {
    pub(crate) after_seq: u64,
    pub(crate) before_seq: u64,
    pub(crate) states: Option<&'a BTreeSet<String>>,
    pub(crate) limit: usize,
}

/// Where a newest-first page stopped.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Stopped {
    /// It holds its limit, and the row at this seq waits behind the last.
    Full(u64),
    /// Its journal window ended at this seq, and the journal goes on.
    At(u64),
    /// Nothing further back.
    End,
}

impl Newest<'_> {
    fn live_only(&self) -> bool {
        self.states
            .is_some_and(|states| states.iter().all(|s| LIVE_STATES.contains(&s.as_str())))
    }

    /// Adds `record` when it matches. False once the page is full, and another row waits.
    fn take(
        &self,
        core: &Core,
        request: &ViewRequest,
        record: &Operation,
        out: &mut Vec<Value>,
    ) -> bool {
        if !matches_filters(core, request, self.after_seq, self.states, record) {
            return true;
        }
        if out.len() == self.limit {
            return false;
        }
        out.push(crate::kernel::operation_row(core, record));
        true
    }

    pub(crate) fn read(
        &self,
        core: &Core,
        request: &ViewRequest,
    ) -> Result<(Vec<Value>, Stopped), Refusal> {
        let mut rows = Vec::new();
        // Every Operation that last changed after this seq is resident.
        let resident_after = if self.live_only() {
            self.after_seq
        } else {
            self.after_seq.max(core.retention.evicted_max_seq.get())
        };
        if resident_after.saturating_add(1) < self.before_seq {
            let from = (Seq::new(resident_after + 1), min_operation_id());
            let to = (Seq::new(self.before_seq), min_operation_id());
            for (_, id) in core.retention.by_last_seq.range(from..to).rev() {
                let Some(record) = core.records.get(id) else {
                    continue;
                };
                if !self.take(core, request, record, &mut rows) {
                    return Ok((rows, Stopped::Full(record.last_seq.get())));
                }
            }
        }
        if resident_after == self.after_seq {
            return Ok((rows, Stopped::End));
        }
        let before = self.before_seq.min(resident_after.saturating_add(1));
        let stopped = core
            .retention
            .with_reader(|reader| self.read_window(core, request, reader, before, &mut rows))
            .map_err(|e| store_refusal(&e))??;
        Ok((rows, stopped))
    }

    /// Reads one journal window backwards from `before`.
    fn read_window(
        &self,
        core: &Core,
        request: &ViewRequest,
        reader: &rusqlite::Connection,
        before: u64,
        rows: &mut Vec<Value>,
    ) -> Result<Stopped, Refusal> {
        let window = entry_window_before_seq_conn(
            reader,
            Seq::new(self.after_seq),
            Seq::new(before),
            DURABLE_ENTRY_WINDOW,
        )
        .map_err(|e| store_refusal(&e))?;
        let end = match window.last_raw_seq {
            Some(seq) if window.raw_row_count == DURABLE_ENTRY_WINDOW => Stopped::At(seq.get()),
            _ => Stopped::End,
        };
        // Each Operation at its highest seq in the window, which is its last entry unless it has
        // a later one, past the window.
        let mut candidates: BTreeMap<Seq, OperationId> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (seq, id) in window.entries {
            if seen.insert(id) {
                candidates.insert(seq, id);
            }
        }
        for (seq, id) in candidates.into_iter().rev() {
            if id == core.lifetime || core.unreadable.contains_key(&id) {
                continue;
            }
            let record: Cow<'_, Operation> = if let Some(record) = core.records.get(&id) {
                Cow::Borrowed(record)
            } else {
                // One index row decides whether this is the Operation's place in the order,
                // before its whole journal is folded.
                if operation_last_seq_conn(reader, id).map_err(|e| store_refusal(&e))? != Some(seq)
                {
                    continue;
                }
                let Some(record) = core.operation_of_conn(reader, id) else {
                    continue;
                };
                record
            };
            if record.last_seq != seq {
                continue;
            }
            if !self.take(core, request, &record, rows) {
                return Ok(Stopped::Full(seq.get()));
            }
        }
        Ok(end)
    }
}

fn store_refusal(error: &dyn std::fmt::Display) -> Refusal {
    Refusal::new(
        Code::Failed,
        reason::SW_STORE,
        format!("cannot read durable operations backlog: {error}"),
    )
}
