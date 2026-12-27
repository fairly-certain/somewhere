//! The bounded in-memory tail of the log: the newest entries, for followers that keep up.

use std::collections::VecDeque;

use serde_json::Value;

use crate::cursor::Cursor;
use crate::entry::Entry;

/// What a reader at a cursor receives: the entries after it, or, when the cursor is outside
/// the retained range, a resnapshot instruction naming the cursor to read the View at.
#[derive(Debug, Clone, PartialEq)]
pub enum Resume {
    Entries(Vec<(Cursor, Entry)>),
    Resnapshot { from: Cursor },
}

/// The bounded in-memory tail of the log: the newest entries, for followers that keep up.
#[derive(Debug)]
pub struct Tail {
    capacity: usize,
    max_bytes: usize,
    bytes: usize,
    entries: VecDeque<(Cursor, Entry, usize)>,
    /// The newest position ever pushed, so a cursor past the tail is told to resnapshot.
    newest: Option<Cursor>,
}

impl Tail {
    /// Default estimated byte budget for the in-memory tail ring (4 MiB).
    pub const DEFAULT_MAX_BYTES: usize = 4 * 1024 * 1024;

    pub fn new(capacity: usize) -> Self {
        Self::with_budget(capacity, Self::DEFAULT_MAX_BYTES)
    }

    pub fn with_budget(capacity: usize, max_bytes: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            max_bytes,
            bytes: 0,
            entries: VecDeque::new(),
            newest: None,
        }
    }

    pub(crate) fn push(&mut self, cursor: Cursor, entry: Entry) {
        let entry_bytes = estimate_entry_bytes(&entry);
        while self.entries.len() >= self.capacity
            || (!self.entries.is_empty() && self.bytes.saturating_add(entry_bytes) > self.max_bytes)
        {
            if let Some((_, _, oldest_bytes)) = self.entries.pop_front() {
                self.bytes = self.bytes.saturating_sub(oldest_bytes);
            } else {
                break;
            }
        }
        self.bytes = self.bytes.saturating_add(entry_bytes);
        self.newest = Some(cursor);
        self.entries.push_back((cursor, entry, entry_bytes));
    }

    /// The entries after `from`, or a resnapshot when `from` is another authority's, older
    /// than the tail holds, or ahead of the log.
    pub fn resume(&self, from: &Cursor) -> Resume {
        let Some(newest) = self.newest else {
            return Resume::Entries(Vec::new());
        };
        let resnapshot = Resume::Resnapshot { from: newest };
        if from.authority != newest.authority || from.seq > newest.seq {
            return resnapshot;
        }
        let oldest = self.entries.front().map(|(c, _, _)| c.seq);
        match oldest {
            Some(oldest) if from.seq.next() < oldest => resnapshot,
            _ => Resume::Entries(
                self.entries
                    .iter()
                    .filter(|(c, _, _)| c.seq > from.seq)
                    .map(|(c, e, _)| (*c, e.clone()))
                    .collect(),
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn estimated_bytes(&self) -> usize {
        self.bytes
    }
}

fn estimate_value_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => std::mem::size_of::<Value>(),
        Value::String(s) => std::mem::size_of::<Value>() + s.len(),
        Value::Array(items) => {
            std::mem::size_of::<Value>() + items.iter().map(estimate_value_bytes).sum::<usize>()
        }
        Value::Object(map) => {
            std::mem::size_of::<Value>()
                + map
                    .iter()
                    .map(|(k, v)| k.len() + 32 + estimate_value_bytes(v))
                    .sum::<usize>()
        }
    }
}

fn estimate_admitted_bytes(admitted: &crate::entry::Admitted) -> usize {
    use crate::entry::Admitted;
    let base = std::mem::size_of::<Admitted>();
    let extra = match admitted {
        Admitted::Steer { key, arguments, .. } | Admitted::Queue { key, arguments, .. } => {
            key.as_str().len() + estimate_value_bytes(arguments)
        }
        Admitted::Cancel { key } | Admitted::GiveWay { key } => key.as_str().len(),
        Admitted::Answer {
            key,
            leases,
            borrowed_leases,
            ..
        } => key.as_str().len() + (leases.len() + borrowed_leases.len()) * 32,
        Admitted::Undo { key, .. } => key.as_str().len(),
        Admitted::Abandon { key, consequence } => key.as_str().len() + consequence.len(),
        Admitted::Event { .. }
        | Admitted::Reopen { .. }
        | Admitted::Repin { .. }
        | Admitted::Resume { .. }
        | Admitted::NextRead { .. }
        | Admitted::Trigger { .. }
        | Admitted::Register { .. } => 0,
        Admitted::Wait {
            subjects,
            ask,
            interaction,
            purpose,
            ..
        } => {
            subjects.len() * std::mem::size_of::<crate::state::WaitSubject>()
                + ask.as_ref().map_or(0, estimate_value_bytes)
                + interaction.as_ref().map_or(0, |_| {
                    std::mem::size_of::<crate::interaction::Interaction>()
                })
                + purpose.as_ref().map_or(0, String::len)
        }
        Admitted::Progress { stage, .. } => stage.len(),
        Admitted::Child { child } => child.key.as_str().len() + child.capability.as_str().len(),
        Admitted::Acquire {
            leases,
            borrowed_leases,
            ..
        } => (leases.len() + borrowed_leases.len()) * 32,
        Admitted::Resolve { key, evidence, .. } | Admitted::Establish { key, evidence, .. } => {
            key.as_str().len() + evidence.len()
        }
        Admitted::Read { view, .. } => view.len(),
        Admitted::Step {
            key,
            workspace,
            touched,
            ..
        } => key.len() + workspace.len() + touched.iter().map(|s| s.len() + 24).sum::<usize>(),
        Admitted::Proxied { key, .. } => key.as_str().len(),
    };
    base + extra
}

fn estimate_entry_bytes(entry: &Entry) -> usize {
    let base = std::mem::size_of::<(Cursor, Entry, usize)>();
    let extra = match &entry.body {
        crate::entry::Body::Accepted(a) => {
            std::mem::size_of::<crate::entry::Accepted>()
                + a.key.as_str().len()
                + a.capability.as_str().len()
        }
        crate::entry::Body::Intent(intent) => {
            estimate_value_bytes(&intent.arguments) + intent.leases.len() * 32
        }
        crate::entry::Body::Admitted(admitted) => estimate_admitted_bytes(admitted),
        crate::entry::Body::EffectBegun(_) => 0,
        crate::entry::Body::Receipt(receipt) => {
            receipt.provider.len() + estimate_value_bytes(&receipt.native)
        }
        crate::entry::Body::Result(result) => {
            result.summary.len()
                + result
                    .output
                    .iter()
                    .map(|(k, v)| k.len() + 32 + estimate_value_bytes(v))
                    .sum::<usize>()
                + result.artifacts.len() * std::mem::size_of::<crate::entry::ArtifactRef>()
                + result
                    .error
                    .as_ref()
                    .map_or(0, |e| e.message.len() + e.chain.len() * 64)
        }
        crate::entry::Body::Published(published) => {
            published.views.iter().map(|v| v.len() + 24).sum::<usize>()
        }
        crate::entry::Body::Settled(settled) => settled.leases_released.len() * 32,
        crate::entry::Body::Note(note) => {
            note.text.len() + note.key.as_ref().map_or(0, |k| k.as_str().len())
        }
        crate::entry::Body::Resnapshot(_) => 0,
    };
    base + extra
}

#[cfg(test)]
mod tail_budget_tests {
    use jiff::Timestamp;

    use super::*;
    use crate::cursor::{Epoch, Seq};
    use crate::entry::Note;
    use crate::id::{DaemonId, OperationId};
    use crate::principal::Principal;

    fn note_entry(seq: u64, text: String) -> (Cursor, Entry) {
        let now = Timestamp::UNIX_EPOCH;
        let daemon = DaemonId::from_parts(now, 1);
        let cursor = Cursor {
            authority: daemon,
            epoch: Epoch::FIRST,
            seq: Seq::new(seq),
        };
        let entry = Entry {
            seq: Seq::new(seq),
            operation: OperationId::from_parts(now, 2),
            at: now,
            body: crate::entry::Body::Note(Note {
                by: Principal::Daemon(daemon),
                text,
                key: None,
                revision: None,
            }),
        };
        (cursor, entry)
    }

    #[test]
    fn tail_evicts_oldest_when_over_byte_budget_and_keeps_at_least_one_newest() {
        let budget = 2_000;
        let mut tail = Tail::with_budget(64, budget);
        for seq in 1..=10 {
            let (c, e) = note_entry(seq, "x".repeat(600));
            tail.push(c, e);
            assert!(tail.len() >= 1);
            assert!(
                tail.estimated_bytes() <= budget,
                "seq {seq}: {} > {budget}",
                tail.estimated_bytes()
            );
        }
        assert!(tail.len() < 10);

        // A single entry larger than the budget still stays as the 1 newest entry.
        let (big_c, big_e) = note_entry(11, "y".repeat(budget * 2));
        let authority = big_c.authority;
        tail.push(big_c, big_e);
        assert_eq!(tail.len(), 1);
        let old_cursor = Cursor {
            authority,
            epoch: Epoch::FIRST,
            seq: Seq::new(9),
        };
        assert!(matches!(
            tail.resume(&old_cursor),
            Resume::Resnapshot { .. }
        ));

        // Pushing a small entry next evicts the oversized one and restores the budget.
        let (small_c, small_e) = note_entry(12, "ok".into());
        tail.push(small_c, small_e);
        assert_eq!(tail.len(), 1);
        assert!(tail.estimated_bytes() <= budget);
    }

    #[test]
    fn tail_counts_result_output_in_byte_budget() {
        let authority: DaemonId = "dmn_01M6P17C88ZSDZED5SGBPVX9AV".parse().unwrap();
        let op: OperationId = "op_01M6P17C88ZSDZED5SGBPVX9AW".parse().unwrap();
        let at: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
        let mut tail = Tail::with_budget(512, 8_192);
        for s in 1..=20u64 {
            let mut output = serde_json::Map::new();
            output.insert(
                "payload".into(),
                serde_json::Value::String("r".repeat(1_500)),
            );
            let entry = Entry {
                seq: Seq::new(s),
                operation: op,
                at,
                body: crate::entry::Body::Result(crate::entry::ResultRecorded {
                    state: crate::state::TerminalKind::Succeeded,
                    summary: "ok".into(),
                    artifacts: Vec::new(),
                    error: None,
                    last_entry: None,
                    sealed: None,
                    output_artifact: None,
                    diagnostic_artifact: None,
                    output,
                }),
            };
            tail.push(
                Cursor {
                    authority,
                    epoch: Epoch::FIRST,
                    seq: Seq::new(s),
                },
                entry,
            );
        }
        assert!(
            tail.len() <= 5,
            "result output payloads must count toward Tail byte budget (len={})",
            tail.len()
        );
        assert!(
            tail.estimated_bytes() <= 8_192,
            "estimated_bytes={} exceeded 8_192",
            tail.estimated_bytes()
        );
    }
}
