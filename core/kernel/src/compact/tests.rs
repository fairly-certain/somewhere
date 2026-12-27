//! Compaction of a recurring read on a real store: the record folds the same before and
//! after.

use jiff::SignedDuration;
use serde_json::json;
use sw_digest::Payload;
use sw_store::Store;

use super::*;
use crate::cursor::Epoch;
use crate::entry::{
    Accepted, EffectBegun, IntentRecorded, Note, Published, ReceiptRecorded, ResultRecorded,
};
use crate::generation::Generations;
use crate::id::DaemonId;
use crate::log::LogReader;
use crate::operation::fold;
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::state::{EffectClass, OperationState, TerminalKind, WaitPolicy, WaitSubject};

pub(super) fn at(minutes: i64) -> Timestamp {
    "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_mins(minutes)
}

pub(super) fn daemon() -> DaemonId {
    "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap()
}

/// A recurring pipelines read: accepted, intent, then one run per value, each waiting on
/// the next instant, with a note after the second run.
pub(super) fn recurring(op: OperationId, values: &[u32]) -> Vec<NewEntry> {
    let mut entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("pipelines").unwrap(),
                capability: CapabilityName::new("gitlab.pipelines.observe.v1").unwrap(),
                payload_digest: sw_digest::digest::<Payload>("{}").unwrap(),
                context: Default::default(),
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Intent(IntentRecorded {
                effect: EffectClass::RepeatableRead,
                arguments: json!({}),
                parent: None,
                expires: None,
                leases: vec![],
                restart_limit: None,
                retention: Retention::LatestOnly,
                background: false,
                schedule: None,
                owner: None,
            }),
        )
        .unwrap(),
    ];
    for (run, value) in values.iter().enumerate() {
        let t = at(i64::try_from(run).unwrap() * 5);
        let next = WaitSubject::Time(t + SignedDuration::from_mins(5));
        let mut output = serde_json::Map::new();
        output.insert("pipelines".into(), json!([{"id": 4412, "status": value}]));
        let bodies = vec![
            Body::EffectBegun(EffectBegun {
                provider: "gitlab".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
            Body::Receipt(ReceiptRecorded {
                provider: "gitlab".into(),
                native: json!({"etag": run}),
                disposition: None,
                observation: None,
            }),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: String::new(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output,
            }),
            Body::Published(Published {
                views: vec!["pipelines".into()],
            }),
            Body::Admitted(Admitted::Wait {
                subjects: vec![next.clone()],
                policy: WaitPolicy::Any,
                until: next.instant(),
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            }),
        ];
        for body in bodies {
            entries.push(NewEntry::new(op, t, body).unwrap());
        }
        if run + 1 < values.len() {
            entries.push(
                NewEntry::new(
                    op,
                    t,
                    Body::Admitted(Admitted::Event {
                        subject: next,
                        failed: false,
                    }),
                )
                .unwrap(),
            );
        }
        if run == 1 {
            entries.push(
                NewEntry::new(
                    op,
                    t,
                    Body::Note(Note {
                        by: "agent:claude/run-1".parse().unwrap(),
                        text: "watching 4412".into(),
                        key: None,
                        revision: None,
                    }),
                )
                .unwrap(),
            );
        }
    }
    entries
}

pub(super) fn read(store: &Store, op: OperationId) -> Vec<Entry> {
    LogReader::new(store.reader().unwrap(), daemon())
        .operation(op)
        .unwrap()
        .into_iter()
        .map(|l| l.entry.unwrap())
        .collect()
}

#[test]
fn a_compacted_read_folds_the_same_and_the_compaction_is_its_own_operation() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    store
        .full(|tx| writer.append(tx, &recurring(op, &[1, 1, 2, 2, 3])))
        .unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    assert_eq!((before.runs, before.changes), (5, 2));
    assert_eq!(before.state, OperationState::Live(crate::Live::Waiting));

    let plan = plan(&before, &before_entries).unwrap();
    let journal = before_entries.clone();
    let (deleted, appended) = store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&plan),
                &|_| journal.clone(),
                at(30),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();
    assert_eq!(appended.len(), 1, "one resnapshot");
    assert_eq!(deleted.entries, plan.delete.len());

    let after_entries = read(&store, op);
    assert_eq!(
        before_entries.len() - after_entries.len() + 1,
        plan.delete.len()
    );
    let after = fold(&after_entries).unwrap();
    assert_eq!(after.result, before.result);
    assert_eq!((after.runs, after.changes), (5, 2));
    assert_eq!(after.previous, before.previous);
    assert!(after_entries.iter().any(|e| Some(e.seq) == before.previous));
    assert_eq!(after.restarts, before.restarts);
    assert_eq!(after.state, before.state);
    assert_eq!(after.waiting, before.waiting);
    assert_eq!(after.notes, 1, "a note is never compacted");
    assert_eq!(after.receipts.len(), 1, "the newest run is kept whole");

    let reader = LogReader::new(store.reader().unwrap(), daemon());
    let outbox = reader.outbox_after(0, 1000).unwrap();
    assert!(
        outbox
            .iter()
            .all(|(_, l)| !plan.delete.contains(&l.cursor.seq))
    );

    // A second compaction finds nothing older than the newest run.
    assert_eq!(super::plan(&after, &after_entries), None);
}

#[test]
fn only_a_latest_only_read_between_effects_is_compacted() {
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let entries: Vec<Entry> = recurring(op, &[1, 2, 3])
        .iter()
        .enumerate()
        .map(|(i, e)| e.at_seq(Seq::new(i as u64 + 1)))
        .collect();
    let record = fold(&entries).unwrap();
    assert!(plan(&record, &entries).is_some());
    let mut full = record.clone();
    full.retention = Retention::Full;
    assert_eq!(plan(&full, &entries), None);
    let mut busy = record;
    busy.effect_open = true;
    assert_eq!(plan(&busy, &entries), None);
}

#[test]
fn prune_outbox_keeps_exact_newest_rows_and_leaves_entries_intact() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let entries: Vec<NewEntry> = (0..10)
        .map(|i| {
            NewEntry::new(
                op,
                at(i),
                Body::Note(Note {
                    by: "agent:claude/run-1".parse().unwrap(),
                    text: format!("note-{i}"),
                    key: None,
                    revision: None,
                }),
            )
            .unwrap()
        })
        .collect();
    store.full(|tx| writer.append(tx, &entries)).unwrap();

    // No-op when row count <= retain.
    assert_eq!(store.full(|tx| prune_outbox(tx, 20)).unwrap(), 0);
    assert_eq!(store.full(|tx| prune_outbox(tx, 10)).unwrap(), 0);

    // Prune down to exact newest 4 rows.
    let deleted = store.full(|tx| prune_outbox(tx, 4)).unwrap();
    assert_eq!(deleted, 6);
    let reader = LogReader::new(store.reader().unwrap(), daemon());
    let kept = reader.outbox_after(0, 100).unwrap();
    let kept_seqs: Vec<u64> = kept.iter().map(|(_, l)| l.cursor.seq.get()).collect();
    assert_eq!(kept_seqs, vec![7, 8, 9, 10]);

    // All 10 entries remain intact in the entries table.
    let all_entries = reader.operation(op).unwrap();
    assert_eq!(all_entries.len(), 10);

    // retain == 0 empties the outbox cleanly.
    let deleted_rest = store.full(|tx| prune_outbox(tx, 0)).unwrap();
    assert_eq!(deleted_rest, 4);
    assert!(reader.outbox_after(0, 100).unwrap().is_empty());
    assert_eq!(reader.operation(op).unwrap().len(), 10);
}
