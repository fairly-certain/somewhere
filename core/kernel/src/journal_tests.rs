//! A real start's journal through the one writer, against `journal-start-machine.jsonl`.
//! The entries are built from the kernel's typed payloads, appended to a real store file
//! inside `Txn<Full>` transactions, read back through a [`LogReader`] and folded.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_store::Store;

use crate::catalogue::CATALOGUE;
use crate::cursor::{Epoch, Seq};
use crate::entry::{
    Accepted, Body, EffectBegun, Entry, IntentRecorded, NewEntry, Note, Published, ReceiptRecorded,
    ResultRecorded, Settled,
};
use crate::log::{LogReader, LogWriter, Resume, Tail};
use crate::state::{EffectClass, OperationState, Retention, Terminal, TerminalKind};
use crate::{IntentKey, OperationId, RestartCount, operation};

const JOURNAL: &str = include_str!(
    "../../../docs/proposals/forge/core-platform/fixtures/journal-start-machine.jsonl"
);

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

/// The seven entries of the fixture's start, as the pipeline writes them.
fn start_entries(op: OperationId) -> Vec<NewEntry> {
    let lease = "ls_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse().unwrap();
    let bodies = [
        (
            "2026-11-03T15:04:05.012Z",
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: serde_json::from_value(json!({
                    "registry": 27,
                    "bundle": "sha256:7cc58c8251931ee345e321532ff906b31562eb64968c3bea4c77809eb6b2de74",
                    "schema_in": "sha256:4b7a0c9e1d2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b",
                    "schema_out": "sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
                    "recovery": "sha256:3c9d1e5f7a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d2e4f6a8b0c2d",
                    "configuration": 9, "resource": 14, "daemon_epoch": 3, "contract": 7
                }))
                .unwrap(),
                principal: "example@mac".parse().unwrap(),
                delegation: None,
                key: IntentKey::new("mac-app-7f3e2c1a-start-int-9313").unwrap(),
                capability: crate::CapabilityName::new("machine.start.v1").unwrap(),
                payload_digest:
                    "sha256:9c1e4d7a2b3f5e6d8c0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6"
                        .parse()
                        .unwrap(),
                context: Default::default(),
                cause_cursor: None,
                hops: None,
                borrowed_leases: Vec::new(),
            })),
        ),
        (
            "2026-11-03T15:04:05.013Z",
            Body::Intent(IntentRecorded {
                effect: EffectClass::ReconcilableWrite,
                arguments: json!({"machine": "apple/int-9313", "resource_generation": 14}),
                parent: None,
                expires: Some(at("2026-11-10T16:00:00Z")),
                leases: vec![lease],
                restart_limit: None,
                retention: Retention::Full,
                background: false,
                schedule: None,
                owner: None,
            }),
        ),
        (
            "2026-11-03T15:04:05.020Z",
            Body::EffectBegun(EffectBegun {
                provider: "apple".into(),
                worker: "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9/w2".into(),
                restart: RestartCount::ZERO,
            }),
        ),
        (
            "2026-11-03T15:04:06.418Z",
            Body::Receipt(ReceiptRecorded {
                provider: "apple".into(),
                native: json!({"container": "int-9313", "status": "running"}),
                disposition: None,
                observation: None,
            }),
        ),
        (
            "2026-11-03T15:04:06.420Z",
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "int-9313 is running.".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: json!({"machine": {"changed": true, "state": "running"}})
                    .as_object()
                    .cloned()
                    .unwrap(),
            }),
        ),
        (
            "2026-11-03T15:04:06.421Z",
            Body::Published(Published {
                views: vec!["machines".into(), "operation".into()],
            }),
        ),
        (
            "2026-11-03T15:04:06.422Z",
            Body::Settled(Settled {
                leases_released: vec![lease],
                resource_generation: Some(15),
            }),
        ),
    ];
    bodies
        .into_iter()
        .map(|(time, body)| NewEntry::new(op, at(time), body).unwrap())
        .collect()
}

#[test]
fn a_real_start_writes_the_fixture_journal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
    let daemon = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
    let mut writer = LogWriter::new(daemon, Epoch::new(3));
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();

    // The fixture's daemon had written 4,181 entries before this start.
    let earlier: OperationId = "op_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
    let filler: Vec<NewEntry> = (0..4181)
        .map(|i| {
            let note = Body::Note(Note {
                by: "example@mac".parse().unwrap(),
                text: format!("entry {i}"),
                key: None,
                revision: None,
            });
            NewEntry::new(earlier, at("2026-11-03T15:00:00Z"), note).unwrap()
        })
        .collect();
    store.full(|tx| writer.append(tx, &filler)).unwrap();

    // Acceptance is one write; each later stage is its own.
    let entries = start_entries(op);
    let mut tail = Tail::new(16);
    for batch in [&entries[..2], &entries[2..3], &entries[3..5], &entries[5..]] {
        for (cursor, entry) in store.full(|tx| writer.append(tx, batch)).unwrap() {
            tail.push(cursor, entry);
        }
    }

    let reader = LogReader::new(store.reader().unwrap(), daemon);
    let read: Vec<Entry> = reader
        .operation(op)
        .unwrap()
        .into_iter()
        .map(|logged| logged.entry.unwrap())
        .collect();
    let written: Vec<Value> = read.iter().map(|e| e.to_json().unwrap()).collect();
    let fixture: Vec<Value> = JOURNAL
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(written, fixture);
    let lines: Vec<String> = written.iter().map(Value::to_string).collect();
    insta::assert_snapshot!("journal_start_machine", lines.join("\n"));

    let record = operation::fold(&read).unwrap();
    assert_eq!(record.state, OperationState::Settled(Terminal::Succeeded));
    assert_eq!(record.cursor, Seq::new(4183));

    // The outbox carried every entry, in order, and the tail resumes a follower.
    let outbox = reader.outbox_after(4181, 100).unwrap();
    let seqs: Vec<u64> = outbox.iter().map(|(_, l)| l.cursor.seq.get()).collect();
    assert_eq!(seqs, (4182..=4188).collect::<Vec<_>>());
    let last = reader.last().unwrap().unwrap();
    assert_eq!(last.to_string(), "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9:3:4188");
    let mut from = last;
    from.seq = Seq::new(4185);
    match tail.resume(&from) {
        Resume::Entries(after) => assert_eq!(after.len(), 3),
        other => panic!("{other:?}"),
    }
    from.seq = Seq::new(10);
    assert!(matches!(tail.resume(&from), Resume::Resnapshot { .. }));
}

#[test]
fn a_rolled_back_append_leaves_no_entry_and_no_gap() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
    let daemon = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
    let mut writer = LogWriter::new(daemon, Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let entries = start_entries(op);
    let failed: Result<(), sw_store::StoreError> = store.full(|tx| {
        writer.append(tx, &entries[..2])?;
        tx.execute("INSERT INTO no_such_table VALUES (1)", [])?;
        Ok(())
    });
    assert!(failed.is_err());
    let appended = store.full(|tx| writer.append(tx, &entries[..2])).unwrap();
    assert_eq!(
        appended[0].0.seq,
        Seq::new(1),
        "the rolled-back seqs are reused"
    );
    let reader = LogReader::new(store.reader().unwrap(), daemon);
    assert_eq!(reader.after(Seq::ZERO, 10).unwrap().len(), 2);
}

#[test]
fn an_unknown_stored_kind_is_unreadable_and_the_log_continues() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
    let daemon = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
    let mut writer = LogWriter::new(daemon, Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let entries = start_entries(op);
    store
        .full(|tx| {
            writer.append(tx, &entries[..2])?;
            tx.execute(
                "INSERT INTO entries (epoch, operation, kind, at, body) VALUES (1, ?1, 'checkpoint', '2026-11-03T15:04:06Z', '{}')",
                [op.to_string()],
            )?;
            writer.append(tx, &entries[2..])?;
            Ok(())
        })
        .unwrap();
    let reader = LogReader::new(store.reader().unwrap(), daemon);
    let logged = reader.operation(op).unwrap();
    assert_eq!(logged.len(), 8);
    let unknown = logged[2].entry.as_ref().unwrap_err();
    assert_eq!(unknown.reason, crate::reason::SW_ENTRY_UNKNOWN);
    assert!(logged[3..].iter().all(|l| l.entry.is_ok()));
}

#[test]
fn larger_data_is_retained_once_as_an_artifact_the_operation_owns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&path, &CATALOGUE).unwrap();
    let daemon = "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap();
    let mut writer = LogWriter::new(daemon, Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let body = json!({"log": "x".repeat(10_000)});
    let first = "ev_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let second = "ev_01JBQ8M7A9B1D3F5H7K9M1P3R5".parse().unwrap();
    let now = at("2026-11-03T15:04:06Z");
    let a = store
        .full(|tx| writer.retain(tx, first, op, now, &body))
        .unwrap();
    let b = store
        .full(|tx| writer.retain(tx, second, op, now, &body))
        .unwrap();
    assert_eq!(a, b, "the same content is retained once");
    assert!(a.bytes > 10_000);
    let reader = LogReader::new(store.reader().unwrap(), daemon);
    assert_eq!(reader.artifact(a.reference).unwrap(), Some(body));
    assert_eq!(reader.artifact(second).unwrap(), None);
}
