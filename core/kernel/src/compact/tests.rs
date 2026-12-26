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

fn at(minutes: i64) -> Timestamp {
    "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_mins(minutes)
}

fn daemon() -> DaemonId {
    "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap()
}

/// A recurring pipelines read: accepted, intent, then one run per value, each waiting on
/// the next instant, with a note after the second run.
fn recurring(op: OperationId, values: &[u32]) -> Vec<NewEntry> {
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

fn read(store: &Store, op: OperationId) -> Vec<Entry> {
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

/// A scheduled `latest_only` recurring read with 1 Result followed by 50 unchanged
/// `(Event, EffectBegun, NextRead)` cycles and 5 `Repin` entries compacts down to `< 15`
/// entries, preserving exact `Operation`, `WakeIndex`, `pinned`, `schedule`, `Note`, and
/// keyed `Trigger` state on reopen, and a second compaction is a strict no-op.
#[test]
fn unchanged_recurring_runs_and_superseded_repins_are_compacted() {
    use crate::schedule::{ReadCause, Schedule};

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S0".parse().unwrap();
    let schedule = Schedule {
        interval_seconds: 300,
        jitter_seconds: 0,
        while_failing_seconds: None,
        budget: crate::bucket::BucketKey::new("source:inv"),
    };
    let mut entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("inventory").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
                schedule: Some(schedule),
                owner: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Receipt(ReceiptRecorded {
                provider: "inv".into(),
                native: json!({"etag": "v1"}),
                disposition: None,
                observation: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "initial".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::from_iter([("items".into(), json!([]))]),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Published(Published {
                views: vec!["inventory".into()],
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Note(Note {
                by: "agent:test/1".parse().unwrap(),
                text: "keep-me".into(),
                key: None,
                revision: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Admitted(Admitted::Trigger {
                key: Some(IntentKey::new("client-trig").unwrap()),
                subject: WaitSubject::OperationTrigger(op),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Admitted(Admitted::NextRead {
                at: at(5),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        )
        .unwrap(),
    ];

    let mut latest_pinned = Generations::default();
    for cycle in 1..=50i64 {
        let t = at(cycle * 5);
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Event {
                    subject: WaitSubject::Time(t),
                    failed: false,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::NextRead {
                    at: at((cycle + 1) * 5),
                    cause: ReadCause::Scheduled,
                    delayed_seconds: 0,
                }),
            )
            .unwrap(),
        );
        if cycle % 10 == 0 {
            let pinned = Generations {
                registry: Some(u64::try_from(cycle).unwrap()),
                ..Default::default()
            };
            latest_pinned = pinned.clone();
            entries.push(
                NewEntry::new(
                    op,
                    t,
                    Body::Admitted(Admitted::Repin {
                        epoch: Epoch::FIRST,
                        pinned: Box::new(pinned),
                    }),
                )
                .unwrap(),
            );
        }
    }
    assert!(entries.len() > 150);

    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    let before_wake = crate::wake::WakeIndex::fold(&before_entries);

    let p = plan(&before, &before_entries).expect("compaction plan must exist");
    let journal = before_entries.clone();
    let (deleted, appended) = store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&p),
                &|_| journal.clone(),
                at(300),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();
    assert_eq!(appended.len(), 1);
    assert_eq!(deleted.entries, p.delete.len());

    let after_entries = read(&store, op);
    assert!(
        after_entries.len() < 15,
        "expected < 15 surviving entries, got {}",
        after_entries.len()
    );
    let after = fold(&after_entries).unwrap();
    let after_wake = crate::wake::WakeIndex::fold(&after_entries);

    assert_eq!(after.result, before.result);
    assert_eq!(after.runs, before.runs);
    assert_eq!(after.changes, before.changes);
    assert_eq!(after.previous, before.previous);
    assert_eq!(after.restarts, before.restarts);
    assert_eq!(after.pinned, latest_pinned);
    assert_eq!(after.pinned, before.pinned);
    assert_eq!(after.schedule, before.schedule);
    assert_eq!(after.waiting, before.waiting);
    assert_eq!(after.notes, 1);
    assert_eq!(after.state, before.state);
    assert_eq!(after_wake, before_wake);
    assert_eq!(
        after_entries
            .iter()
            .filter(|e| matches!(e.body, Body::Admitted(Admitted::Repin { .. })))
            .count(),
        1,
        "only the latest repin must survive"
    );
    assert!(after_entries.iter().any(|e| matches!(
        &e.body,
        Body::Admitted(Admitted::Trigger { key: Some(k), .. }) if k.as_str() == "client-trig"
    )));
    assert_eq!(plan(&after, &after_entries), None, "idempotent");

    // Backing Vec<Entry> capacity must shrink dramatically after compaction deletes entries.
    let mut mem_journal = before_entries;
    assert!(
        mem_journal.capacity() >= 150,
        "pre-compaction journal must hold large capacity"
    );
    let removed: std::collections::BTreeSet<Seq> = p.delete.iter().copied().collect();
    mem_journal.retain(|e| !removed.contains(&e.seq));
    super::shrink_journal(&mut mem_journal);
    assert!(
        mem_journal.capacity() <= 64,
        "expected shrunk journal capacity <= 64, got {}",
        mem_journal.capacity()
    );
}

/// If a restart occurs on an unchanged poll after `result_seq` (raising `restarts` above the
/// kept result's `EffectBegun.restart`), compacting the unchanged poll must still fold cleanly
/// and preserve the elevated `restarts` count.
#[test]
fn compacting_unchanged_poll_after_restart_keeps_restarts_and_folds_cleanly() {
    use crate::schedule::{ReadCause, Schedule};

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S1".parse().unwrap();
    let schedule = Schedule {
        interval_seconds: 300,
        jitter_seconds: 0,
        while_failing_seconds: None,
        budget: crate::bucket::BucketKey::new("source:inv"),
    };
    let entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("inv-restart").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
                schedule: Some(schedule),
                owner: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(5),
            Body::Admitted(Admitted::NextRead {
                at: at(10),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::Time(at(10)),
                failed: false,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::new(1),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::Admitted(Admitted::NextRead {
                at: at(15),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        )
        .unwrap(),
    ];
    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    assert_eq!(before.restarts.get(), 1);

    let p = plan(&before, &before_entries).unwrap();
    let journal = before_entries.clone();
    store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&p),
                &|_| journal.clone(),
                at(20),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();

    let after_entries = read(&store, op);
    let after = fold(&after_entries).unwrap();
    assert_eq!(after.restarts.get(), 1);
    assert_eq!(after.schedule, before.schedule);
    assert_eq!(after.waiting, before.waiting);
    assert_eq!(plan(&after, &after_entries), None);
}

#[test]
fn approved_recurring_answer_before_run_start_is_preserved() {
    use crate::id::LeaseId;

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S2".parse().unwrap();
    let lease_a = LeaseId::from_parts(at(0), 101);
    let lease_b = LeaseId::from_parts(at(0), 102);
    let owner = OperationId::from_parts(at(0), 201);
    let approved_pinned = Generations {
        registry: Some(7),
        resource: Some(42),
        ..Default::default()
    };

    let mut entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("approved-recurring").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
        NewEntry::new(
            op,
            at(1),
            Body::Admitted(Admitted::Answer {
                key: IntentKey::new("approve-1").unwrap(),
                subject: WaitSubject::OperationTrigger(op),
                reply: None,
                pinned: Some(Box::new(approved_pinned.clone())),
                leases: vec![lease_a],
                borrowed_leases: vec![lease_b],
                owner: Some(owner),
            }),
        )
        .unwrap(),
    ];
    // Run 1 (will be compacted away) and Run 2 (kept as newest run; Answer sits before run_start).
    for (run, value) in [1u32, 2u32].iter().enumerate() {
        let t = at(5 + i64::try_from(run).unwrap() * 5);
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Result(ResultRecorded {
                    state: TerminalKind::Succeeded,
                    summary: format!("run-{value}"),
                    artifacts: vec![],
                    error: None,
                    last_entry: None,
                    sealed: None,
                    output_artifact: None,
                    diagnostic_artifact: None,
                    output: serde_json::Map::from_iter([("v".into(), json!(value))]),
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Wait {
                    subjects: vec![WaitSubject::Time(t + SignedDuration::from_mins(5))],
                    policy: WaitPolicy::Any,
                    until: Some(t + SignedDuration::from_mins(5)),
                    ask: None,
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )
            .unwrap(),
        );
    }

    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    assert_eq!(before.pinned, approved_pinned);
    assert_eq!(before.leases, vec![lease_a]);
    assert_eq!(before.borrowed_leases, vec![lease_b]);
    assert_eq!(before.owner, Some(owner));

    let p = plan(&before, &before_entries).expect("compaction plan must exist");
    assert!(
        p.delete.iter().all(|s| {
            !before_entries
                .iter()
                .any(|e| e.seq == *s && matches!(e.body, Body::Admitted(Admitted::Answer { .. })))
        }),
        "Admitted::Answer must never be deleted by compaction"
    );
    let journal = before_entries.clone();
    store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&p),
                &|_| journal.clone(),
                at(20),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();

    drop(store);
    let (reopened, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let after_entries = read(&reopened, op);
    let after = fold(&after_entries).unwrap();
    assert_eq!(after.pinned, before.pinned);
    assert_eq!(after.leases, before.leases);
    assert_eq!(after.borrowed_leases, before.borrowed_leases);
    assert_eq!(after.owner, before.owner);
    assert_eq!(after.result, before.result);
    assert_eq!(after.runs, before.runs);
    assert_eq!(after.changes, before.changes);
    assert_eq!(after.previous, before.previous);
    assert_eq!(after.state, before.state);
}

#[test]
fn awaited_recurring_read_after_restart_is_not_compacted_mid_run() {
    use crate::schedule::{ReadCause, Schedule};

    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S3".parse().unwrap();
    let schedule = Schedule {
        interval_seconds: 300,
        jitter_seconds: 0,
        while_failing_seconds: None,
        budget: crate::bucket::BucketKey::new("source:inv"),
    };
    let entries: Vec<Entry> = [
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("awaited-restart").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
                schedule: Some(schedule),
                owner: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(5),
            Body::Admitted(Admitted::NextRead {
                at: at(10),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::Time(at(10)),
                failed: false,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::Admitted(Admitted::Resume {
                restart: crate::RestartCount::new(1),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::new(1),
            }),
        )
        .unwrap(),
        // Handler returned EffectOutcome::Awaited: closes effect_open, sets awaiting = true.
        NewEntry::new(
            op,
            at(10),
            Body::Admitted(Admitted::Wait {
                subjects: vec![WaitSubject::OperationTrigger(op)],
                policy: WaitPolicy::Any,
                until: None,
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            }),
        )
        .unwrap(),
    ]
    .iter()
    .enumerate()
    .map(|(i, e)| e.at_seq(Seq::new(i as u64 + 1)))
    .collect();

    let record = fold(&entries).unwrap();
    assert!(!record.effect_open);
    assert!(record.awaiting);
    assert_eq!(record.run_restarts.get(), 1);
    assert_eq!(
        plan(&record, &entries),
        None,
        "recurring read awaiting mid-run must not be compacted"
    );
}

#[test]
fn decreasing_restart_between_surviving_begins_before_resnapshot_is_rejected() {
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S4".parse().unwrap();
    let entries: Vec<Entry> = [
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("corrupt-restart").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
        NewEntry::new(
            op,
            at(0),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::new(1),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "first".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        )
        .unwrap(),
        // Corrupt decrease from restart 1 down to restart 0 before the resnapshot.
        NewEntry::new(
            op,
            at(5),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(5),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "second".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(10),
            Body::Resnapshot(Resnapshot {
                replaced: None,
                retained: None,
                restarts: crate::RestartCount::new(1),
            }),
        )
        .unwrap(),
    ]
    .iter()
    .enumerate()
    .map(|(i, e)| e.at_seq(Seq::new(i as u64 + 1)))
    .collect();

    let err = fold(&entries).expect_err("decreasing restart between surviving begins must fail");
    assert_eq!(err.reason, crate::reason::SW_JOURNAL_ORDER);
}

#[test]
fn approved_with_lease_contention_preserves_acquire_after_compaction() {
    use crate::id::LeaseId;

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S5".parse().unwrap();
    let lease_a = LeaseId::from_parts(at(0), 301);
    let lease_b = LeaseId::from_parts(at(0), 302);
    let owner = OperationId::from_parts(at(0), 401);

    let mut entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("approve-contention").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
        // Answer recorded with empty leases due to lease contention.
        NewEntry::new(
            op,
            at(1),
            Body::Admitted(Admitted::Answer {
                key: IntentKey::new("approve-empty").unwrap(),
                subject: WaitSubject::OperationTrigger(op),
                reply: None,
                pinned: None,
                leases: vec![],
                borrowed_leases: vec![],
                owner: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(2),
            Body::Admitted(Admitted::Wait {
                subjects: vec![WaitSubject::LeaseReleased(lease_a)],
                policy: WaitPolicy::Any,
                until: None,
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(3),
            Body::Admitted(Admitted::Event {
                subject: WaitSubject::LeaseReleased(lease_a),
                failed: false,
            }),
        )
        .unwrap(),
        // Acquire after contention grants the real leases and owner.
        NewEntry::new(
            op,
            at(3),
            Body::Admitted(Admitted::Acquire {
                leases: vec![lease_a],
                borrowed_leases: vec![lease_b],
                owner: Some(owner),
            }),
        )
        .unwrap(),
    ];
    for (run, value) in [1u32, 2u32].iter().enumerate() {
        let t = at(5 + i64::try_from(run).unwrap() * 5);
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Result(ResultRecorded {
                    state: TerminalKind::Succeeded,
                    summary: format!("run-{value}"),
                    artifacts: vec![],
                    error: None,
                    last_entry: None,
                    sealed: None,
                    output_artifact: None,
                    diagnostic_artifact: None,
                    output: serde_json::Map::from_iter([("v".into(), json!(value))]),
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Wait {
                    subjects: vec![WaitSubject::Time(t + SignedDuration::from_mins(5))],
                    policy: WaitPolicy::Any,
                    until: Some(t + SignedDuration::from_mins(5)),
                    ask: None,
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )
            .unwrap(),
        );
    }

    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    assert_eq!(before.leases, vec![lease_a]);
    assert_eq!(before.borrowed_leases, vec![lease_b]);
    assert_eq!(before.owner, Some(owner));

    let p = plan(&before, &before_entries).expect("compaction plan must exist");
    let journal = before_entries.clone();
    store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&p),
                &|_| journal.clone(),
                at(20),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();

    drop(store);
    let (reopened, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let after_entries = read(&reopened, op);
    let after = fold(&after_entries).unwrap();
    assert_eq!(after.leases, before.leases);
    assert_eq!(after.borrowed_leases, before.borrowed_leases);
    assert_eq!(after.owner, before.owner);
    assert_eq!(after.acquisition, before.acquisition);
}

#[test]
fn steered_and_queued_recurring_operation_preserves_arguments_and_intent_keys() {
    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S6".parse().unwrap();
    let steer_key = IntentKey::new("steer-1").unwrap();
    let queue_key = IntentKey::new("queue-1").unwrap();
    let steered_args = json!({"target": "steered"});
    let queued_args = json!({"target": "queued"});

    let mut entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("steered-recurring").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
                arguments: json!({"target": "initial"}),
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
        NewEntry::new(
            op,
            at(1),
            Body::Admitted(Admitted::Steer {
                key: steer_key.clone(),
                arguments: steered_args.clone(),
                applied: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(2),
            Body::Admitted(Admitted::Steer {
                key: steer_key.clone(),
                arguments: steered_args.clone(),
                applied: Some(crate::entry::Applied::Boundary),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(3),
            Body::Admitted(Admitted::Queue {
                key: queue_key.clone(),
                arguments: queued_args.clone(),
                applied: None,
            }),
        )
        .unwrap(),
    ];
    for (run, value) in [1u32, 2u32].iter().enumerate() {
        let t = at(5 + i64::try_from(run).unwrap() * 5);
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Result(ResultRecorded {
                    state: TerminalKind::Succeeded,
                    summary: format!("run-{value}"),
                    artifacts: vec![],
                    error: None,
                    last_entry: None,
                    sealed: None,
                    output_artifact: None,
                    diagnostic_artifact: None,
                    output: serde_json::Map::from_iter([("v".into(), json!(value))]),
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Wait {
                    subjects: vec![WaitSubject::Time(t + SignedDuration::from_mins(5))],
                    policy: WaitPolicy::Any,
                    until: Some(t + SignedDuration::from_mins(5)),
                    ask: None,
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )
            .unwrap(),
        );
    }

    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    assert_eq!(before.arguments, steered_args);
    assert_eq!(before.pending.len(), 1);
    assert_eq!(before.pending[0].key, queue_key);

    let p = plan(&before, &before_entries).expect("compaction plan must exist");
    let journal = before_entries.clone();
    store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&p),
                &|_| journal.clone(),
                at(20),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();

    drop(store);
    let (reopened, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let after_entries = read(&reopened, op);
    let after = fold(&after_entries).unwrap();
    assert_eq!(after.arguments, steered_args);
    assert_eq!(after.pending, before.pending);
    assert!(after_entries.iter().any(|e| matches!(
        &e.body,
        Body::Admitted(Admitted::Steer { key, arguments, applied: None })
            if key == &steer_key && arguments == &steered_args
    )));
    assert!(after_entries.iter().any(|e| matches!(
        &e.body,
        Body::Admitted(Admitted::Steer { key, arguments, applied: Some(_) })
            if key == &steer_key && arguments == &steered_args
    )));
    assert!(after_entries.iter().any(|e| matches!(
        &e.body,
        Body::Admitted(Admitted::Queue { key, arguments, applied: None })
            if key == &queue_key && arguments == &queued_args
    )));
}

#[test]
fn completed_unchanged_polls_that_await_other_operation_compact_to_bounded_size() {
    use crate::schedule::{ReadCause, Schedule};

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S7".parse().unwrap();
    let other: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S8".parse().unwrap();
    let schedule = Schedule {
        interval_seconds: 300,
        jitter_seconds: 0,
        while_failing_seconds: None,
        budget: crate::bucket::BucketKey::new("source:inv"),
    };

    let mut entries = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("await-other").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
                schedule: Some(schedule),
                owner: None,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::EffectBegun(EffectBegun {
                provider: "inv".into(),
                worker: "w".into(),
                restart: crate::RestartCount::ZERO,
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Result(ResultRecorded {
                state: TerminalKind::Succeeded,
                summary: "ok".into(),
                artifacts: vec![],
                error: None,
                last_entry: None,
                sealed: None,
                output_artifact: None,
                diagnostic_artifact: None,
                output: serde_json::Map::new(),
            }),
        )
        .unwrap(),
        NewEntry::new(
            op,
            at(0),
            Body::Admitted(Admitted::NextRead {
                at: at(5),
                cause: ReadCause::Scheduled,
                delayed_seconds: 0,
            }),
        )
        .unwrap(),
    ];
    for cycle in 1..=10i64 {
        let t = at(cycle * 5);
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Event {
                    subject: WaitSubject::Time(t),
                    failed: false,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Wait {
                    subjects: vec![WaitSubject::OperationSettled(other)],
                    policy: WaitPolicy::Any,
                    until: None,
                    ask: None,
                    interaction: None,
                    deadline: None,
                    purpose: None,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::Event {
                    subject: WaitSubject::OperationSettled(other),
                    failed: false,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::EffectBegun(EffectBegun {
                    provider: "inv".into(),
                    worker: "w".into(),
                    restart: crate::RestartCount::ZERO,
                }),
            )
            .unwrap(),
        );
        entries.push(
            NewEntry::new(
                op,
                t,
                Body::Admitted(Admitted::NextRead {
                    at: at((cycle + 1) * 5),
                    cause: ReadCause::Scheduled,
                    delayed_seconds: 0,
                }),
            )
            .unwrap(),
        );
    }

    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let before_entries = read(&store, op);
    let before = fold(&before_entries).unwrap();
    let wake_before = crate::wake::WakeIndex::fold(&before_entries);

    let p = plan(&before, &before_entries).expect("compaction plan must exist");
    let journal = before_entries.clone();
    store
        .full(|tx| {
            delete(
                tx,
                &mut writer,
                std::slice::from_ref(&p),
                &|_| journal.clone(),
                at(60),
            )
            .map_err(|e| match e {
                CompactError::Store(e) => e,
                other => panic!("{other}"),
            })
        })
        .unwrap();

    drop(store);
    let (reopened, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let after_entries = read(&reopened, op);
    let after = fold(&after_entries).unwrap();
    let wake_after = crate::wake::WakeIndex::fold(&after_entries);
    assert!(
        after_entries.len() <= 8,
        "expected O(1) entries after compaction, got {}",
        after_entries.len()
    );
    assert_eq!(after.waiting, before.waiting);
    assert_eq!(after.schedule, before.schedule);
    assert_eq!(after.result, before.result);
    assert_eq!(wake_after, wake_before);
}

#[test]
fn persistently_failing_schedule_stays_above_threshold_and_bounded_until_success() {
    use crate::entry::ResultError;
    use crate::error::Code;
    use crate::reason::Persistence;
    use crate::schedule::{FAILING_SCHEDULE_THRESHOLD, ReadCause, Schedule};

    let dir = tempfile::tempdir().unwrap();
    let (mut store, _) = Store::open(&dir.path().join("swd.db"), &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8S9".parse().unwrap();
    let schedule = Schedule {
        interval_seconds: 300,
        jitter_seconds: 0,
        while_failing_seconds: Some(60),
        budget: crate::bucket::BucketKey::new("source:inv"),
    };
    let transient_fail = || ResultRecorded {
        state: TerminalKind::Failed,
        summary: "upstream timeout".into(),
        artifacts: vec![],
        error: Some(ResultError {
            code: Code::AuthorityUnavailable,
            reason: crate::Reason::new("SW_TEST_TRANSIENT"),
            message: "upstream timeout".into(),
            chain: vec![],
            persistence: Persistence::Transient,
        }),
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: serde_json::Map::new(),
    };
    let append_run =
        |store: &mut Store, writer: &mut LogWriter, minute: i64, result: ResultRecorded| {
            let t = at(minute);
            let batch = vec![
                NewEntry::new(
                    op,
                    t,
                    Body::EffectBegun(EffectBegun {
                        provider: "inv".into(),
                        worker: "w".into(),
                        restart: crate::RestartCount::ZERO,
                    }),
                )
                .unwrap(),
                NewEntry::new(op, t, Body::Result(result)).unwrap(),
                NewEntry::new(
                    op,
                    t,
                    Body::Admitted(Admitted::NextRead {
                        at: t + SignedDuration::from_mins(5),
                        cause: ReadCause::WhileFailing,
                        delayed_seconds: 0,
                    }),
                )
                .unwrap(),
            ];
            store.full(|tx| writer.append(tx, &batch)).unwrap();
        };
    let compact_now = |store: &mut Store, writer: &mut LogWriter, minute: i64| -> Vec<Entry> {
        let entries = read(store, op);
        let rec = fold(&entries).unwrap();
        if let Some(p) = plan(&rec, &entries) {
            let journal = entries.clone();
            store
                .full(|tx| {
                    delete(
                        tx,
                        writer,
                        std::slice::from_ref(&p),
                        &|_| journal.clone(),
                        at(minute),
                    )
                    .map_err(|e| match e {
                        CompactError::Store(e) => e,
                        other => panic!("{other}"),
                    })
                })
                .unwrap();
        }
        read(store, op)
    };

    let open = vec![
        NewEntry::new(
            op,
            at(0),
            Body::Accepted(Box::new(Accepted {
                decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
                pinned: Generations::default(),
                principal: Principal::Daemon(daemon()),
                delegation: None,
                key: IntentKey::new("failing-schedule").unwrap(),
                capability: CapabilityName::new("inventory.poll.v1").unwrap(),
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
                schedule: Some(schedule),
                owner: None,
            }),
        )
        .unwrap(),
    ];
    store.full(|tx| writer.append(tx, &open)).unwrap();

    // 3 identical transient failures -> compact -> still >= FAILING_SCHEDULE_THRESHOLD.
    for i in 1..=3i64 {
        append_run(&mut store, &mut writer, i * 5, transient_fail());
    }
    let after_3 = compact_now(&mut store, &mut writer, 20);
    let rec_3 = fold(&after_3).unwrap();
    let result_count_3 = after_3
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    assert_eq!(result_count_3, FAILING_SCHEDULE_THRESHOLD as usize);
    assert!(
        rec_3.schedule.as_ref().unwrap().consecutive_failures >= FAILING_SCHEDULE_THRESHOLD,
        "compacted 3-failure schedule must stay at or above FAILING_SCHEDULE_THRESHOLD"
    );

    // 2 more identical transient failures (5 total) -> compact -> O(1) bounded at 3 Results.
    for i in 4..=5i64 {
        append_run(&mut store, &mut writer, i * 5, transient_fail());
    }
    let after_5 = compact_now(&mut store, &mut writer, 30);
    let rec_5 = fold(&after_5).unwrap();
    let result_count_5 = after_5
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    assert_eq!(result_count_5, FAILING_SCHEDULE_THRESHOLD as usize);
    assert!(rec_5.schedule.as_ref().unwrap().consecutive_failures >= FAILING_SCHEDULE_THRESHOLD);
    assert!(
        after_5.len() <= 8,
        "journal must stay O(1) bounded, got {}",
        after_5.len()
    );

    // Subsequent Succeeded read -> compact -> drops all old failed Results (at most 1 previous kept).
    append_run(
        &mut store,
        &mut writer,
        35,
        ResultRecorded {
            state: TerminalKind::Succeeded,
            summary: "recovered".into(),
            artifacts: vec![],
            error: None,
            last_entry: None,
            sealed: None,
            output_artifact: None,
            diagnostic_artifact: None,
            output: serde_json::Map::from_iter([("ok".into(), json!(true))]),
        },
    );
    let after_ok = compact_now(&mut store, &mut writer, 40);
    let rec_ok = fold(&after_ok).unwrap();
    assert_eq!(rec_ok.schedule.as_ref().unwrap().consecutive_failures, 0);
    let old_failed_results = after_ok
        .iter()
        .filter(|e| matches!(&e.body, Body::Result(r) if r.state == TerminalKind::Failed))
        .count();
    assert!(
        old_failed_results <= usize::from(rec_ok.previous.is_some()),
        "old failed Results must be dropped after recovery (except optional previous), got {old_failed_results}"
    );
}
