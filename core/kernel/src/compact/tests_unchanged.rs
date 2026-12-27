//! Compaction tests for unchanged recurring polls, repins, and cross-operation waits.

use serde_json::json;
use sw_digest::Payload;
use sw_store::Store;

use super::tests::{at, daemon, read};
use super::*;
use crate::cursor::Epoch;
use crate::entry::{
    Accepted, EffectBegun, IntentRecorded, Note, Published, ReceiptRecorded, ResultRecorded,
};
use crate::generation::Generations;
use crate::operation::fold;
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::state::{EffectClass, TerminalKind, WaitPolicy, WaitSubject};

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
