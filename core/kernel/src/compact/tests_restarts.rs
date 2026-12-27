//! Compaction restart-count monotonicity and mid-run awaiting guard tests.

use serde_json::json;
use sw_digest::Payload;
use sw_store::Store;

use super::tests::{at, daemon, read};
use super::*;
use crate::cursor::Epoch;
use crate::entry::{Accepted, EffectBegun, IntentRecorded, ResultRecorded};
use crate::generation::Generations;
use crate::operation::fold;
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::state::{EffectClass, TerminalKind, WaitPolicy, WaitSubject};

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
