//! Compaction tests for steered/queued recurring operations and failing-schedule backoff
//! retention.

use jiff::SignedDuration;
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

    let expected_keep = crate::schedule::backoff_retain_results(&schedule);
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

    // 7 more identical transient failures (10 total) -> compact -> bounded at backoff cap (6).
    for i in 4..=10i64 {
        append_run(&mut store, &mut writer, i * 5, transient_fail());
    }
    let after_10 = compact_now(&mut store, &mut writer, 60);
    let rec_10 = fold(&after_10).unwrap();
    let count_10 = after_10
        .iter()
        .filter(|e| matches!(e.body, Body::Result(_)))
        .count();
    assert_eq!((expected_keep, count_10), (6, 6));
    assert!(rec_10.schedule.as_ref().unwrap().consecutive_failures >= expected_keep as u32);
    assert!(after_10.len() <= 12, "got {}", after_10.len());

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
