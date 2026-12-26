//! Oracle tests asserting compaction preserves every state-mutating `Admitted` variant
//! (including approval attempts, children, latest progress, pins, leases, steers, queues,
//! keyed triggers, notes, restarts, and cancellation) and keeps `WakeIndex::fold` parity.

use jiff::SignedDuration;
use serde_json::json;
use sw_digest::Payload;
use sw_store::Store;

use super::*;
use crate::attempt::{AttemptNo, RestartCount};
use crate::cursor::Epoch;
use crate::entry::{
    Accepted, Applied, ChildRef, EffectBegun, IntentRecorded, Note, ResultRecorded,
};
use crate::generation::Generations;
use crate::id::{DaemonId, LeaseId};
use crate::log::LogReader;
use crate::operation::fold;
use crate::principal::{CapabilityName, IntentKey, Principal};
use crate::schedule::{ReadCause, Schedule};
use crate::state::{EffectClass, TerminalKind, WaitPolicy, WaitSubject};

pub(super) fn at(minutes: i64) -> Timestamp {
    "2026-11-03T15:00:00Z".parse::<Timestamp>().unwrap() + SignedDuration::from_mins(minutes)
}
pub(super) fn daemon() -> DaemonId {
    "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9".parse().unwrap()
}
fn key(s: &str) -> IntentKey {
    IntentKey::new(s).unwrap()
}

pub(super) fn read(store: &Store, op: OperationId) -> Vec<Entry> {
    LogReader::new(store.reader().unwrap(), daemon())
        .operation(op)
        .unwrap()
        .into_iter()
        .map(|l| l.entry.unwrap())
        .collect()
}

fn mk(op: OperationId, minutes: i64, body: Body) -> NewEntry {
    NewEntry::new(op, at(minutes), body).unwrap()
}
pub(super) fn adm(op: OperationId, minutes: i64, a: Admitted) -> NewEntry {
    mk(op, minutes, Body::Admitted(a))
}
fn lease(id: u128) -> LeaseId {
    LeaseId::from_parts(at(0), id)
}
fn oid(id: u128) -> OperationId {
    OperationId::from_parts(at(0), id)
}
fn ev(subject: WaitSubject) -> Admitted {
    Admitted::Event {
        subject,
        failed: false,
    }
}
fn progress(stage: &str, completed: u32, total: u32) -> Admitted {
    Admitted::Progress {
        stage: stage.into(),
        completed,
        total,
    }
}

pub(super) fn begun(op: OperationId, minutes: i64, worker: &str, restart: u32) -> NewEntry {
    let provider = "inv".into();
    let (worker, restart) = (worker.into(), RestartCount::new(restart));
    mk(
        op,
        minutes,
        Body::EffectBegun(EffectBegun {
            provider,
            worker,
            restart,
        }),
    )
}

pub(super) fn accepted_entry(op: OperationId, k: &str, pinned: Generations) -> NewEntry {
    let body = Accepted {
        decision: "dec_01JBQ8M7A6D8F0H2K4M6P8R0T2".parse().unwrap(),
        pinned,
        principal: Principal::Daemon(daemon()),
        delegation: None,
        key: key(k),
        capability: CapabilityName::new("inventory.poll.v1").unwrap(),
        payload_digest: sw_digest::digest::<Payload>("{}").unwrap(),
        context: Default::default(),
        cause_cursor: None,
        hops: None,
        borrowed_leases: Vec::new(),
    };
    mk(op, 0, Body::Accepted(Box::new(body)))
}

pub(super) fn intent_entry(op: OperationId, schedule: Option<Schedule>) -> NewEntry {
    let body = IntentRecorded {
        effect: EffectClass::RepeatableRead,
        arguments: json!({"mode": "initial"}),
        parent: None,
        expires: None,
        leases: vec![],
        restart_limit: None,
        retention: Retention::LatestOnly,
        background: false,
        schedule,
        owner: None,
    };
    mk(op, 0, Body::Intent(body))
}

pub(super) fn result_entry(op: OperationId, minutes: i64, summary: &str, v: u64) -> NewEntry {
    let body = ResultRecorded {
        state: TerminalKind::Succeeded,
        summary: summary.into(),
        artifacts: vec![],
        error: None,
        last_entry: None,
        sealed: None,
        output_artifact: None,
        diagnostic_artifact: None,
        output: serde_json::Map::from_iter([("v".into(), json!(v))]),
    };
    mk(op, minutes, Body::Result(body))
}

fn wait_entry(
    op: OperationId,
    mins: i64,
    subjects: Vec<WaitSubject>,
    ask: Option<serde_json::Value>,
) -> NewEntry {
    let policy = WaitPolicy::Any;
    let (until, interaction, deadline, purpose) = (None, None, None, None);
    let w = Admitted::Wait {
        subjects,
        policy,
        until,
        ask,
        interaction,
        deadline,
        purpose,
    };
    adm(op, mins, w)
}

fn next_read(op: OperationId, mins: i64, target_mins: i64) -> NewEntry {
    let (at, cause, delayed_seconds) = (at(target_mins), ReadCause::Scheduled, 0);
    adm(
        op,
        mins,
        Admitted::NextRead {
            at,
            cause,
            delayed_seconds,
        },
    )
}

pub(super) fn run_compact(
    s: &mut Store,
    w: &mut LogWriter,
    op: OperationId,
    now: i64,
) -> (Operation, Vec<Entry>) {
    let before_entries = read(s, op);
    let before = fold(&before_entries).unwrap();
    let p = plan(&before, &before_entries).expect("compaction plan must exist");
    let j = before_entries.clone();
    s.full(|tx| {
        delete(tx, w, std::slice::from_ref(&p), &|_| j.clone(), at(now)).map_err(|e| match e {
            CompactError::Store(e) => e,
            other => panic!("{other}"),
        })
    })
    .unwrap();
    (before, before_entries)
}

#[test]
fn compaction_preserves_every_state_mutating_admitted_variant() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&db, &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);
    let op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SA".parse().unwrap();
    let schedule = Schedule {
        interval_seconds: 300,
        jitter_seconds: 0,
        while_failing_seconds: None,
        budget: crate::bucket::BucketKey::new("source:oracle"),
    };
    let (la, la_b, lq, lq_b, oa, oq) =
        (lease(11), lease(12), lease(21), lease(22), oid(31), oid(32));
    let attempt_subject = WaitSubject::Attempt(op, AttemptNo::FIRST);
    let pin = |registry, resource| Generations {
        registry: Some(registry),
        resource: Some(resource),
        ..Default::default()
    };
    let (init_pin, ans_pin, old_pin, latest_pin) = (pin(1, 10), pin(2, 20), pin(3, 30), pin(4, 40));
    let (steer_k, queue_k, trig_k) = (
        key("oracle-steer"),
        key("oracle-queue"),
        key("oracle-trigger-keyed"),
    );
    let steered_args = json!({"mode": "steered", "depth": 2});
    let queued_args = json!({"mode": "queued", "depth": 3});
    let child = ChildRef {
        key: key("oracle-child"),
        capability: CapabilityName::new("inventory.fetch.v1").unwrap(),
        id: Some(oid(41)),
        background: false,
        authority: None,
    };
    let note = Note {
        by: "agent:oracle/1".parse().unwrap(),
        text: "oracle-note".into(),
        key: None,
        revision: None,
    };
    let trig_sub = WaitSubject::OperationTrigger(op);
    let lease_sub = WaitSubject::LeaseReleased(lq);
    let ans = Admitted::Answer {
        key: key("oracle-answer"),
        subject: attempt_subject.clone(),
        reply: None,
        pinned: Some(Box::new(ans_pin)),
        leases: vec![la],
        borrowed_leases: vec![la_b],
        owner: Some(oa),
    };
    let acq = Admitted::Acquire {
        leases: vec![lq],
        borrowed_leases: vec![lq_b],
        owner: Some(oq),
    };
    let steer_a = Admitted::Steer {
        key: steer_k.clone(),
        arguments: steered_args.clone(),
        applied: None,
    };
    let steer_b = Admitted::Steer {
        key: steer_k,
        arguments: steered_args.clone(),
        applied: Some(Applied::Boundary),
    };
    let queue_a = Admitted::Queue {
        key: queue_k.clone(),
        arguments: queued_args,
        applied: None,
    };
    let repin = |p| Admitted::Repin {
        epoch: Epoch::FIRST,
        pinned: Box::new(p),
    };
    let trig = |k| Admitted::Trigger {
        key: k,
        subject: trig_sub.clone(),
    };
    let entries = vec![
        accepted_entry(op, "oracle-op", init_pin),
        intent_entry(op, Some(schedule)),
        wait_entry(
            op,
            1,
            vec![attempt_subject],
            Some(json!({"question": "approve"})),
        ),
        adm(op, 1, ans),
        wait_entry(op, 2, vec![lease_sub.clone()], None),
        adm(op, 2, ev(lease_sub)),
        adm(op, 2, acq),
        adm(op, 3, steer_a),
        adm(op, 3, steer_b),
        adm(op, 3, queue_a),
        adm(op, 3, Admitted::Child { child }),
        adm(op, 3, progress("stage-1", 1, 2)),
        adm(op, 4, progress("stage-2", 2, 2)),
        adm(op, 4, repin(old_pin)),
        adm(op, 4, repin(latest_pin.clone())),
        adm(op, 5, trig(Some(trig_k.clone()))),
        adm(op, 5, trig(None)),
        mk(op, 5, Body::Note(note)),
        adm(
            op,
            6,
            Admitted::Resume {
                restart: RestartCount::new(1),
            },
        ),
        begun(op, 10, "w1", 1),
        result_entry(op, 10, "r1", 1),
        next_read(op, 10, 15),
        adm(op, 15, ev(WaitSubject::Time(at(15)))),
        begun(op, 15, "w2", 1),
        result_entry(op, 15, "r2", 2),
        next_read(op, 15, 20),
    ];

    store.full(|tx| writer.append(tx, &entries)).unwrap();
    let (before, before_entries) = run_compact(&mut store, &mut writer, op, 25);
    let before_wake = crate::wake::WakeIndex::fold(&before_entries);

    drop(store);
    let (mut reopened, _) = Store::open(&db, &crate::CATALOGUE).unwrap();
    let after_entries = read(&reopened, op);
    let after = fold(&after_entries).unwrap();
    let after_wake = crate::wake::WakeIndex::fold(&after_entries);

    assert_eq!(after.attempts, before.attempts);
    assert!(after.attempts >= 1, "approval attempt count must survive");
    assert_eq!(after.interaction, before.interaction);
    assert_eq!(after.children, before.children);
    assert_eq!(after.children.len(), 1);
    assert_eq!(after.progress, before.progress);
    assert_eq!(
        after.progress.as_ref().map(|p| p.stage.as_str()),
        Some("stage-2")
    );
    let progress_count = after_entries
        .iter()
        .filter(|e| matches!(e.body, Body::Admitted(Admitted::Progress { .. })))
        .count();
    assert_eq!(progress_count, 1, "only latest Progress must survive");
    assert_eq!(after.pinned, latest_pin);
    assert_eq!(after.pinned, before.pinned);
    assert_eq!(after.leases, before.leases);
    assert_eq!(after.borrowed_leases, before.borrowed_leases);
    assert_eq!(after.owner, before.owner);
    assert_eq!(after.arguments, before.arguments);
    assert_eq!(after.arguments, steered_args);
    assert_eq!(after.pending, before.pending);
    assert_eq!(after.pending.len(), 1);
    assert_eq!(after.pending[0].key, queue_k);
    assert_eq!(after.notes, before.notes);
    assert_eq!(after.notes, 1);
    assert_eq!(after.runs, before.runs);
    assert_eq!(after.changes, before.changes);
    assert_eq!(after.previous, before.previous);
    assert_eq!(after.schedule, before.schedule);
    assert_eq!(after.waiting, before.waiting);
    assert_eq!(after.restarts, before.restarts);
    assert_eq!(after.restarts, RestartCount::new(1));
    assert_eq!(after_wake, before_wake);
    assert!(after_entries.iter().any(|e| matches!(
        &e.body,
        Body::Admitted(Admitted::Trigger { key: Some(k), .. }) if k == &trig_k
    )));
    let repin_count = after_entries
        .iter()
        .filter(|e| matches!(e.body, Body::Admitted(Admitted::Repin { .. })))
        .count();
    assert_eq!(repin_count, 1);
    let unkeyed = after_entries
        .iter()
        .any(|e| matches!(e.body, Body::Admitted(Admitted::Trigger { key: None, .. })));
    assert!(!unkeyed, "unkeyed trigger before run_start must compact");

    // Separate case: Cancel before run_start survives compaction.
    let cancel_op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SB".parse().unwrap();
    let cancel_entries = vec![
        accepted_entry(cancel_op, "oracle-cancel", Generations::default()),
        intent_entry(cancel_op, None),
        adm(
            cancel_op,
            1,
            Admitted::Cancel {
                key: key("cancel-1"),
            },
        ),
        begun(cancel_op, 2, "w1", 0),
        result_entry(cancel_op, 2, "r1", 1),
        begun(cancel_op, 3, "w2", 0),
        result_entry(cancel_op, 3, "r2", 2),
    ];
    reopened
        .full(|tx| writer.append(tx, &cancel_entries))
        .unwrap();
    let (c_before, c_before_entries) = run_compact(&mut reopened, &mut writer, cancel_op, 10);
    assert!(c_before.cancel_requested);

    drop(reopened);
    let (reopened2, _) = Store::open(&db, &crate::CATALOGUE).unwrap();
    let c_after_entries = read(&reopened2, cancel_op);
    let c_after = fold(&c_after_entries).unwrap();
    assert!(c_after.cancel_requested);
    assert_eq!(c_after.runs, c_before.runs);
    assert_eq!(c_after.changes, c_before.changes);
    assert_eq!(c_after.previous, c_before.previous);
    assert_eq!(
        crate::wake::WakeIndex::fold(&c_after_entries),
        crate::wake::WakeIndex::fold(&c_before_entries)
    );
}
