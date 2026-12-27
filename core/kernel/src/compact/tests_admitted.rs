//! Compaction preservation tests for `Admitted::Answer` and `Admitted::Acquire`.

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
