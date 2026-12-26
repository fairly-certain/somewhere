//! Oracle tests verifying compaction preserves `Interaction` closure, deadline expiry,
//! overdue non-deadline wake ordering, and replica fallback pruning across restart jumps.

use sw_store::Store;

use super::admitted_oracle_tests::{
    accepted_entry, adm, at, begun, daemon, intent_entry, read, result_entry, run_compact,
};
use super::*;
use crate::attempt::{AttemptNo, RestartCount};
use crate::cursor::Epoch;
use crate::generation::Generations;
use crate::interaction::{Interaction, InteractionKind, InteractionStatus, Place, SecretPath};
use crate::operation::fold;
use crate::state::{WaitPolicy, WaitSubject};

fn make_interaction() -> Interaction {
    Interaction {
        kind: InteractionKind::CodeEntry,
        subject: "vpn".into(),
        account: Some("alice".into()),
        purpose: "otp".into(),
        attempt: AttemptNo::FIRST,
        place: Place::App,
        consumer: Some("sw-vpnd".into()),
        secret_path: SecretPath::RequestBodyOnce,
        request: Some("enter code".into()),
    }
}

#[test]
fn compaction_preserves_interaction_closure_and_expiry_status() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("swd.db");
    let (mut store, _) = Store::open(&db, &crate::CATALOGUE).unwrap();
    let mut writer = LogWriter::new(daemon(), Epoch::FIRST);

    // Case 1: interaction raised then CLOSED by an ordinary Wait before run_start.
    let close_op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SC".parse().unwrap();
    let deadline_c = at(5);
    let close_entries = vec![
        accepted_entry(close_op, "oracle-ix-close", Generations::default()),
        intent_entry(close_op, None),
        begun(close_op, 1, "w1", 0),
        adm(
            close_op,
            2,
            Admitted::Wait {
                subjects: vec![
                    WaitSubject::Attempt(close_op, AttemptNo::FIRST),
                    WaitSubject::Time(deadline_c),
                ],
                policy: WaitPolicy::Any,
                until: Some(deadline_c),
                ask: None,
                interaction: Some(make_interaction()),
                deadline: Some(deadline_c),
                purpose: Some("otp".into()),
            },
        ),
        adm(
            close_op,
            3,
            Admitted::Wait {
                subjects: vec![WaitSubject::Time(at(4))],
                policy: WaitPolicy::Any,
                until: Some(at(4)),
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            },
        ),
        adm(
            close_op,
            4,
            Admitted::Event {
                subject: WaitSubject::Time(at(4)),
                failed: false,
            },
        ),
        begun(close_op, 4, "w1", 0),
        result_entry(close_op, 4, "r1", 1),
        begun(close_op, 6, "w2", 0),
        result_entry(close_op, 6, "r2", 2),
    ];
    store.full(|tx| writer.append(tx, &close_entries)).unwrap();
    let (before_c, before_c_entries) = run_compact(&mut store, &mut writer, close_op, 10);
    assert_eq!(
        before_c.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Closed)
    );

    // Case 2: interaction raised then EXPIRED by its deadline Event before run_start.
    let expire_op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SD".parse().unwrap();
    let deadline_e = at(5);
    let expire_entries = vec![
        accepted_entry(expire_op, "oracle-ix-expire", Generations::default()),
        intent_entry(expire_op, None),
        begun(expire_op, 1, "w1", 0),
        adm(
            expire_op,
            2,
            Admitted::Wait {
                subjects: vec![
                    WaitSubject::Attempt(expire_op, AttemptNo::FIRST),
                    WaitSubject::Time(deadline_e),
                ],
                policy: WaitPolicy::Any,
                until: Some(deadline_e),
                ask: None,
                interaction: Some(make_interaction()),
                deadline: Some(deadline_e),
                purpose: Some("otp".into()),
            },
        ),
        adm(
            expire_op,
            5,
            Admitted::Event {
                subject: WaitSubject::Time(deadline_e),
                failed: false,
            },
        ),
        begun(expire_op, 5, "w1", 0),
        result_entry(expire_op, 5, "r1", 1),
        begun(expire_op, 7, "w2", 0),
        result_entry(expire_op, 7, "r2", 2),
    ];
    store.full(|tx| writer.append(tx, &expire_entries)).unwrap();
    let (before_e, before_e_entries) = run_compact(&mut store, &mut writer, expire_op, 12);
    assert_eq!(
        before_e.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Expired)
    );

    drop(store);
    let (mut reopened, _) = Store::open(&db, &crate::CATALOGUE).unwrap();
    let after_c_entries = read(&reopened, close_op);
    let after_c = fold(&after_c_entries).unwrap();
    assert_eq!(after_c.interaction, before_c.interaction);
    assert_eq!(
        after_c.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Closed)
    );
    assert_eq!(
        crate::wake::WakeIndex::fold(&after_c_entries),
        crate::wake::WakeIndex::fold(&before_c_entries)
    );

    let after_e_entries = read(&reopened, expire_op);
    let after_e = fold(&after_e_entries).unwrap();
    assert_eq!(after_e.interaction, before_e.interaction);
    assert_eq!(
        after_e.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Expired)
    );
    assert_eq!(
        crate::wake::WakeIndex::fold(&after_e_entries),
        crate::wake::WakeIndex::fold(&before_e_entries)
    );

    // Case 3: overdue check wake clears `op.waiting` before overdue deadline Event.
    let overdue_op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SE".parse().unwrap();
    let deadline_o = at(5);
    let check_sub = WaitSubject::OperationTrigger(overdue_op);
    let overdue_entries = vec![
        accepted_entry(overdue_op, "oracle-ix-overdue", Generations::default()),
        intent_entry(overdue_op, None),
        begun(overdue_op, 1, "w1", 0),
        adm(
            overdue_op,
            2,
            Admitted::Wait {
                subjects: vec![
                    WaitSubject::Attempt(overdue_op, AttemptNo::FIRST),
                    check_sub.clone(),
                    WaitSubject::Time(deadline_o),
                ],
                policy: WaitPolicy::Any,
                until: Some(deadline_o),
                ask: None,
                interaction: Some(make_interaction()),
                deadline: Some(deadline_o),
                purpose: Some("otp".into()),
            },
        ),
        adm(
            overdue_op,
            5,
            Admitted::Event {
                subject: check_sub,
                failed: false,
            },
        ),
        adm(
            overdue_op,
            5,
            Admitted::Event {
                subject: WaitSubject::Time(deadline_o),
                failed: false,
            },
        ),
        begun(overdue_op, 5, "w1", 0),
        result_entry(overdue_op, 5, "r1", 1),
        begun(overdue_op, 7, "w2", 0),
        result_entry(overdue_op, 7, "r2", 2),
    ];
    reopened
        .full(|tx| writer.append(tx, &overdue_entries))
        .unwrap();
    let (before_o, before_o_entries) = run_compact(&mut reopened, &mut writer, overdue_op, 12);
    assert_eq!(
        before_o.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Open)
    );
    drop(reopened);
    let (reopened2, _) = Store::open(&db, &crate::CATALOGUE).unwrap();
    let after_o_entries = read(&reopened2, overdue_op);
    let after_o = fold(&after_o_entries).unwrap();
    assert_eq!(after_o.interaction, before_o.interaction);
    assert_eq!(
        after_o.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Open)
    );
    assert_eq!(
        crate::wake::WakeIndex::fold(&after_o_entries),
        crate::wake::WakeIndex::fold(&before_o_entries)
    );

    // Case 4: replica fallback pruning across a restart jump (0 -> 2) preserves post-jump closure.
    let gap_op: OperationId = "op_01JBQ8M7A4C6E8G0J274N6Q8SF".parse().unwrap();
    let d_gap = at(6);
    let mut gap_journal: Vec<Entry> = vec![
        accepted_entry(gap_op, "oracle-ix-gap", Generations::default()),
        intent_entry(gap_op, None),
        begun(gap_op, 1, "w1", 0),
        result_entry(gap_op, 1, "r1", 1),
        begun(gap_op, 2, "w1", 2),
        adm(
            gap_op,
            3,
            Admitted::Wait {
                subjects: vec![
                    WaitSubject::Attempt(gap_op, AttemptNo::FIRST),
                    WaitSubject::Time(d_gap),
                ],
                policy: WaitPolicy::Any,
                until: Some(d_gap),
                ask: None,
                interaction: Some(make_interaction()),
                deadline: Some(d_gap),
                purpose: Some("otp".into()),
            },
        ),
        adm(
            gap_op,
            4,
            Admitted::Wait {
                subjects: vec![WaitSubject::Time(at(5))],
                policy: WaitPolicy::Any,
                until: Some(at(5)),
                ask: None,
                interaction: None,
                deadline: None,
                purpose: None,
            },
        ),
        adm(
            gap_op,
            5,
            Admitted::Event {
                subject: WaitSubject::Time(at(5)),
                failed: false,
            },
        ),
        begun(gap_op, 5, "w2", 2),
        result_entry(gap_op, 5, "r2", 2),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, e)| e.at_seq(Seq::new(i as u64 + 1)))
    .collect();
    gap_journal.push(
        NewEntry::new(
            gap_op,
            at(8),
            Body::Resnapshot(Resnapshot {
                replaced: Some(Replaced {
                    from: Seq::new(3),
                    through: Seq::new(8),
                    entries: 4,
                }),
                retained: Some(RetainedBase {
                    runs: 2,
                    changes: 1,
                    previous: Some(Seq::new(4)),
                }),
                restarts: RestartCount::new(2),
            }),
        )
        .unwrap()
        .at_seq(Seq::new(11)),
    );
    assert!(fold(&gap_journal).is_err());
    assert!(prune_replaced_range(
        &mut gap_journal,
        Seq::new(3),
        Seq::new(8),
        Some(Seq::new(4))
    ));
    let gap_after = fold(&gap_journal).unwrap();
    assert_eq!(
        gap_after.interaction.as_ref().map(|i| i.status()),
        Some(InteractionStatus::Closed)
    );
}
