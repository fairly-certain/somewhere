//! The commit check (development-loop-plan.md, phase 6 item A): a debug kernel runs the
//! `Commit` invariants over the Operations each transaction touched, and stops at the first
//! commit that touches a broken one, with the invariant's name. A store doctored behind the
//! kernel's back, through the faults feature's `write_entry`, plants the breach: a run's result
//! and settlement written while it still holds its Leases, so the reopened kernel holds a
//! settled Operation's Lease.

use serde_json::json;
use sw_kernel::faults::{Faults, OnBreach};
use sw_kernel::invariant::{Invariant, Read, Scope, check_all};
use sw_kernel::{Body, KernelConfig, KernelError, OperationId, OperationIntent};

use super::support::*;

/// A run left holding its Leases, settled in the store while the daemon is down.
fn settled_behind_the_kernels_back(w: &mut World) -> OperationId {
    // A run that finishes, whose result entry the doctored journal copies.
    let finished = operation_of(
        &w.submit(person(
            "build.run.v1",
            "finished",
            json!({"machine": "apple/f"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    let result = w
        .kernel()
        .journal(finished)
        .iter()
        .find_map(|e| {
            let Body::Result(result) = &e.body else {
                return None;
            };
            Some(serde_json::to_value(result).expect("a result"))
        })
        .expect("the finished run's result");
    w.hold = vec!["build.run.v1".into()];
    let held = operation_of(
        &w.submit(person(
            "build.run.v1",
            "held",
            json!({"machine": "apple/h"}),
        ))
        .expect("admitted"),
    );
    w.drive();
    assert!(
        w.kernel().leases().all().any(|l| l.holder == held),
        "the held run holds its Leases"
    );
    let epoch = w.kernel().daemon().1.get();
    w.crash();
    let now = w.now;
    let members = |value: serde_json::Value| value.as_object().cloned().expect("an object");
    sw_kernel::faults::write_entry(&w.path, held, epoch, "result", &members(result), now)
        .expect("the doctored result");
    sw_kernel::faults::write_entry(
        &w.path,
        held,
        epoch,
        "settled",
        &members(json!({"leases_released": []})),
        now,
    )
    .expect("the doctored settlement");
    held
}

/// A commit that touches only a new Operation: a new Intent.
fn commit_another(w: &mut World) {
    w.submit(person(
        "build.run.v1",
        "after",
        json!({"machine": "apple/a"}),
    ))
    .expect("the other Intent commits");
}

/// A commit that touches `op`: a person's note on it.
fn note_on(w: &mut World, op: OperationId, revision: u32) -> Result<(), KernelError> {
    let now = w.now;
    w.kernel()
        .deliver(
            op,
            OperationIntent::Note {
                key: key(&format!("note-{revision}")),
                text: "a note".into(),
                revision,
            },
            &"example@mac".parse().expect("person"),
            now,
        )
        .map(|_| ())
}

/// The breach the doctored store holds, as the rest check names it.
fn at_rest(w: &mut World) -> Vec<String> {
    let now = w.now;
    let read = Read::at_rest(w.kernel(), now, Vec::new()).expect("the log reads");
    check_all(&read).iter().map(ToString::to_string).collect()
}

#[test]
fn every_invariant_has_one_scope_and_the_kernel_holds_the_commit_and_rest_ones() {
    assert_eq!(Invariant::ALL.len(), 13);
    let names: std::collections::BTreeSet<&str> = Invariant::ALL.iter().map(|i| i.name()).collect();
    assert_eq!(names.len(), 13, "each name once");
    let commit: Vec<&str> = Invariant::ALL
        .iter()
        .filter(|i| i.scope() == Scope::Commit)
        .map(|i| i.name())
        .collect();
    assert_eq!(
        commit,
        [
            "intent_entry_before_effect_begun",
            "result_entry_before_published",
            "no_effect_begun_after",
            "exclusive_lease_single_holder",
            "every_wait_subject_indexed",
        ]
    );
}

/// A debug kernel stops at the one commit that touches the broken Operation, with the
/// invariant's name: the store opens, a commit on another Operation passes, and the note on
/// the settled run that still holds its Lease panics.
#[test]
fn a_commit_that_touches_a_broken_operation_panics_with_its_name() {
    let mut w = World::new();
    let held = settled_behind_the_kernels_back(&mut w);
    w.open();
    commit_another(&mut w);
    let panicked =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| note_on(&mut w, held, 0)));
    if !cfg!(debug_assertions) {
        assert!(
            matches!(panicked, Ok(Ok(()))),
            "a release build checks nothing"
        );
        return;
    }
    let payload = panicked.expect_err("the note's commit panics");
    let text = payload
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    eprintln!("the note's commit panicked with: {text}");
    assert!(
        text.starts_with(&format!(
            "invariant exclusive_lease_single_holder: settled Operation {held} still holds Lease "
        )),
        "{text}"
    );
}

/// A store an earlier commit left broken opens, and a commit on another Operation passes: the
/// commit check judges only what a transaction touched. The rest check over the whole store
/// names the breach.
#[test]
fn a_store_with_an_old_breach_opens_and_the_rest_check_names_it() {
    let mut w = World::new();
    let held = settled_behind_the_kernels_back(&mut w);
    w.open();
    commit_another(&mut w);
    let named = at_rest(&mut w);
    assert!(
        named.iter().any(|b| b.starts_with(&format!(
            "invariant exclusive_lease_single_holder: settled Operation {held} still holds Lease "
        ))),
        "{named:?}"
    );
}

#[test]
fn the_report_setting_keeps_each_breach_once_and_does_not_panic() {
    fn config() -> KernelConfig {
        KernelConfig {
            faults: Faults {
                on_breach: OnBreach::Report,
                ..Faults::default()
            },
            ..KernelConfig::default()
        }
    }
    let mut w = World::with_config(config);
    let held = settled_behind_the_kernels_back(&mut w);
    w.open();
    commit_another(&mut w);
    assert_eq!(
        w.kernel().take_breaches(),
        [],
        "nothing touched the broken run"
    );
    note_on(&mut w, held, 0).expect("the first note");
    let taken = w.kernel().take_breaches();
    note_on(&mut w, held, 1).expect("the second note");
    if !cfg!(debug_assertions) {
        assert!(taken.is_empty(), "a release build checks nothing");
        return;
    }
    assert_eq!(taken.len(), 1, "{taken:?}");
    assert!(
        taken[0].invariant == Invariant::ExclusiveLeaseSingleHolder
            && taken[0]
                .detail
                .starts_with(&format!("settled Operation {held} still holds Lease")),
        "{taken:?}"
    );
    assert_eq!(
        w.kernel().take_breaches(),
        [],
        "the same breach at the second note is not kept again"
    );
    assert_eq!(w.kernel().breaches(), &taken[..]);
}
