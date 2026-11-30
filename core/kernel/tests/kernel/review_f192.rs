//! The review's attack histories on F192 (19 November 2026): each ends with a second writer
//! that must not run, or a person who may not release. h5, h5b and h5c are the cancel accepted
//! before recovery, which ended an interrupted non-replayable write `cancelled` and freed a
//! resource whose state is unknown.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sw_kernel::{
    Code, Kernel, KernelConfig, KernelError, Mode, OperationId, OperationIntent, Principal,
    Resolution, ResourceKind, RngIds, Submitted,
};

use super::support::*;

const MACHINE: &str = "apple/int-9";

fn machine() -> Value {
    json!({"machine": MACHINE})
}

fn me() -> Principal {
    "example@mac".parse().expect("principal")
}

fn holder(w: &mut World, kind: ResourceKind) -> Option<OperationId> {
    w.kernel().leases().holder(kind, MACHINE).map(|l| l.holder)
}

/// Submit, hold the effect, let it run, crash. Kernel left closed.
fn run_then_crash(w: &mut World, capability: &str, held: &str, k: &str) -> OperationId {
    w.hold = vec![held.into()];
    let op = operation_of(
        &w.submit(person(capability, k, machine()))
            .expect("admitted"),
    );
    w.drive();
    assert_eq!(w.held.len(), 1, "the effect is in flight");
    let _performed = block_on(w.held[0].run());
    w.crash();
    w.hold.clear();
    op
}

/// A second notify.leased.v1 writer: it must not run.
fn second_notify_does_not_run(w: &mut World, k: &str, label: &str) -> String {
    let runs = w.fakes.notify.runs().len();
    let answer = w.submit(person("notify.leased.v1", k, machine()));
    let verdict = match &answer {
        Err(KernelError::Refused(r)) => format!("refused {:?}", r.code),
        Ok(s) => {
            let op = operation_of(s);
            w.drive();
            format!("accepted, {}", w.state(op))
        }
        Err(e) => format!("error {e}"),
    };
    let ran = w.fakes.notify.runs().len() > runs;
    eprintln!("REVIEW {label}: second writer {verdict}; ran={ran}");
    assert!(!ran, "{label}: the second writer RAN: {verdict}");
    verdict
}

fn second_deploy_refused(w: &mut World, k: &str, label: &str) {
    let answer = w.submit(person("deploy.v1", k, machine()));
    let refused = matches!(&answer, Err(KernelError::Refused(r)) if r.code == Code::LeaseHeld);
    eprintln!("REVIEW {label}: second deploy {answer:?}");
    assert!(refused, "{label}: second deploy not refused: {answer:?}");
}

fn deliver(
    w: &mut World,
    to: OperationId,
    intent: OperationIntent,
    by: &Principal,
) -> Result<Submitted, KernelError> {
    let now = w.now;
    w.kernel().deliver(to, intent, by, now)
}

fn resolve_intent(
    k: &str,
    resolution: Resolution,
    operation: Option<OperationId>,
) -> OperationIntent {
    OperationIntent::Resolve {
        key: key(k),
        resolution,
        evidence: "the mailer's log".into(),
        operation,
    }
}

#[test]
fn h1_kill_then_recover() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k1", "h1");
}

#[test]
fn h2_kill_twice() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.crash();
    w.open();
    w.drive();
    w.crash();
    w.open();
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k1", "h2");
}

#[test]
fn h3_expiry_sweep_far_past() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    // A writer waits first, so the Lease is waited on and expiry fences it.
    second_notify_does_not_run(&mut w, "k1", "h3-before");
    for _ in 0..10 {
        w.advance(30 * 86_400);
        w.drive();
    }
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k2", "h3-after");
    w.crash();
    w.open();
    w.drive();
    second_notify_does_not_run(&mut w, "k3", "h3-reopened");
}

#[test]
fn h4_abandon_and_cancel_after_recover() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    let a = deliver(
        &mut w,
        op,
        OperationIntent::Abandon {
            key: key("ab"),
            consequence: "x".into(),
        },
        &me(),
    );
    eprintln!("REVIEW h4 abandon: {a:?}");
    let c = deliver(&mut w, op, OperationIntent::Cancel { key: key("c") }, &me());
    eprintln!("REVIEW h4 cancel: {c:?}");
    let u = deliver(&mut w, op, OperationIntent::Undo { key: key("u") }, &me());
    eprintln!("REVIEW h4 undo: {u:?}");
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k1", "h4");
}

/// Gap (b): a cancel recorded after the crash, before recovery steps.
#[test]
fn h5_cancel_accepted_before_recovery() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    let c = deliver(&mut w, op, OperationIntent::Cancel { key: key("c") }, &me());
    eprintln!("REVIEW h5 cancel: {c:?}");
    w.drive();
    let r = w.operation(op);
    eprintln!(
        "REVIEW h5 state={} error={:?} holder={:?}",
        r.state.as_str(),
        r.result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| (e.code, e.reason.clone())),
        holder(&mut w, ResourceKind::Resource)
    );
    second_notify_does_not_run(&mut w, "k1", "h5");
}

/// Gap (b), the other order: a cancel delivered while the effect runs, then the crash.
#[test]
fn h5b_cancel_while_running_then_crash() {
    let mut w = World::new();
    w.hold = vec!["notify.leased.v1".into()];
    let op = operation_of(
        &w.submit(person("notify.leased.v1", "k0", machine()))
            .expect("ok"),
    );
    w.drive();
    let c = deliver(&mut w, op, OperationIntent::Cancel { key: key("c") }, &me());
    eprintln!("REVIEW h5b cancel: {c:?}");
    w.drive();
    let _performed = block_on(w.held[0].run());
    w.crash();
    w.hold.clear();
    w.open();
    w.drive();
    let r = w.operation(op);
    eprintln!(
        "REVIEW h5b state={} error={:?}",
        r.state.as_str(),
        r.result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| (e.code, e.reason.clone()))
    );
    second_notify_does_not_run(&mut w, "k1", "h5b");
}

/// Gap (b) on the deploy shape: the parent cancelled while its submit child is interrupted.
#[test]
fn h5c_deploy_cancelled_before_recovery() {
    let mut w = World::new();
    let parent = run_then_crash(&mut w, "deploy.v1", "deploy.submit.v1", "k0");
    w.open();
    let c = deliver(
        &mut w,
        parent,
        OperationIntent::Cancel { key: key("c") },
        &me(),
    );
    eprintln!("REVIEW h5c cancel: {c:?}");
    w.drive();
    let r = w.operation(parent);
    eprintln!(
        "REVIEW h5c parent state={} error={:?}",
        r.state.as_str(),
        r.result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .map(|e| (e.code, e.reason.clone()))
    );
    second_deploy_refused(&mut w, "k1", "h5c");
}

#[test]
fn h6_restart_between_unknown_and_second_submit() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    w.crash();
    w.open();
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k1", "h6");
    // Deploy shape too.
    let mut w = World::new();
    let parent = run_then_crash(&mut w, "deploy.v1", "deploy.submit.v1", "k0");
    w.open();
    w.drive();
    w.crash();
    w.open();
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Workflow), Some(parent));
    second_deploy_refused(&mut w, "k1", "h6-deploy");
}

fn copy(from: &Path, to: &Path) -> PathBuf {
    let store = to.join("swd.db");
    for suffix in ["", "-wal", "-shm"] {
        let source = PathBuf::from(format!("{}{suffix}", from.display()));
        if source.exists() {
            std::fs::copy(&source, format!("{}{suffix}", store.display())).expect("copy");
        }
    }
    store
}

#[test]
fn h7_restore_to_another_epoch() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    w.crash();
    let dir = tempfile::tempdir().expect("dir");
    let store = copy(&w.path.clone(), dir.path());
    w.advance(3600);
    w.seed += 1;
    let (kernel, recovery) = Kernel::restore(
        &store,
        w.fakes.registry(),
        policy(),
        KernelConfig::default(),
        Box::new(RngIds::seeded(w.seed)),
        w.now,
    )
    .expect("restored");
    w.path = store.clone();
    w.kernel = Some(kernel);
    let transfer = recovery.transfer.expect("transfer");
    deliver(
        &mut w,
        transfer,
        OperationIntent::Establish {
            key: key("e"),
            evidence: "original is off".into(),
        },
        &me(),
    )
    .expect("established");
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k1", "h7");
}

#[test]
fn h8_resolve_by_principals_without_the_right() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    for by in ["agent:claude/run-1", "agent:other/run-9"] {
        let p: Principal = by.parse().expect("principal");
        let r = deliver(
            &mut w,
            op,
            resolve_intent("r-agent", Resolution::ReleaseWithAbsence, None),
            &p,
        );
        eprintln!("REVIEW h8 {by}: {r:?}");
        assert!(r.is_err(), "{by} released it");
    }
    // The agent run that itself asked for the write.
    let mut w2 = World::new();
    let expires = w2.now + jiff::SignedDuration::from_hours(4);
    w2.hold = vec!["notify.leased.v1".into()];
    let a = w2.submit(agent("notify.leased.v1", "ka", machine(), expires));
    eprintln!("REVIEW h8 agent submit: {a:?}");
    if let Ok(s) = a {
        let aop = operation_of(&s);
        w2.drive();
        if w2.held.len() == 1 {
            let _ = block_on(w2.held[0].run());
            w2.crash();
            w2.hold.clear();
            w2.open();
            w2.drive();
            let p: Principal = "agent:claude/run-1".parse().expect("p");
            let r = deliver(
                &mut w2,
                aop,
                resolve_intent("r-own", Resolution::ReleaseWithAbsence, None),
                &p,
            );
            eprintln!("REVIEW h8 own agent resolve: {r:?}");
            assert!(r.is_err(), "the asking agent released it");
            second_notify_does_not_run(&mut w2, "k9", "h8-agent");
        } else {
            eprintln!("REVIEW h8 agent: effect not held ({})", w2.state(aop));
        }
    }
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    second_notify_does_not_run(&mut w, "k1", "h8");
}

#[test]
fn h9_resolve_other_op_twice_and_retry() {
    let mut w = World::new();
    let first = run_then_crash(&mut w, "notify.leased.v1", "notify.leased.v1", "k0");
    w.open();
    w.drive();
    // Address a different, live Operation and name the unknown.
    let other = operation_of(
        &w.submit(person("notify.leased.v1", "k1", machine()))
            .expect("ok"),
    );
    w.drive();
    let r = deliver(
        &mut w,
        other,
        resolve_intent("r-x", Resolution::ReleaseWithAbsence, Some(first)),
        &me(),
    );
    eprintln!("REVIEW h9 to-other: {r:?}");
    assert!(r.is_err());
    for res in [
        Resolution::RetryUnderOriginalAttempt,
        Resolution::ObserveAgain,
    ] {
        let r = deliver(
            &mut w,
            first,
            resolve_intent(&format!("r-{}", res.as_str()), res, None),
            &me(),
        );
        eprintln!("REVIEW h9 {}: {r:?}", res.as_str());
        assert!(r.is_err());
    }
    w.drive();
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(first));
    assert_eq!(w.state(other), "waiting");
    assert_eq!(w.fakes.notify.runs().len(), 1);
    // Resolve twice (different keys, same step): the second is refused, only one release.
    let a = deliver(
        &mut w,
        first,
        resolve_intent("r-1", Resolution::ReleaseWithAbsence, None),
        &me(),
    );
    let b = deliver(
        &mut w,
        first,
        resolve_intent("r-2", Resolution::ReleaseWithAbsence, None),
        &me(),
    );
    eprintln!("REVIEW h9 twice: {a:?} / {b:?}");
    assert!(a.is_ok() && b.is_err());
    w.drive();
    assert_eq!(w.state(other), "succeeded");
}

/// A writer that was already waiting before the crash keeps waiting after recovery.
#[test]
fn h10_writer_waiting_before_the_crash() {
    let mut w = World::new();
    w.hold = vec!["notify.leased.v1".into()];
    let op = operation_of(
        &w.submit(person("notify.leased.v1", "k0", machine()))
            .expect("ok"),
    );
    w.drive();
    let waiter = operation_of(
        &w.submit(person("notify.leased.v1", "k1", machine()))
            .expect("ok"),
    );
    w.drive();
    assert_eq!(w.state(waiter), "waiting");
    let _ = block_on(w.held[0].run());
    w.crash();
    w.hold.clear();
    w.open();
    w.drive();
    eprintln!(
        "REVIEW h10 waiter={} holder={:?}",
        w.state(waiter),
        holder(&mut w, ResourceKind::Resource)
    );
    assert_eq!(holder(&mut w, ResourceKind::Resource), Some(op));
    assert_eq!(w.fakes.notify.runs().len(), 1, "the waiter ran");
}

/// An owned write after the unknown: the owner holds, but the next owned write runs (gap c).
#[test]
fn h11_owned_follow_on_runs_after_unknown() {
    let mut w = World::new();
    let op = run_then_crash(&mut w, "machine.mark.v1", "machine.mark.v1", "k0");
    w.open();
    w.drive();
    let runs = w.fakes.notify.runs().len();
    let next = operation_of(
        &w.submit(person("machine.mark.v1", "k1", machine()))
            .expect("ok"),
    );
    w.drive();
    eprintln!(
        "REVIEW h11 owned follow-on after unknown {op}: {} ran={}",
        w.state(next),
        w.fakes.notify.runs().len() > runs
    );
    let _ = Mode::Owner;
}
