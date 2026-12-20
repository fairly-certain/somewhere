//! Driver-level unit tests for contiguous `Input::Submit` group-commit batching:
//! FIFO ordering relative to read/non-submit inputs, flush before `Stop`, and a burst
//! benchmark comparing sequential vs concurrent queued submits.

use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};
use std::time::Instant;

use jiff::Timestamp;
use serde_json::json;
use sw_compute::ManualClock;
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, KernelConfig, Principal, Receipt, RngIds, SchemaDoc, Scope,
    Submitted,
};

use crate::{Composer, CoreError, Daemon, DriverConfig, Open, Started, driver};

struct OkExec;
impl Execute for OkExec {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "t".into(),
                native: json!({}),
                output: serde_json::Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: '*'}, effect: allow}\n",
            )
            .expect("layer"),
        ],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "*".into(),
                resources: vec!["*".into()],
                context: Default::default(),
            }],
        )
        .expect("saved"),
        evaluator: FoldSpec {
            view: "evaluator".into(),
            key: "/k".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        }
        .digest()
        .expect("digest"),
    }
}

fn make_intent(capability: &str, key: &str) -> Intent {
    Intent {
        principal: "p1@host".parse::<Principal>().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("cap"),
        arguments: json!({"id": key}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

fn start_daemon(path: &std::path::Path) -> (Daemon, std::thread::JoinHandle<crate::Exit>) {
    let start_at: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(start_at));
    let mut composer = Composer::new();
    composer.adapter("t");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let cap = CapabilityDecl::new(
        CapabilityName::new("t.work.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(OkExec)),
        "t",
    );
    composer.capability(cap);
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(17)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    (daemon, thread)
}

fn key(k: &str) -> IntentKey {
    IntentKey::new(k).expect("key")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifo_ordering_across_queued_submits_and_reads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, thread) = start_daemon(&dir.path().join("fifo.db"));
    let scope = Scope::root("p1@host".parse::<Principal>().expect("principal"));

    // Block the driver thread on a `read_call` barrier, then construct futures and poll each
    // once synchronously so each `daemon.ask()` sends into the driver's mpsc channel in exact
    // FIFO order.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_d = entered.clone();
    let release_d = release.clone();
    let d_gate = daemon.clone();
    let gate = tokio::spawn(async move {
        d_gate
            .read_call(move |_, _| {
                entered_d.wait();
                release_d.wait();
            })
            .await
            .expect("gate");
    });
    entered.wait();

    let mut f_s1 = Box::pin(daemon.submit(make_intent("t.work.v1", "fifo-1")));
    let mut f_s2 = Box::pin(daemon.submit(make_intent("t.work.v1", "fifo-2")));
    let mut f_k1 = Box::pin(daemon.by_key(scope.clone(), key("fifo-1")));
    let mut f_k2 = Box::pin(daemon.by_key(scope.clone(), key("fifo-2")));
    let mut f_k3 = Box::pin(daemon.by_key(scope.clone(), key("fifo-3")));
    let mut f_s3 = Box::pin(daemon.submit(make_intent("t.work.v1", "fifo-3")));
    let mut f_bad = Box::pin(daemon.submit(make_intent("no.such.cap.v1", "fifo-bad")));
    let mut f_dup = Box::pin(daemon.submit(make_intent("t.work.v1", "fifo-1")));
    let mut f_k3_after = Box::pin(daemon.by_key(scope.clone(), key("fifo-3")));

    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(f_s1.as_mut().poll(&mut cx).is_pending());
    assert!(f_s2.as_mut().poll(&mut cx).is_pending());
    assert!(f_k1.as_mut().poll(&mut cx).is_pending());
    assert!(f_k2.as_mut().poll(&mut cx).is_pending());
    assert!(f_k3.as_mut().poll(&mut cx).is_pending());
    assert!(f_s3.as_mut().poll(&mut cx).is_pending());
    assert!(f_bad.as_mut().poll(&mut cx).is_pending());
    assert!(f_dup.as_mut().poll(&mut cx).is_pending());
    assert!(f_k3_after.as_mut().poll(&mut cx).is_pending());

    release.wait();
    gate.await.expect("join gate");

    let op1 = match f_s1.await.expect("fifo-1") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted, got {other:?}"),
    };
    let op2 = match f_s2.await.expect("fifo-2") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(f_k1.await.expect("k1"), Some(op1));
    assert_eq!(f_k2.await.expect("k2"), Some(op2));
    assert_eq!(
        f_k3.await.expect("k3 before s3"),
        None,
        "ByKey(fifo-3) queued before Submit(fifo-3) must observe None"
    );
    let op3 = match f_s3.await.expect("fifo-3") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted, got {other:?}"),
    };
    match f_bad.await {
        Err(CoreError::Refused(r)) => assert_eq!(r.code, Code::UnknownCapability),
        other => panic!("expected UnknownCapability, got {other:?}"),
    }
    assert_eq!(
        f_dup.await.expect("dup"),
        Submitted::Existing { operation: op1 }
    );
    assert_eq!(
        f_k3_after.await.expect("k3 after s3"),
        Some(op3),
        "ByKey(fifo-3) queued after Submit(fifo-3) must observe Some(op3)"
    );

    daemon.stop();
    let _ = thread.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_submits_flush_before_stop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("stop-flush.db");
    let (daemon, thread) = start_daemon(&path);

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_d = entered.clone();
    let release_d = release.clone();
    let d_gate = daemon.clone();
    let gate = tokio::spawn(async move {
        d_gate
            .read_call(move |_, _| {
                entered_d.wait();
                release_d.wait();
            })
            .await
            .expect("gate");
    });
    entered.wait();

    let mut f1 = Box::pin(daemon.submit(make_intent("t.work.v1", "s1")));
    let mut f2 = Box::pin(daemon.submit(make_intent("t.work.v1", "s2")));
    let mut f3 = Box::pin(daemon.submit(make_intent("t.work.v1", "s3")));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(f1.as_mut().poll(&mut cx).is_pending());
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    assert!(f3.as_mut().poll(&mut cx).is_pending());
    daemon.stop();

    release.wait();
    gate.await.expect("join gate");

    let op1 = match f1.await.expect("s1") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("s1: {other:?}"),
    };
    let op2 = match f2.await.expect("s2") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("s2: {other:?}"),
    };
    let op3 = match f3.await.expect("s3") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("s3: {other:?}"),
    };
    let _ = thread.join();

    // Reopen and confirm all three survived clean stop.
    let (reopened, thread2) = start_daemon(&path);
    let scope = Scope::root("p1@host".parse::<Principal>().expect("principal"));
    assert_eq!(
        reopened.by_key(scope.clone(), key("s1")).await.expect("k1"),
        Some(op1)
    );
    assert_eq!(
        reopened.by_key(scope.clone(), key("s2")).await.expect("k2"),
        Some(op2)
    );
    assert_eq!(
        reopened.by_key(scope, key("s3")).await.expect("k3"),
        Some(op3)
    );
    reopened.stop();
    let _ = thread2.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "opt-in benchmark: run explicitly with --ignored --nocapture"]
async fn driver_burst_64_submits_benchmark() {
    const N: usize = 64;
    let dir_seq = tempfile::tempdir().expect("tempdir");
    let (daemon_seq, thread_seq) = start_daemon(&dir_seq.path().join("seq.db"));
    daemon_seq
        .submit(make_intent("t.work.v1", "warm"))
        .await
        .expect("warm");
    let seq_intents: Vec<Intent> = (0..N)
        .map(|i| make_intent("t.work.v1", &format!("seq-{i:03}")))
        .collect();

    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): driver burst benchmark measurement
    let t_seq = Instant::now();
    for intent in seq_intents {
        daemon_seq.submit(intent).await.expect("seq submit");
    }
    let seq_elapsed = t_seq.elapsed();
    daemon_seq.stop();
    let _ = thread_seq.join();

    let dir_batch = tempfile::tempdir().expect("tempdir");
    let (daemon_batch, thread_batch) = start_daemon(&dir_batch.path().join("batch.db"));
    daemon_batch
        .submit(make_intent("t.work.v1", "warm"))
        .await
        .expect("warm");

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_d = entered.clone();
    let release_d = release.clone();
    let d_gate = daemon_batch.clone();
    let gate = tokio::spawn(async move {
        d_gate
            .read_call(move |_, _| {
                entered_d.wait();
                release_d.wait();
            })
            .await
            .expect("gate");
    });
    entered.wait();

    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut futs = Vec::with_capacity(N);
    for i in 0..N {
        let mut fut =
            Box::pin(daemon_batch.submit(make_intent("t.work.v1", &format!("bat-{i:03}"))));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        futs.push(fut);
    }

    // ast-grep-ignore: no-real-time-in-test-files -- ok(time): driver burst benchmark measurement
    let t_batch = Instant::now();
    release.wait();
    gate.await.expect("join gate");
    for fut in futs {
        assert!(matches!(fut.await, Ok(Submitted::Accepted { .. })));
    }
    let batch_elapsed = t_batch.elapsed();

    let speedup = seq_elapsed.as_secs_f64() / batch_elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "driver submit burst benchmark ({N} submits): seq={:.2} ms ({:.3} ms/op), queued_batch={:.2} ms ({:.3} ms/op), speedup={:.2}x",
        seq_elapsed.as_secs_f64() * 1000.0,
        seq_elapsed.as_secs_f64() * 1000.0 / N as f64,
        batch_elapsed.as_secs_f64() * 1000.0,
        batch_elapsed.as_secs_f64() * 1000.0 / N as f64,
        speedup,
    );

    daemon_batch.stop();
    let _ = thread_batch.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn driver_mixed_batch_commit_failure_errors_all_callers_and_allows_retry() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct DiskFull(Arc<AtomicBool>);
    impl sw_kernel::faults::FaultHook for DiskFull {
        fn at(&mut self, _: &sw_kernel::faults::Boundary) -> sw_kernel::faults::FaultAction {
            sw_kernel::faults::FaultAction::Continue
        }
        fn full(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }

    let full_flag = Arc::new(AtomicBool::new(false));
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("driver-fail.db");
    let start_at: Timestamp = "2026-12-20T12:00:00Z".parse().expect("ts");
    let mut composer = Composer::new();
    composer.adapter("t");
    let any = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("t.work.v1").expect("cap"),
        any.clone(),
        any,
        Effect::IdempotentWrite(Arc::new(OkExec)),
        "t",
    ));
    let composition = composer.compose(1).expect("compose");
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &path,
            policy: policy(),
            kernel: KernelConfig {
                faults: sw_kernel::faults::Faults {
                    hook: Some(Box::new(DiskFull(full_flag.clone()))),
                    ..Default::default()
                },
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(41)),
            clock: Arc::new(ManualClock::new(start_at)),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    // Hold the driver thread on a barrier so a mixed batch queues contiguously.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_d = entered.clone();
    let release_d = release.clone();
    let d_gate = daemon.clone();
    let gate = tokio::spawn(async move {
        d_gate
            .read_call(move |_, _| {
                entered_d.wait();
                release_d.wait();
            })
            .await
            .expect("gate");
    });
    entered.wait();

    full_flag.store(true, Ordering::Release);
    let mut f_ok1 = Box::pin(daemon.submit(make_intent("t.work.v1", "fail-ok-1")));
    let mut f_bad = Box::pin(daemon.submit(make_intent("no.such.cap.v1", "fail-bad")));
    let mut f_ok2 = Box::pin(daemon.submit(make_intent("t.work.v1", "fail-ok-2")));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    assert!(f_ok1.as_mut().poll(&mut cx).is_pending());
    assert!(f_bad.as_mut().poll(&mut cx).is_pending());
    assert!(f_ok2.as_mut().poll(&mut cx).is_pending());

    release.wait();
    gate.await.expect("join gate");

    let e1 = f_ok1.await.expect_err("ok-1 must fail when commit fails");
    let e2 = f_bad
        .await
        .expect_err("bad must fail with outer store error when commit fails");
    let e3 = f_ok2.await.expect_err("ok-2 must fail when commit fails");
    let failed_reason = |label: &str, err: &sw_compose::CoreError| match err {
        sw_compose::CoreError::Failed { reason, .. } => reason.clone(),
        other => panic!("{label}: expected CoreError::Failed store error, got {other:?}"),
    };
    let r1 = failed_reason("ok-1", &e1);
    let r2 = failed_reason("bad", &e2);
    let r3 = failed_reason("ok-2", &e3);
    assert_eq!(r1, "SW_STORE_FAILED");
    assert_eq!(
        r2, r1,
        "refused item must receive the same outer store failure"
    );
    assert_eq!(r3, r1, "ok-2 must receive the same outer store failure");

    let scope = Scope::root("p1@host".parse::<Principal>().expect("principal"));
    for k in ["fail-ok-1", "fail-bad", "fail-ok-2"] {
        assert_eq!(
            daemon.by_key(scope.clone(), key(k)).await.expect("by_key"),
            None
        );
    }

    // Reopen cleanly and verify nothing survived.
    daemon.stop();
    let _ = thread.join();
    let (reopened, thread2) = start_daemon(&path);
    for k in ["fail-ok-1", "fail-bad", "fail-ok-2"] {
        assert_eq!(
            reopened
                .by_key(scope.clone(), key(k))
                .await
                .expect("by_key"),
            None,
            "{k} must stay absent after reopen"
        );
    }

    // Subsequent retries succeed once the fault is gone.
    let op1 = match reopened
        .submit(make_intent("t.work.v1", "fail-ok-1"))
        .await
        .expect("retry ok-1")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted, got {other:?}"),
    };
    let op2 = match reopened
        .submit(make_intent("t.work.v1", "fail-ok-2"))
        .await
        .expect("retry ok-2")
    {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected Accepted, got {other:?}"),
    };
    assert_eq!(
        reopened
            .by_key(scope.clone(), key("fail-ok-1"))
            .await
            .expect("by_key"),
        Some(op1)
    );
    assert_eq!(
        reopened
            .by_key(scope, key("fail-ok-2"))
            .await
            .expect("by_key"),
        Some(op2)
    );
    reopened.stop();
    let _ = thread2.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queue_depth_tracks_submits_across_drain_boundaries() {
    // `MAX_INPUT_DRAIN` is 64 (so one loop iteration takes 1 + 64 = 65 inputs).
    const FIRST_DRAIN: usize = super::MAX_INPUT_DRAIN + 1;
    const TAIL: usize = 9;
    const TOTAL: usize = FIRST_DRAIN + TAIL;

    let dir = tempfile::tempdir().expect("tempdir");
    let (daemon, thread) = start_daemon(&dir.path().join("queue-depth.db"));

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_d = entered.clone();
    let release_d = release.clone();
    let d_gate = daemon.clone();
    let gate = tokio::spawn(async move {
        d_gate
            .read_call(move |_, _| {
                entered_d.wait();
                release_d.wait();
            })
            .await
            .expect("gate");
    });
    entered.wait();

    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut futs = Vec::with_capacity(TOTAL);
    for i in 0..TOTAL {
        let mut fut = Box::pin(daemon.submit(make_intent("t.work.v1", &format!("qd-{i:03}"))));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        futs.push(fut);
    }

    assert_eq!(
        daemon.load().queue_depth,
        TOTAL,
        "queue_depth must equal all queued submits before the drain starts"
    );

    release.wait();
    gate.await.expect("join gate");

    for fut in futs {
        assert!(matches!(fut.await, Ok(Submitted::Accepted { .. })));
    }
    assert_eq!(
        daemon.load().queue_depth,
        0,
        "queue_depth must return to 0 after draining across batch boundaries"
    );

    let scope = Scope::root("p1@host".parse::<Principal>().expect("principal"));
    assert!(
        daemon
            .by_key(scope.clone(), key("qd-000"))
            .await
            .expect("by_key")
            .is_some()
    );
    assert!(
        daemon
            .by_key(scope, key(&format!("qd-{:03}", TOTAL - 1)))
            .await
            .expect("by_key")
            .is_some()
    );

    daemon.stop();
    let _ = thread.join();
}
