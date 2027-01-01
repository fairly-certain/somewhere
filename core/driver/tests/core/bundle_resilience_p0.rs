//! Phase 0 red tests for `bundle-role-call-resilience-plan.md` (I2 outer budget & I3 read timeout).
//!
//! Each ignored test pins a defect confirmed in Phase 0 and is un-ignored by its owning phase:
//!   cargo test -p sw-core --test core bundle_resilience_p0 -- --ignored
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use jiff::SignedDuration;
use serde_json::json;
use sw_compute::ManualClock;
use sw_core::{Composer, Daemon, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationState, Principal, Receipt,
    RngIds, SchemaDoc, Submitted, Terminal,
};

const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");
const ANY: &str = r#"{"type":"object"}"#;

fn policy() -> Policy {
    Policy {
        layers: vec![
            Layer::shipped("test").expect("default"),
            Layer::parse("user", RULES).expect("user"),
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

struct HungEffect;

impl Execute for HungEffect {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(std::future::pending())
    }
}

fn intent(key: &str, capability: &str) -> Intent {
    Intent {
        principal: "p0@host".parse::<Principal>().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("capability"),
        arguments: json!({}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn wait_for_rest(daemon: &Daemon) {
    let mut last = None;
    loop {
        daemon.tick();
        let position = daemon
            .log_reader()
            .await
            .expect("reader")
            .last()
            .expect("last position");
        let load = daemon.load();
        let idle = load.queue_depth == 0;
        let steps = load.steps.count;
        if idle && last.is_some_and(|(p, s)| p == position && steps > s) {
            return;
        }
        if !idle || last.is_none_or(|(p, _)| p != position) {
            last = idle.then_some((position, steps));
        }
    }
}

async fn submit_accepted(daemon: &Daemon, req: Intent) -> OperationId {
    match daemon.submit(req).await.expect("submit") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("expected accepted, got {other:?}"),
    }
}

/// Phase 0 / Test 3 (I3): An uncooperative `RepeatableRead` that hits `Driver::expire` must
/// settle `Failed` with `SW_EFFECT_TIMEOUT` and `restarts == 0` (never `Faulted` after 5
/// restarts with `SW_RESTART_LIMIT`), while an `IdempotentWrite` control still restarts on
/// expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p0_i3_expired_repeatable_read_fails_without_restart_amplification_while_write_restarts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let mut composer = Composer::new();
    composer.adapter("hung");

    let mut hung_read = CapabilityDecl::new(
        CapabilityName::new("p0.hung.read.v1").expect("cap"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::RepeatableRead(Arc::new(HungEffect)),
        "hung",
    );
    hung_read.timeout = SignedDuration::from_secs(15);
    composer.capability(hung_read);

    let mut hung_write = CapabilityDecl::new(
        CapabilityName::new("p0.hung.write.v1").expect("cap"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::IdempotentWrite(Arc::new(HungEffect)),
        "hung",
    );
    hung_write.timeout = SignedDuration::from_secs(15);
    composer.capability(hung_write);

    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("p0.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    let read_id = submit_accepted(&started.daemon, intent("p0-read-1", "p0.hung.read.v1")).await;
    let write_id = submit_accepted(&started.daemon, intent("p0-write-1", "p0.hung.write.v1")).await;
    // Wait until both submitted operations are Live(Running) at t=0 before advancing the clock.
    wait_for_rest(&started.daemon).await;

    // Advance past one 15 s attempt timeout.
    clock.advance(SignedDuration::from_secs(16));
    started.daemon.tick();
    wait_for_rest(&started.daemon).await;

    let read_op = started
        .daemon
        .operation(read_id)
        .await
        .expect("read op")
        .expect("recorded");
    assert_eq!(
        read_op.record.restarts.get(),
        0,
        "I3: expired RepeatableRead must not restart (got restarts={})",
        read_op.record.restarts.get()
    );
    assert!(
        matches!(
            read_op.record.state,
            OperationState::Settled(Terminal::Failed(_))
        ),
        "I3: expired RepeatableRead must settle Failed, got {:?}",
        read_op.record.state
    );
    let reason = read_op
        .record
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map(|e| e.reason.as_str())
        .unwrap_or("");
    assert_eq!(
        reason, "SW_EFFECT_TIMEOUT",
        "I3: expected generic SW_EFFECT_TIMEOUT on expired RepeatableRead"
    );

    // Control: IdempotentWrite keeps restart-based recovery semantics.
    let write_op = started
        .daemon
        .operation(write_id)
        .await
        .expect("write op")
        .expect("recorded");
    assert!(
        write_op.record.restarts.get() >= 1,
        "I3 control: expired IdempotentWrite must still restart (got restarts={})",
        write_op.record.restarts.get()
    );

    started.daemon.stop();
    let _ = started.thread.join();
}

struct BudgetProbe {
    gate: Arc<tokio::sync::Semaphore>,
    entered: Arc<tokio::sync::Notify>,
    observed: Arc<std::sync::Mutex<Vec<(SignedDuration, jiff::Timestamp)>>>,
}

impl Execute for BudgetProbe {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let gate = Arc::clone(&self.gate);
        let entered = Arc::clone(&self.entered);
        let observed = Arc::clone(&self.observed);
        let provider = call.provider.to_owned();
        let hold = call
            .arguments
            .get("hold")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Box::pin(async move {
            let budget = call.budget().expect("driver attaches AttemptBudget");
            let now = budget.now().expect("driver attaches clock");
            observed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((budget.remaining(now), budget.deadline()));
            entered.notify_one();
            if hold {
                let _ = gate.acquire().await;
            }
            Ok(Receipt {
                provider,
                native: json!({"ok": true}),
                output: serde_json::Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

/// Phase 2 (I2): Bulkhead queue time is charged against the same awake attempt budget, and
/// host sleep (`ManualClock::doze`) extends both outer expiry and inner `AttemptBudget`
/// identically.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_bulkhead_queue_wait_reduces_inner_attempt_budget_and_sleep_extends_both() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));

    let mut composer = Composer::new();
    composer.adapter("probe");
    let mut cap = CapabilityDecl::new(
        CapabilityName::new("p2.probe.v1").expect("cap"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::RepeatableRead(Arc::new(BudgetProbe {
            gate: Arc::clone(&gate),
            entered: Arc::clone(&entered),
            observed: Arc::clone(&observed),
        })),
        "probe",
    );
    cap.timeout = SignedDuration::from_secs(15);
    composer.capability(cap);

    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("p2-bulkhead.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(44)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig {
                bulkhead: 1,
                ..DriverConfig::default()
            },
        },
    )
    .expect("open driver");

    // Op 1 acquires the single bulkhead permit at t=0 and holds it.
    let mut op1_req = intent("probe-1", "p2.probe.v1");
    op1_req.arguments = json!({"hold": true});
    let op1_id = submit_accepted(&started.daemon, op1_req).await;
    entered.notified().await;

    // Submit Op 2 at t=0; it queues behind Op 1 on the bulkhead.
    let op2_id = submit_accepted(&started.daemon, intent("probe-2", "p2.probe.v1")).await;
    wait_for_rest(&started.daemon).await;

    // Advance awake clock by 4 s while Op 2 waits in the bulkhead, then simulate a 60 s host
    // sleep (`doze`), then tick the driver so both outer and inner deadlines shift by +60 s.
    clock.advance(SignedDuration::from_secs(4));
    clock.doze(SignedDuration::from_secs(60));
    started.daemon.tick();
    wait_for_rest(&started.daemon).await;

    // Release Op 1 so Op 2 enters its handler at wall=t+64s (awake=t+4s).
    gate.add_permits(1);
    entered.notified().await;
    wait_for_rest(&started.daemon).await;

    for id in [op1_id, op2_id] {
        let op = started
            .daemon
            .operation(id)
            .await
            .expect("op")
            .expect("rec");
        assert!(
            matches!(
                op.record.state,
                OperationState::Settled(Terminal::Succeeded)
            ),
            "expected {id} to succeed after host sleep shift, got {:?}",
            op.record.state
        );
    }

    let readings = observed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert_eq!(readings.len(), 2);
    // Op 1 entered at t=0 with full 15 s remaining.
    assert_eq!(readings[0].0, SignedDuration::from_secs(15));
    // Op 2 queued 4 s awake (plus 60 s host sleep shifted its deadline by +60 s):
    // remaining awake budget MUST be 11 s (15 s - 4 s), NOT 15 s and NOT 0 s!
    assert_eq!(
        readings[1].0,
        SignedDuration::from_secs(11),
        "bulkhead wait must reduce inner budget by 4 s while host sleep extends deadline by 60 s"
    );

    started.daemon.stop();
    let _ = started.thread.join();
}

struct EvidenceHungRead {
    entered: Arc<tokio::sync::Notify>,
}

impl Execute for EvidenceHungRead {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let now = call
            .budget()
            .and_then(|b| b.now())
            .unwrap_or_else(|| "2026-12-08T10:00:00Z".parse().expect("ts"));
        Box::pin(async move {
            let _wait =
                sw_kernel::enter_wait_if_active("pack", "ticket", "ticket.read", "reply", || now);
            self.entered.notify_one();
            std::future::pending().await
        })
    }
}

/// Phase 3 (I3): Pre-abort `WaitEvidence` is preserved into the durable `SW_EFFECT_TIMEOUT`
/// failure message when an active wait was recorded before `Driver::expire`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_expired_read_surfaces_pre_abort_wait_evidence_in_error_message() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let entered = Arc::new(tokio::sync::Notify::new());
    let mut composer = Composer::new();
    composer.adapter("hung");

    let mut cap = CapabilityDecl::new(
        CapabilityName::new("p3.evidence.read.v1").expect("cap"),
        SchemaDoc::parse(ANY).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::RepeatableRead(Arc::new(EvidenceHungRead {
            entered: Arc::clone(&entered),
        })),
        "hung",
    );
    cap.timeout = SignedDuration::from_secs(10);
    composer.capability(cap);

    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("p3-ev.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(45)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    let id = submit_accepted(&started.daemon, intent("p3-ev-1", "p3.evidence.read.v1")).await;
    entered.notified().await;
    clock.advance(SignedDuration::from_secs(11));
    started.daemon.tick();
    wait_for_rest(&started.daemon).await;

    let op = started
        .daemon
        .operation(id)
        .await
        .expect("op")
        .expect("rec");
    assert_eq!(op.record.restarts.get(), 0);
    assert!(matches!(
        op.record.state,
        OperationState::Settled(Terminal::Failed(_))
    ));
    let err = op
        .record
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .expect("error");
    assert_eq!(err.reason.as_str(), "SW_EFFECT_TIMEOUT");
    assert!(
        err.message.contains("pack:ticket:ticket.read (reply)"),
        "expected WaitEvidence in error message, got: {}",
        err.message
    );

    started.daemon.stop();
    let _ = started.thread.join();
}

struct HangFirstThenSucceed {
    calls: Arc<std::sync::atomic::AtomicUsize>,
    first_entered: Arc<tokio::sync::Notify>,
}

impl Execute for HangFirstThenSucceed {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let provider = call.provider.to_owned();
        Box::pin(async move {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                self.first_entered.notify_one();
                std::future::pending().await
            } else {
                let mut output = serde_json::Map::new();
                output.insert("sample".into(), json!(n + 1));
                Ok(Receipt {
                    provider,
                    native: json!({"sample": n + 1}),
                    output,
                    summary: "ok".into(),
                    resource_generation: None,
                })
            }
        })
    }
}

// A quiet queue can still have an effect in flight. Wait for a new committed
// result before checking its state, even when the previous sample also succeeded.
async fn sample(daemon: &Daemon, id: OperationId, expected: u64) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    super::within(&format!("sample {expected} of {id}"), async {
        loop {
            changes.borrow_and_update();
            let read = daemon.operation(id).await.expect("op").expect("rec");
            if read.record.runs >= expected || read.record.settled() {
                assert_eq!(read.record.runs, expected);
                return read;
            }
            changes.changed().await.expect("driver feed");
        }
    })
    .await
}

/// Phase 3 (I3): A recurring `RepeatableRead` sample that times out records a transient
/// `SW_EFFECT_TIMEOUT` failure with zero restarts, keeps the schedule alive, succeeds on the
/// next sample, and survives store reopen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_recurring_read_timeout_fails_only_sample_as_transient_and_schedules_next_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("p3-recur.db");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let first_entered = Arc::new(tokio::sync::Notify::new());

    let make_composition = |calls: Arc<std::sync::atomic::AtomicUsize>,
                            first_entered: Arc<tokio::sync::Notify>| {
        let mut composer = Composer::new();
        composer.adapter("poll");
        let mut cap = CapabilityDecl::new(
            CapabilityName::new("p3.poll.read.v1").expect("cap"),
            SchemaDoc::parse(ANY).expect("schema"),
            SchemaDoc::parse(ANY).expect("schema"),
            Effect::RepeatableRead(Arc::new(HangFirstThenSucceed {
                calls,
                first_entered,
            })),
            "poll",
        );
        cap.timeout = SignedDuration::from_secs(10);
        cap.retention = sw_kernel::Retention::LatestOnly;
        cap.schedule = Some(sw_kernel::Recurrence {
            interval: SignedDuration::from_secs(30),
            jitter: SignedDuration::ZERO,
            while_failing: None,
            source: Arc::new(|_| Ok("poll-src".into())),
            budget: sw_kernel::SourceBudget {
                capacity: 16,
                refill: sw_kernel::Rate {
                    tokens_per_hour: 3600.0,
                },
            },
        });
        composer.capability(cap);
        composer.compose(1).expect("compose")
    };

    let composition = make_composition(Arc::clone(&calls), Arc::clone(&first_entered));
    let started = driver::open(
        &composition,
        Open {
            path: &db,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(46)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    let id = submit_accepted(&started.daemon, intent("p3-poll-1", "p3.poll.read.v1")).await;
    first_entered.notified().await;

    // Sample 1 times out after 10 s -> transient failure, schedule stays open, zero restarts.
    clock.advance(SignedDuration::from_secs(11));
    started.daemon.tick();
    let after_first = sample(&started.daemon, id, 1).await;
    assert!(
        !after_first.record.settled(),
        "recurring read must stay alive after transient timeout"
    );
    assert_eq!(after_first.record.restarts.get(), 0);
    let err = after_first
        .record
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .expect("sample 1 error");
    assert_eq!(err.reason.as_str(), "SW_EFFECT_TIMEOUT");
    assert_eq!(err.persistence, sw_kernel::reason::Persistence::Transient);
    let sched = after_first.record.schedule.as_ref().expect("schedule");
    assert_eq!(sched.consecutive_failures, 1);
    assert!(sched.next_at.is_some());

    // Advance past the 30 s recurrence interval -> sample 2 runs and succeeds.
    clock.advance(SignedDuration::from_secs(31));
    started.daemon.tick();
    let after_second = sample(&started.daemon, id, 2).await;
    assert!(!after_second.record.settled());
    assert_eq!(after_second.record.restarts.get(), 0);
    assert_eq!(
        after_second.record.result.as_ref().expect("res").state,
        sw_kernel::TerminalKind::Succeeded
    );
    assert_eq!(
        after_second
            .record
            .schedule
            .as_ref()
            .expect("schedule")
            .consecutive_failures,
        0
    );

    started.daemon.stop();
    assert_eq!(
        started.thread.join().expect("driver stopped"),
        sw_core::Exit::Stopped
    );

    // Reopen the store and verify the recurring schedule survived cleanly.
    let composition2 = make_composition(Arc::clone(&calls), Arc::new(tokio::sync::Notify::new()));
    let reopened = driver::open(
        &composition2,
        Open {
            path: &db,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(47)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("reopen driver");
    clock.advance(SignedDuration::from_secs(31));
    reopened.daemon.tick();
    let after_reopen = sample(&reopened.daemon, id, 3).await;
    assert!(!after_reopen.record.settled());
    let third = after_reopen.record.result.as_ref().expect("third result");
    assert_eq!(third.state, sw_kernel::TerminalKind::Succeeded);
    assert_eq!(third.output["sample"], 3);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);

    reopened.daemon.stop();
    assert_eq!(
        reopened.thread.join().expect("driver stopped"),
        sw_core::Exit::Stopped
    );
}

/// Phase 3 crash-recovery regression: a one-shot `RepeatableRead` that times out while holding a
/// live non-background child durably records `TIMED_OUT_CHILDREN_WAIT_PURPOSE`; after daemon crash
/// and reopen, waking when the child settles concludes `SW_EFFECT_TIMEOUT` without replaying.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3_timed_out_read_with_live_child_survives_crash_without_replay() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct ParentRead {
        daemon: sw_core::DaemonSlot,
        calls: Arc<AtomicUsize>,
        spawned: Arc<tokio::sync::Notify>,
    }
    impl Execute for ParentRead {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let daemon = self.daemon.get().expect("daemon");
                let _ = daemon
                    .submit(Intent {
                        principal: "p0@host".parse().expect("principal"),
                        delegation: None,
                        parent: Some(call.attempt.operation),
                        key: IntentKey::new("p3-child-1").expect("key"),
                        capability: CapabilityName::new("p3.child.read.v1").expect("cap"),
                        arguments: json!({}),
                        expires: None,
                        preconditions: Vec::new(),
                        context: call.context.clone(),
                    })
                    .await
                    .expect("submit child");
                self.spawned.notify_one();
                std::future::pending().await
            })
        }
    }

    struct ChildRead {
        allow_finish: Arc<std::sync::atomic::AtomicBool>,
        entered: Arc<tokio::sync::Notify>,
    }
    impl Execute for ChildRead {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            let provider = call.provider.to_owned();
            Box::pin(async move {
                self.entered.notify_one();
                if self.allow_finish.load(Ordering::SeqCst) {
                    Ok(Receipt {
                        provider,
                        native: json!({"ok": true}),
                        output: serde_json::Map::new(),
                        summary: "ok".into(),
                        resource_generation: None,
                    })
                } else {
                    std::future::pending().await
                }
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("p3-timeout-child.db");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let parent_calls = Arc::new(AtomicUsize::new(0));
    let parent_spawned = Arc::new(tokio::sync::Notify::new());
    let child_entered = Arc::new(tokio::sync::Notify::new());
    let allow_child_finish = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let make_comp = |calls: Arc<AtomicUsize>,
                     spawned: Arc<tokio::sync::Notify>,
                     entered: Arc<tokio::sync::Notify>,
                     allow: Arc<std::sync::atomic::AtomicBool>| {
        let mut composer = Composer::new();
        composer.adapter("p3child");
        let daemon_slot = composer.daemon();
        let mut parent_cap = CapabilityDecl::new(
            CapabilityName::new("p3.parent.read.v1").expect("cap"),
            SchemaDoc::parse(ANY).expect("schema"),
            SchemaDoc::parse(ANY).expect("schema"),
            Effect::RepeatableRead(Arc::new(ParentRead {
                daemon: daemon_slot,
                calls,
                spawned,
            })),
            "p3child",
        );
        parent_cap.timeout = SignedDuration::from_secs(10);
        composer.capability(parent_cap);

        let mut child_cap = CapabilityDecl::new(
            CapabilityName::new("p3.child.read.v1").expect("cap"),
            SchemaDoc::parse(ANY).expect("schema"),
            SchemaDoc::parse(ANY).expect("schema"),
            Effect::RepeatableRead(Arc::new(ChildRead {
                allow_finish: allow,
                entered,
            })),
            "p3child",
        );
        child_cap.timeout = SignedDuration::from_secs(60);
        composer.capability(child_cap);
        composer.compose(1).expect("compose")
    };

    let comp1 = make_comp(
        Arc::clone(&parent_calls),
        Arc::clone(&parent_spawned),
        Arc::clone(&child_entered),
        Arc::clone(&allow_child_finish),
    );
    let started = driver::open(
        &comp1,
        Open {
            path: &db,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(48)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let Submitted::Accepted {
        operation: parent_id,
        ..
    } = started
        .daemon
        .submit(intent("p3-parent-crash-1", "p3.parent.read.v1"))
        .await
        .expect("submit parent")
    else {
        panic!("expected accepted");
    };
    parent_spawned.notified().await;
    child_entered.notified().await;

    // Expire parent while child is still live -> parent records durable TIMED_OUT_CHILDREN_WAIT_PURPOSE.
    clock.advance(SignedDuration::from_secs(11));
    started.daemon.tick();
    let mut changes = started.daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        let op = started
            .daemon
            .operation(parent_id)
            .await
            .expect("op")
            .expect("rec");
        if op.record.waiting.is_some() && !op.record.effect_open {
            break;
        }
        changes.changed().await.expect("feed");
    }

    // Crash / stop daemon before child settles, wiping volatile `pending_conclusions`.
    started.daemon.stop();
    let _ = started.thread.join();

    // Reopen with child allowed to finish -> child runs and settles, waking parent.
    allow_child_finish.store(true, Ordering::SeqCst);
    let comp2 = make_comp(
        Arc::clone(&parent_calls),
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
        Arc::clone(&allow_child_finish),
    );
    let reopened = driver::open(
        &comp2,
        Open {
            path: &db,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(49)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("reopen");

    let mut changes2 = reopened.daemon.feed().changes();
    // Advance manual clock so the crashed child's recovery backoff fires immediately.
    clock.advance(SignedDuration::from_secs(10));
    reopened.daemon.tick();
    loop {
        changes2.borrow_and_update();
        let op = reopened
            .daemon
            .operation(parent_id)
            .await
            .expect("op")
            .expect("rec");
        if op.record.settled() {
            assert!(
                matches!(
                    op.record.state,
                    OperationState::Settled(Terminal::Failed(_))
                ),
                "expected Failed after crash-recovered timeout, got {:?}",
                op.record.state
            );
            let err = op
                .record
                .result
                .as_ref()
                .and_then(|r| r.error.as_ref())
                .expect("timeout error");
            assert_eq!(err.reason, sw_kernel::reason::SW_EFFECT_TIMEOUT);
            assert_eq!(
                parent_calls.load(Ordering::SeqCst),
                1,
                "timed-out RepeatableRead must NOT replay after crash/reopen"
            );
            break;
        }
        changes2.changed().await.expect("feed");
    }

    reopened.daemon.stop();
    let _ = reopened.thread.join();
}
