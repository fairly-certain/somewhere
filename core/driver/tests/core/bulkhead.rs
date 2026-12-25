//! Seven concurrent starts on one fake instance with a 3 s start under the driver's default
//! bulkhead (`DriverConfig::bulkhead`, 4 by default) on a manual clock (finding F30).
//!
//! All seven agents submit starts at virtual `t = 0`. Four acquire the bulkhead permits at once
//! (`0 s` queue wait) and finish at `t = 3 s`; the remaining three wait for freed permits (`3 s`
//! queue wait) and finish at `t = 6 s`, with peak concurrency capped at 4.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Clock, Deps, InstanceConfig, InstanceId, InstanceRegistry, Lifecycle, LifecycleAction,
    OperationContext, ProviderKind, TransitionRequest, resource_of,
};
use sw_core::{Composer, Daemon, DriverConfig, Exit, Open, Started, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Disposition, Effect, EffectCall, EffectError,
    EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, LeaseDecl, Mode, OperationId,
    OperationState, Principal, Receipt, Reconcilable, ResourceKind, RngIds, SchemaDoc, Submitted,
    Terminal, ViewDecl, ViewRequest,
};
use tokio::sync::watch;

const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");
const MACHINE_INPUT: &str =
    r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#;
const ANY: &str = r#"{"type":"object"}"#;

/// Seven concurrent agents starting seven machines on one instance (F30).
const AGENTS: usize = 7;
/// Each fake start runs for 3 s on the manual clock (F30).
const START_DURATION: SignedDuration = SignedDuration::from_secs(3);
/// Bounds a hang; no wait runs it out because each ends on its event.
const WAIT: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct ClockState {
    now: Timestamp,
    awake: Duration,
    next_id: u64,
    sleepers: BTreeMap<u64, (Timestamp, Waker)>,
}

/// A manual clock whose sleeps register under the same mutex `advance` locks, so no concurrent
/// worker ever misses a wakeup and the test observes the exact count of sleeping effects before
/// advancing virtual time.
#[derive(Debug)]
struct SimulatedClock {
    state: Mutex<ClockState>,
    waiting: watch::Sender<usize>,
}

impl SimulatedClock {
    fn new(at: Timestamp) -> Self {
        let (waiting, _) = watch::channel(0);
        Self {
            state: Mutex::new(ClockState {
                now: at,
                awake: Duration::ZERO,
                next_id: 0,
                sleepers: BTreeMap::new(),
            }),
            waiting,
        }
    }

    fn advance(&self, span: SignedDuration) -> Timestamp {
        let (now, due) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Ok(next) = state.now.checked_add(span)
                && next > state.now
            {
                state.now = next;
                state.awake = state.awake.saturating_add(span.unsigned_abs());
            }
            let now = state.now;
            let due_ids: Vec<u64> = state
                .sleepers
                .iter()
                .filter(|(_, (until, _))| *until <= now)
                .map(|(id, _)| *id)
                .collect();
            let mut due = Vec::with_capacity(due_ids.len());
            for id in due_ids {
                if let Some((_, waker)) = state.sleepers.remove(&id) {
                    due.push(waker);
                }
            }
            self.waiting.send_replace(state.sleepers.len());
            (now, due)
        };
        for waker in due {
            waker.wake();
        }
        now
    }

    async fn wait_for_sleepers(&self, expected: usize) {
        let mut rx = self.waiting.subscribe();
        within(&format!("{expected} sleeping starts"), async move {
            rx.wait_for(|&count| count == expected)
                .await
                .expect("waiting channel open");
        })
        .await;
    }
}

struct SleepFuture<'a> {
    clock: &'a SimulatedClock,
    id: u64,
    until: Option<Timestamp>,
}

impl Future for SleepFuture<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let Some(until) = self.until else {
            return Poll::Ready(());
        };
        let mut state = self
            .clock
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.now >= until {
            state.sleepers.remove(&self.id);
            self.clock.waiting.send_replace(state.sleepers.len());
            Poll::Ready(())
        } else {
            state.sleepers.insert(self.id, (until, cx.waker().clone()));
            self.clock.waiting.send_replace(state.sleepers.len());
            Poll::Pending
        }
    }
}

impl Drop for SleepFuture<'_> {
    fn drop(&mut self) {
        let mut state = self
            .clock
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.sleepers.remove(&self.id).is_some() {
            self.clock.waiting.send_replace(state.sleepers.len());
        }
    }
}

impl Clock for SimulatedClock {
    fn now(&self) -> Timestamp {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now
    }

    fn sleep(&self, span: SignedDuration) -> EffectFuture<'_, ()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let id = state.next_id;
        state.next_id += 1;
        let until = state.now.checked_add(span).ok();
        drop(state);
        Box::pin(SleepFuture {
            clock: self,
            id,
            until,
        })
    }

    fn manual(&self) -> bool {
        true
    }

    fn awake(&self) -> Duration {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .awake
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartTiming {
    machine: String,
    accepted_at: Timestamp,
    entered_at: Timestamp,
    finished_at: Timestamp,
    queue_wait: SignedDuration,
    total: SignedDuration,
}

/// `machine.start.v1` over the fake instance's lifecycle, taking [`START_DURATION`] on the
/// simulated clock and recording concurrency and queue wait behind the driver's bulkhead.
struct TimedStart {
    lifecycle: Arc<dyn Lifecycle>,
    instance: InstanceId,
    clock: Arc<SimulatedClock>,
    completed: watch::Sender<usize>,
    in_flight: Arc<AtomicUsize>,
    max_in_flight: Arc<AtomicUsize>,
    records: Arc<Mutex<Vec<StartTiming>>>,
}

fn receipt(instance: &InstanceId, outcome: &Receipt) -> Receipt {
    let mut output = Map::new();
    if let Some(resource) = resource_of(outcome) {
        output.insert(
            "machine".into(),
            json!({"name": resource.name, "state": resource.state, "id": resource.id}),
        );
    }
    Receipt {
        provider: instance.to_string(),
        native: outcome.native.clone(),
        output,
        summary: "started".into(),
        resource_generation: outcome.resource_generation,
    }
}

impl Execute for TimedStart {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machine = call.arguments["machine"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let accepted_at = call.accepted;
        let op = OperationContext::of(&call, None);
        let request = TransitionRequest {
            resource: machine.clone(),
            action: LifecycleAction::Start,
            generation: None,
            force: false,
        };
        Box::pin(async move {
            // `EffectRequest::start` invokes `execute` only after `Driver::spawn` acquires a
            // permit from the instance's bulkhead semaphore, so `entered_at - accepted_at`
            // measures the exact queue wait behind the bulkhead.
            let entered_at = self.clock.now();
            let queue_wait = entered_at.duration_since(accepted_at);
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(active, Ordering::SeqCst);

            self.clock.sleep(START_DURATION).await;
            let done = self.lifecycle.transition(&op, request).await?;

            let finished_at = self.clock.now();
            // Decrement before returning so `in_flight` drops strictly before `Driver::spawn`
            // drops the bulkhead permit.
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            let len = {
                let mut records = self.records.lock().unwrap_or_else(PoisonError::into_inner);
                records.push(StartTiming {
                    machine,
                    accepted_at,
                    entered_at,
                    finished_at,
                    queue_wait,
                    total: finished_at.duration_since(accepted_at),
                });
                records.len()
            };
            self.completed.send_replace(len);
            Ok(receipt(&self.instance, &done.receipt(&self.instance)))
        })
    }
}

impl Reconcilable for TimedStart {
    fn reconcile<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        let at = sw_compute::LookupContext::of(&call);
        let request = TransitionRequest {
            resource: call.arguments["machine"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            action: LifecycleAction::Start,
            generation: None,
            force: false,
        };
        Box::pin(async move { Ok(self.lifecycle.reconcile(&at, &request).await?) })
    }
}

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

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): an event on the driver or simulated clock
    tokio::time::timeout(WAIT, future)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
}

async fn settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut changes = daemon.feed().changes();
    within(&format!("operation {id} to settle"), async {
        loop {
            changes.borrow_and_update();
            let read = daemon.operation(id).await.expect("read").expect("recorded");
            if read.record.settled() {
                return read.record.state;
            }
            changes.changed().await.expect("the feed");
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seven_concurrent_starts_on_one_instance_measure_bulkhead_queue_wait() {
    let config = DriverConfig::default();
    assert_eq!(config.bulkhead, 4, "default bulkhead is 4");

    let dir = tempfile::tempdir().expect("a temporary directory");
    let t0: Timestamp = "2026-11-07T09:00:00Z".parse().expect("an instant");
    let clock = Arc::new(SimulatedClock::new(t0));
    let deps = Deps::clock(clock.clone());

    let built_fake: Arc<Mutex<Option<sw_provider_fake::Fake>>> = Arc::new(Mutex::new(None));
    let captured = built_fake.clone();
    let mut instances = InstanceRegistry::new();
    instances
        .register(
            sw_provider_fake::factory_with(Arc::new(move |_, fake| {
                *captured.lock().unwrap_or_else(PoisonError::into_inner) = Some(fake.clone());
            }))
            .expect("the fake kind"),
        )
        .expect("register");

    let machines: Vec<Value> = (0..AGENTS)
        .map(|i| json!({"name": format!("local/m-{i:04}"), "state": "stopped"}))
        .collect();
    let local = instances
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("an ID"),
                kind: ProviderKind::new("fake").expect("a kind"),
                configuration: json!({"resources": machines}),
            },
            &deps,
        )
        .expect("configure")
        .clone();
    let fake = built_fake
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .expect("fake provider built");

    let (completed_tx, mut completed_rx) = watch::channel(0usize);
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let records = Arc::new(Mutex::new(Vec::new()));

    let mut start = CapabilityDecl::new(
        CapabilityName::new("machine.start.v1").expect("a capability name"),
        SchemaDoc::parse(MACHINE_INPUT).expect("schema"),
        SchemaDoc::parse(ANY).expect("schema"),
        Effect::ReconcilableWrite(Arc::new(TimedStart {
            lifecycle: local.lifecycle.clone().expect("a lifecycle"),
            instance: local.id.clone(),
            clock: clock.clone(),
            completed: completed_tx,
            in_flight: in_flight.clone(),
            max_in_flight: max_in_flight.clone(),
            records: records.clone(),
        })),
        "local",
    );
    start.leases = vec![LeaseDecl::member(
        ResourceKind::Resource,
        Mode::ExclusiveWrite,
        "/machine",
        SignedDuration::from_mins(10),
    )];
    start.resource = Some("/machine".into());
    start.publishes = vec!["machines".into(), "operation".into()];
    start.recovery.histories.extend([
        sw_kernel::InterruptedHistory::own(
            0,
            json!({"machine": "local/m-0000"}),
            sw_kernel::DispositionKind::Absent,
        ),
        sw_kernel::InterruptedHistory::effect_ran(
            sw_kernel::HistoryOf::Own { semantic: 0 },
            json!({"machine": "local/m-0000"}),
        ),
    ]);

    let mut composer = Composer::new();
    composer
        .capability(start)
        .fold(ViewDecl {
            fold: FoldSpec {
                view: "machines".into(),
                key: "/name".into(),
                replace: false,
                stale_seconds: None,
                unavailable_seconds: None,
            },
            capability: CapabilityName::new("machine.start.v1").expect("a capability name"),
            rows: "/machine".into(),
            completeness: None,
            source: None,
            updates: Vec::new(),
            resources: None,
            dynamic: None,
            index: None,
            partition: Default::default(),
        })
        .instance(local);
    let composition = composer.compose(1).expect("compose");

    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig {
                build: "forge 2026.11.7-test".into(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(30)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: config.clone(),
        },
    )
    .expect("open");

    // Seven concurrent agents submit seven distinct machine starts at virtual t = 0.
    let mut submits = tokio::task::JoinSet::new();
    for i in 0..AGENTS {
        let daemon = daemon.clone();
        submits.spawn(async move {
            let intent = Intent {
                principal: format!("agent-{i}@mac")
                    .parse::<Principal>()
                    .expect("a principal"),
                delegation: None,
                parent: None,
                key: IntentKey::new(format!("start-agent-{i}")).expect("a key"),
                capability: CapabilityName::new("machine.start.v1").expect("a capability name"),
                arguments: json!({"machine": format!("local/m-{i:04}")}),
                expires: None,
                preconditions: Vec::new(),
                context: Default::default(),
            };
            match daemon.submit(intent).await.expect("submitted") {
                Submitted::Accepted { operation, .. } => operation,
                other => panic!("not accepted: {other:?}"),
            }
        });
    }
    let mut operations = Vec::with_capacity(AGENTS);
    while let Some(id) = submits.join_next().await {
        operations.push(id.expect("submit task"));
    }

    // Wave 1 (t = 0 s): the driver spawns all 7 effects into the instance's bulkhead,
    // 4 acquire permits and sleep, and 3 queue behind the bulkhead.
    within("all 7 starts to be spawned by the driver", async {
        while daemon.load().in_flight.values().sum::<usize>() < AGENTS {
            let _ = daemon.operation(operations[0]).await.expect("read");
        }
    })
    .await;
    clock.wait_for_sleepers(config.bulkhead).await;

    assert_eq!(in_flight.load(Ordering::SeqCst), 4);
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 4);
    assert_eq!(
        records.lock().unwrap_or_else(PoisonError::into_inner).len(),
        0,
        "no start finishes before virtual t = 3 s"
    );

    // Advance virtual time to t = 3 s: the first 4 starts finish and release their permits,
    // unblocking the 3 queued starts into wave 2.
    assert_eq!(clock.advance(START_DURATION), t0 + START_DURATION);
    daemon.tick();

    within("first 4 starts to finish", async {
        completed_rx
            .wait_for(|&count| count == config.bulkhead)
            .await
            .expect("completed channel open");
    })
    .await;
    clock.wait_for_sleepers(AGENTS - config.bulkhead).await;

    assert_eq!(in_flight.load(Ordering::SeqCst), 3);
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 4);

    // Advance virtual time to t = 6 s: the remaining 3 starts finish.
    assert_eq!(
        clock.advance(START_DURATION),
        t0 + START_DURATION + START_DURATION
    );
    daemon.tick();

    for id in &operations {
        assert_eq!(
            settled(&daemon, *id).await,
            OperationState::Settled(Terminal::Succeeded)
        );
    }

    assert_eq!(in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        config.bulkhead,
        "peak concurrency matches DriverConfig::bulkhead"
    );

    let timings = records
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(timings.len(), AGENTS);
    assert_eq!(
        fake.ledger().effects().len(),
        AGENTS,
        "every start ran once on the fake instance"
    );

    let mut started_machines: Vec<String> = timings.iter().map(|t| t.machine.clone()).collect();
    started_machines.sort();
    let expected_machines: Vec<String> = (0..AGENTS).map(|i| format!("local/m-{i:04}")).collect();
    assert_eq!(started_machines, expected_machines);
    for timing in &timings {
        assert_eq!(timing.accepted_at, t0);
        assert_eq!(timing.entered_at, timing.accepted_at + timing.queue_wait);
        assert_eq!(timing.finished_at, timing.entered_at + START_DURATION);
    }

    let mut queue_waits: Vec<SignedDuration> = timings.iter().map(|t| t.queue_wait).collect();
    queue_waits.sort();
    assert_eq!(
        queue_waits,
        vec![
            SignedDuration::ZERO,
            SignedDuration::ZERO,
            SignedDuration::ZERO,
            SignedDuration::ZERO,
            SignedDuration::from_secs(3),
            SignedDuration::from_secs(3),
            SignedDuration::from_secs(3),
        ],
        "exact bulkhead queue wait distribution across 7 starts: {timings:?}"
    );

    let mut totals: Vec<SignedDuration> = timings.iter().map(|t| t.total).collect();
    totals.sort();
    assert_eq!(
        totals,
        vec![
            SignedDuration::from_secs(3),
            SignedDuration::from_secs(3),
            SignedDuration::from_secs(3),
            SignedDuration::from_secs(3),
            SignedDuration::from_secs(6),
            SignedDuration::from_secs(6),
            SignedDuration::from_secs(6),
        ],
        "exact start latency distribution across 7 starts: {timings:?}"
    );

    let makespan = clock.now().duration_since(t0);
    assert_eq!(makespan, SignedDuration::from_secs(6));

    // Verify all 7 machines are running in the folded View.
    let page = daemon
        .view(ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the machines View");
    assert_eq!(page.rows.len(), AGENTS);
    for row in &page.rows {
        assert_eq!(row["current"]["state"], "running");
    }

    let wait_secs: Vec<i64> = queue_waits.iter().map(SignedDuration::as_secs).collect();
    let total_secs: Vec<i64> = totals.iter().map(SignedDuration::as_secs).collect();
    eprintln!(
        "F30 | 7 concurrent 3 s starts on one fake instance (bulkhead={}): peak_in_flight={}, queue_wait_s={wait_secs:?}, total_s={total_secs:?}, makespan={}s",
        config.bulkhead,
        max_in_flight.load(Ordering::SeqCst),
        makespan.as_secs()
    );

    daemon.stop();
    assert_eq!(thread.join().expect("the driver"), Exit::Stopped);
}
