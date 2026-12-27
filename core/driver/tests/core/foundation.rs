//! Activity observer hooks, clock-gap reads through `DaemonHandle`, and on-demand
//! `Daemon::refresh_view_if_stale` (`max_age`) wiring.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compose::{ActivityPhase, ActivitySink, DaemonHandle, OperationActivity};
use sw_compute::{
    Clock, Deps, InstanceConfig, InstanceId, InstanceRegistry, ManualClock, ProviderKind,
};
use sw_core::{Composer, Daemon, DriverConfig, Follow, Open, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Body, Budget, CapabilityDecl, CapabilityName, ClockGap, Completeness, Effect, EffectCall,
    EffectError, EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationId,
    OperationState, Principal, Rate, Receipt, Recurrence, RngIds, SchemaDoc, Seq, SourceBudget,
    Submitted, Terminal, TerminalKind, ViewDecl, ViewRequest,
};

const RULES: &str =
    include_str!("../../../../docs/proposals/forge/core-platform/fixtures/policy-rules.yaml");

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

#[derive(Debug)]
struct RecordingSink {
    events: Mutex<Vec<OperationActivity>>,
}

impl RecordingSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }

    fn snapshot(&self) -> Vec<OperationActivity> {
        self.events.lock().expect("events").clone()
    }
}

impl ActivitySink for RecordingSink {
    fn on_operation_activity(&self, activity: &OperationActivity) {
        self.events.lock().expect("events").push(activity.clone());
    }
}

struct MachineStart;

impl Execute for MachineStart {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machine = call.arguments["machine"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert(
                "machine".into(),
                json!({"machine": machine, "state": "running"}),
            );
            Ok(Receipt {
                provider: "local".into(),
                native: json!({}),
                output,
                summary: "started".into(),
                resource_generation: Some(1),
            })
        })
    }
}

struct CountingInventory {
    reads: AtomicUsize,
}

impl CountingInventory {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            reads: AtomicUsize::new(0),
        })
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl Execute for CountingInventory {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let count = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("instance".into(), Value::String("cloud".into()));
            output.insert(
                "machines".into(),
                json!([{"machine": "cloud/m1", "read_no": count}]),
            );
            output.insert(
                "coverage".into(),
                json!({"status": "checked", "complete": true}),
            );
            Ok(Receipt {
                provider: "cloud".into(),
                native: json!({"read_no": count}),
                output,
                summary: "observed".into(),
                resource_generation: None,
            })
        })
    }
}

async fn wait_settled(daemon: &Daemon, id: OperationId) -> OperationState {
    // Wait until Body::Settled is published on the feed, which runs right after
    // activity::emit in the driver loop so ActivitySink observers are guaranteed up to date.
    let mut cursor = Seq::ZERO;
    let mut changes = daemon.feed().changes();
    loop {
        if let Follow::Entries { entries, .. } = daemon
            .feed()
            .after(cursor, 256, |c| c.entry.operation == id)
        {
            for committed in entries {
                cursor = cursor.max(committed.cursor.seq);
                if matches!(committed.entry.body, Body::Settled(_)) {
                    return daemon
                        .operation(id)
                        .await
                        .expect("read")
                        .expect("recorded")
                        .record
                        .state;
                }
            }
        }
        assert!(changes.changed().await.is_ok(), "feed closed before settle");
    }
}

async fn wait_view_read_no(daemon: &Daemon, expected_read_no: u64) {
    let mut changes = daemon.feed().changes();
    loop {
        let page = daemon
            .view(ViewRequest {
                view: "machines".into(),
                operation: None,
                budget: Budget::default(),
                offset: 0,
                principal: None,
                delegation: None,
                arguments: BTreeMap::new(),
                context: Default::default(),
            })
            .await
            .expect("machines view");
        if page
            .rows
            .first()
            .and_then(|r| r["current"]["read_no"].as_u64())
            .is_some_and(|n| n >= expected_read_no)
        {
            return;
        }
        assert!(changes.changed().await.is_ok(), "feed closed before view");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn activity_sink_and_refresh_and_clock_gap_work_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let start_ts: Timestamp = "2026-11-26T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(ManualClock::new(start_ts));
    let sink = RecordingSink::new();
    let inventory = CountingInventory::new();

    let mut start_cap = CapabilityDecl::new(
        CapabilityName::new("machine.start.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object","required":["machine"],"properties":{"machine":{"type":"string"}}}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(MachineStart)),
        "local",
    );
    start_cap.resource = Some("/machine".into());

    let mut inv_cap = CapabilityDecl::new(
        CapabilityName::new("inventory.observe.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(inventory.clone()),
        "cloud",
    )
    .recurring(Recurrence {
        interval: SignedDuration::from_secs(300),
        jitter: SignedDuration::from_secs(0),
        while_failing: None,
        source: Arc::new(|_| Ok("cloud".into())),
        budget: SourceBudget {
            capacity: 100,
            refill: Rate {
                tokens_per_hour: 6000.0,
            },
        },
    });
    inv_cap.publishes = vec!["machines".into(), "operation".into()];

    let mut instances = InstanceRegistry::new();
    instances
        .register(sw_provider_fake::factory().expect("fake"))
        .expect("register fake");
    let local = instances
        .configure(
            &InstanceConfig {
                id: InstanceId::new("local").expect("id"),
                kind: ProviderKind::new("fake").expect("kind"),
                configuration: json!({}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("configure local")
        .clone();
    let cloud = instances
        .configure(
            &InstanceConfig {
                id: InstanceId::new("cloud").expect("id"),
                kind: ProviderKind::new("fake").expect("kind"),
                configuration: json!({}),
            },
            &Deps::clock(clock.clone()),
        )
        .expect("configure cloud")
        .clone();

    let mut composer = Composer::new();
    composer
        .instance(local)
        .instance(cloud)
        .capability(start_cap)
        .capability(inv_cap)
        .fold(ViewDecl {
            fold: FoldSpec {
                view: "machines".into(),
                key: "/machine".into(),
                replace: true,
                stale_seconds: Some(300),
                unavailable_seconds: Some(900),
            },
            capability: CapabilityName::new("inventory.observe.v1").expect("cap"),
            rows: "/machines".into(),
            completeness: Some(Completeness {
                complete: "/coverage/complete".into(),
                detail: "/coverage/detail".into(),
            }),
            source: Some("/instance".into()),
            updates: Vec::new(),
            resources: None,
            dynamic: None,
            index: None,
            partition: Default::default(),
        })
        .activity_sink(sink.clone());

    let composition = composer.compose(36).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(41)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");
    let daemon = started.daemon;

    // 1. Run machine.start.v1 and verify ActivitySink observes Begun + Settled with target_machine.
    let Submitted::Accepted {
        operation: start_op,
        ..
    } = daemon
        .submit(Intent {
            principal: Principal::Person("example@mac".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("start-m1").expect("key"),
            capability: CapabilityName::new("machine.start.v1").expect("cap"),
            arguments: json!({"machine": "local/m-0001"}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit start")
    else {
        panic!("expected Accepted");
    };
    assert_eq!(
        wait_settled(&daemon, start_op).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    let events: Vec<OperationActivity> = sink
        .snapshot()
        .into_iter()
        .filter(|e| e.operation == start_op)
        .collect();
    assert!(
        events.iter().any(|e| {
            e.phase == ActivityPhase::Begun
                && e.capability.as_str() == "machine.start.v1"
                && e.target_machine.as_deref() == Some("local/m-0001")
        }),
        "expected Begun activity for machine.start.v1: {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.phase == ActivityPhase::Settled(TerminalKind::Succeeded)
                && e.capability.as_str() == "machine.start.v1"
                && e.target_machine.as_deref() == Some("local/m-0001")
        }),
        "expected Settled activity for machine.start.v1: {events:?}"
    );

    // 2. Start recurring inventory read and test refresh_view_if_stale (max_age).
    let _inv_op = daemon
        .submit(Intent {
            principal: Principal::Person("example@mac".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("inv-cloud").expect("key"),
            capability: CapabilityName::new("inventory.observe.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: Default::default(),
        })
        .await
        .expect("submit inv");
    wait_view_read_no(&daemon, 1).await;

    // 10s later: max_age=60 is fresh -> does not trigger a read.
    clock.advance(SignedDuration::from_secs(10));
    let person = Principal::Person("example@mac".into());
    let triggered_fresh = daemon
        .refresh_view_if_stale("machines", 60, 2, person.clone())
        .await
        .expect("refresh fresh");
    assert!(!triggered_fresh);
    assert_eq!(inventory.reads(), 1);

    let person = Principal::Person("example@mac".into());
    let triggered_force = daemon
        .refresh_view_if_stale("machines", 0, 2, person.clone())
        .await
        .expect("refresh force");
    assert!(triggered_force);
    wait_view_read_no(&daemon, 2).await;

    // 3. Verify DaemonHandle clock-gap query detects a host sleep via ManualClock::doze.
    let handle: &dyn DaemonHandle = &daemon;
    assert_eq!(handle.last_clock_gap().await.expect("gap"), None);
    let before_jump = clock.now();
    clock.doze(SignedDuration::from_secs(120));
    // Complete one driver round-trip so the loop returns to `self.now()` and detects the gap.
    let _ = daemon.operation(start_op).await.expect("round-trip");
    let gap = handle.last_clock_gap().await.expect("gap");
    assert_eq!(gap, Some(ClockGap::Slept(SignedDuration::from_secs(120))));
    let since = handle
        .clock_gaps_since(before_jump)
        .await
        .expect("gaps since");
    assert_eq!(since.len(), 1);
    assert_eq!(
        since[0].gap,
        ClockGap::Slept(SignedDuration::from_secs(120))
    );

    let first_epoch = daemon.info().epoch;
    daemon.stop();
    let _ = started.thread.join();

    // 4. Reopen on the same SQLite store (epoch increments, per-daemon refresh_seq resets to 1):
    // refresh_view_if_stale must still trigger a fresh read instead of colliding with epoch 1's key.
    let reopened = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("reopen");
    assert!(
        reopened.daemon.info().epoch > first_epoch,
        "reopen must advance daemon epoch"
    );
    let triggered_after_restart = reopened
        .daemon
        .refresh_view_if_stale("machines", 0, 2, person)
        .await
        .expect("refresh after restart");
    assert!(triggered_after_restart);
    wait_view_read_no(&reopened.daemon, 3).await;
    reopened.daemon.stop();
    let _ = reopened.thread.join();
}
