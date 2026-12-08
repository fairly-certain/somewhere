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
///
/// Fails today because `Driver::expire` (`core/driver/src/driver.rs:656-671`) maps every expiry
/// to `Answer::Lost`, causing `RepeatableRead` to restart 5 times and fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "bundle-role-resilience P0: un-ignore in Phase 3 (I3)"]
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

#[derive(Debug)]
struct DynamicShortBundle {
    digest: sw_kernel::bundle::Digest<sw_kernel::bundle::BundleKind>,
}

impl sw_kernel::BundleSource for DynamicShortBundle {
    fn offered(&self) -> Vec<sw_kernel::bundle::Offered> {
        vec![sw_kernel::bundle::Offered {
            id: "dyn-short".into(),
            version: "0.1.0".into(),
            digest: self.digest,
        }]
    }

    fn bundle(
        &self,
        digest: &sw_kernel::bundle::Digest<sw_kernel::bundle::BundleKind>,
    ) -> Option<sw_kernel::bundle::Bundle> {
        if digest != &self.digest {
            return None;
        }
        let mut cap = CapabilityDecl::new(
            CapabilityName::new("dyn.short.v1").expect("cap"),
            SchemaDoc::parse(ANY).expect("schema"),
            SchemaDoc::parse(ANY).expect("schema"),
            Effect::IdempotentWrite(Arc::new(HungEffect)),
            "dyn-short",
        );
        cap.timeout = SignedDuration::from_secs(5);
        Some(sw_kernel::bundle::Bundle {
            id: "dyn-short".into(),
            version: "0.1.0".into(),
            digest: self.digest,
            host: sw_kernel::bundle::Host::Compiled,
            requires: Vec::new(),
            holds: false,
            renderers: BTreeMap::new(),
            decls: vec![cap],
        })
    }
}

struct OkModuleHandler;

impl Execute for OkModuleHandler {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let provider = call.provider.to_owned();
        let digest = call
            .arguments
            .get("digest")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        Box::pin(async move {
            let mut output = serde_json::Map::new();
            output.insert("module".into(), json!({"digest": digest}));
            Ok(Receipt {
                provider,
                native: json!({"ok": true}),
                output,
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

/// Phase 2 (I2): Dynamically loaded bundle capabilities must honor their declared
/// `EffectRequest.timeout` (5 s here) instead of falling back to the old 10-minute default
/// when absent from `Driver`'s static boot registry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_dynamic_bundle_capability_uses_declared_timeout_not_ten_minute_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let digest: sw_kernel::bundle::Digest<sw_kernel::bundle::BundleKind> =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .parse()
            .expect("digest");
    let mut composer = Composer::new();
    composer.adapter("dyn-short");
    let ok = Arc::new(OkModuleHandler);
    let source: Arc<dyn sw_kernel::BundleSource> = Arc::new(DynamicShortBundle { digest });
    composer.modules(
        sw_kernel::ModuleHandlers {
            start: ok.clone(),
            drain: ok.clone(),
            stop: ok.clone(),
            uninstall: ok,
        },
        Arc::clone(&source),
    );

    let composition = composer.compose(1).expect("compose");
    let mut p = policy();
    p.layers = vec![
        Layer::parse(
            "user",
            "layer: user\nversion: 1\nstatements:\n  - id: allow-modules\n    when:\n      action: \"*\"\n      principal: \"*\"\n    effect: allow\n    reason: \"test\"\n",
        )
        .expect("allow layer"),
    ];
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("p2-dyn.db"),
            policy: p,
            kernel: KernelConfig {
                bundles: Some(source),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(43)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    // Start the dynamic bundle so `dyn.short.v1` enters the kernel's dynamic registry.
    let mut start_req = intent("start-dyn", "kernel.module.start.v1");
    start_req.arguments = json!({"bundle": "dyn-short", "digest": digest.to_string()});
    let start_id = submit_accepted(&started.daemon, start_req).await;
    wait_for_rest(&started.daemon).await;
    let start_op = started
        .daemon
        .operation(start_id)
        .await
        .expect("start op")
        .expect("recorded");
    assert!(
        matches!(
            start_op.record.state,
            OperationState::Settled(Terminal::Succeeded)
        ),
        "expected module start to succeed, got {:?}",
        start_op.record.state
    );

    // Submit the dynamically loaded 5 s capability; advancing by 6 s (far below 10 min)
    // must expire attempt 0 and advance restarts.
    let dyn_id = submit_accepted(&started.daemon, intent("dyn-call-1", "dyn.short.v1")).await;
    wait_for_rest(&started.daemon).await;

    clock.advance(SignedDuration::from_secs(6));
    started.daemon.tick();
    wait_for_rest(&started.daemon).await;

    let op = started
        .daemon
        .operation(dyn_id)
        .await
        .expect("dyn op")
        .expect("recorded");
    assert!(
        op.record.restarts.get() >= 1,
        "I2: dynamic capability with 5 s timeout must expire after 6 s (not 10 min), got restarts={}",
        op.record.restarts.get()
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
