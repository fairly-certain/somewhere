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
