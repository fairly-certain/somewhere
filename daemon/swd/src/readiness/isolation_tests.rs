//! End-to-end receipt isolation regression test for `readiness.check.daemon.v1`:
//! failing schedules in non-default Contexts must never be persisted into the daemon's
//! default-Context readiness operation receipt or exposed via `operations`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::SignedDuration;
use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Code, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, Intent, IntentKey, KernelConfig, Live, OperationId, OperationState, Principal, Rate,
    Receipt, Recurrence, Retention, RngIds, SchemaDoc, SourceBudget, ViewRequest, reason,
};

use crate::readiness::{self, CHECK, Installed, Running, SUBJECT, Store};

const CTX_B_SECRET: &str = "ctx-b-private-secret";
const DEFAULT_SECRET: &str = "default-public-diagnostic";

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"readiness-isolation-test"}"#)
            .expect("digest"),
    }
}

struct AlwaysFail {
    calls: Arc<AtomicUsize>,
    message: &'static str,
}

impl Execute for AlwaysFail {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let msg = self.message;
        Box::pin(async move {
            Err(EffectError {
                code: Code::Failed,
                reason: reason::SW_EFFECT_FAILED,
                message: msg.into(),
                chain: Vec::new(),
                retryable: true,
            })
        })
    }
}

fn failing_cap(name: &str, calls: Arc<AtomicUsize>, message: &'static str) -> CapabilityDecl {
    let mut cap = CapabilityDecl::new(
        CapabilityName::new(name).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(AlwaysFail { calls, message })),
        "test-sched",
    );
    cap.retention = Retention::LatestOnly;
    cap.schedule = Some(Recurrence {
        interval: SignedDuration::from_secs(30),
        jitter: SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("test-sched".into())),
        budget: SourceBudget {
            capacity: 32,
            refill: Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    cap
}

async fn wait_for_failures(
    daemon: &sw_core::Daemon,
    clock: &ManualClock,
    default_op: OperationId,
    ctx_b_op: OperationId,
) {
    let mut changes = daemon.feed().changes();
    for _ in 0..200 {
        let failing = daemon.failing_schedules().await.expect("failing_schedules");
        if failing.iter().any(|s| s.operation == default_op)
            && failing.iter().any(|s| s.operation == ctx_b_op)
        {
            return;
        }
        // Only advance the manual clock once neither scheduled operation has an
        // attempt actively running; jumping past the 600s read timeout mid-attempt
        // produces SW_EFFECT_TIMEOUT instead of AlwaysFail's diagnostic error.
        let mut active = false;
        for op in [default_op, ctx_b_op] {
            if let Some(read) = daemon.operation(op).await.expect("operation")
                && matches!(
                    read.record.state,
                    OperationState::Live(Live::Accepted | Live::Running)
                )
            {
                active = true;
            }
        }
        if !active {
            clock.advance(SignedDuration::from_secs(60));
            daemon.tick();
        }
        if changes.changed().await.is_err() {
            break;
        }
    }
    panic!("schedules did not reach failing threshold");
}

async fn wait_for_result(daemon: &sw_core::Daemon, op: OperationId) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    for _ in 0..40 {
        if let Some(read) = daemon.operation(op).await.expect("operation")
            && read.record.result.is_some()
        {
            return read;
        }
        changes
            .changed()
            .await
            .expect("feed closed before readiness result");
    }
    panic!("readiness operation {op} did not record a result");
}

#[derive(Debug)]
struct EnoughSpace;

impl sw_kernel::Volume for EnoughSpace {
    fn free(&self, _: &std::path::Path) -> std::io::Result<u64> {
        Ok(4 << 30)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_receipt_excludes_non_default_context_failing_schedules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = dir.path().join("store.db");
    let clock = Arc::new(ManualClock::new(
        "2026-12-20T09:00:00Z".parse().expect("ts"),
    ));
    let default_calls = Arc::new(AtomicUsize::new(0));
    let ctx_b_calls = Arc::new(AtomicUsize::new(0));

    let mut composer = Composer::new();
    composer.adapter("test-sched");
    composer.capability(failing_cap(
        "default.poll.v1",
        Arc::clone(&default_calls),
        DEFAULT_SECRET,
    ));
    composer.capability(failing_cap(
        "ctxb.poll.v1",
        Arc::clone(&ctx_b_calls),
        CTX_B_SECRET,
    ));
    let store = Store {
        path: db.clone(),
        gauge: sw_kernel::Gauge {
            floor: sw_kernel::Gauge::FLOOR,
            volume: Arc::new(EnoughSpace),
        },
    };
    readiness::register(
        &mut composer,
        Running {
            activated: false,
            schedules: true,
        },
        sw_federation::Listener::off(),
        Installed::under(dir.path()),
        store,
        None,
        None,
    )
    .expect("register readiness");

    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &db,
            policy: allow_all(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(91)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open driver");

    let default_op = started
        .daemon
        .submit(Intent {
            principal: Principal::Person("owner@mac".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("sched-default").expect("key"),
            capability: CapabilityName::new("default.poll.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit default")
        .operation();

    let ctx_b_op = started
        .daemon
        .submit(Intent {
            principal: Principal::Person("owner@mac".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new("sched-ctx-b").expect("key"),
            capability: CapabilityName::new("ctxb.poll.v1").expect("cap"),
            arguments: json!({"instance": "modal"}),
            expires: None,
            preconditions: Vec::new(),
            context: "ctx-b".parse().expect("ctx"),
        })
        .await
        .expect("submit ctx-b")
        .operation();

    wait_for_failures(&started.daemon, &clock, default_op, ctx_b_op).await;

    let check_op = started
        .daemon
        .submit(Intent {
            principal: Principal::Daemon(started.daemon.info().id),
            delegation: None,
            parent: None,
            key: IntentKey::new("readiness-isolation-check").expect("key"),
            capability: CapabilityName::new(CHECK).expect("cap"),
            arguments: json!({"subject": SUBJECT}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        })
        .await
        .expect("submit readiness check")
        .operation();

    let mut read = wait_for_result(&started.daemon, check_op).await;
    let _ = started
        .daemon
        .hydrate_operation_result(&mut read, 1 << 20)
        .await;
    assert!(
        read.record
            .result
            .as_ref()
            .and_then(|r| r.error.as_ref())
            .is_none(),
        "readiness check failed: {:?}",
        read.record.result
    );
    let receipt_json = serde_json::to_string(&read.record.result).expect("serialize result");
    let steps = read
        .record
        .result
        .as_ref()
        .and_then(|r| r.output.get("steps"))
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected output.steps in {:?}", read.record.result));

    assert!(
        steps
            .iter()
            .any(|s| s["key"] == json!("daemon#schedule:default.poll.v1")),
        "default failing schedule must appear in receipt steps: {steps:?}"
    );
    assert!(
        receipt_json.contains(DEFAULT_SECRET),
        "default diagnostic should be present in receipt: {receipt_json}"
    );
    assert!(
        !receipt_json.contains("ctx-b"),
        "receipt leaked ctx-b: {receipt_json}"
    );
    assert!(
        !receipt_json.contains(&ctx_b_op.to_string()),
        "receipt leaked ctx-b operation id: {receipt_json}"
    );
    assert!(
        !receipt_json.contains(CTX_B_SECRET),
        "receipt leaked ctx-b private secret: {receipt_json}"
    );

    // Default-Context `operations` View must not expose ctx-b diagnostics via the readiness row.
    let ops_page = started
        .daemon
        .view(ViewRequest {
            view: "operations".into(),
            context: ContextId::default(),
            ..ViewRequest::default()
        })
        .await
        .expect("operations view");
    let check_row = ops_page
        .rows
        .iter()
        .find(|r| r["id"] == json!(check_op.to_string()))
        .expect("readiness check row in operations view");
    let check_row_json = check_row.to_string();
    assert!(
        !check_row_json.contains("ctx-b"),
        "leaked: {check_row_json}"
    );
    assert!(
        !check_row_json.contains(CTX_B_SECRET),
        "leaked: {check_row_json}"
    );
    assert!(
        !check_row_json.contains(&ctx_b_op.to_string()),
        "leaked: {check_row_json}"
    );
    assert!(
        check_row_json.contains(DEFAULT_SECRET)
            || check_row.pointer("/result/output_artifact").is_some(),
        "expected default schedule diagnostic or output_artifact ref in check row: {check_row_json}"
    );
}
