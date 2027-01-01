//! Integration tests verifying `GET /v1/views/readiness` Context isolation and pagination.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};
use sw_compute::ManualClock;
use sw_core::driver::{self, Open};
use sw_core::{Composer, DriverConfig};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, KernelConfig, Principal, Receipt, RngIds, SchemaDoc, ViewDecl,
};
use sw_transport::{CONTEXT_HEADER, Owner, Readiness, Transport, app};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

fn allow_all() -> Policy {
    let yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n";
    Policy {
        layers: vec![Layer::parse("test", yaml).expect("policy")],
        ceilings: BTreeMap::new(),
        saved: Saved::new("test", Vec::new()).expect("saved"),
        evaluator: sw_digest::digest(r#"{"evaluator":"readiness-ctx-test"}"#).expect("digest"),
    }
}

#[derive(Debug)]
struct NoopReadinessCap;

impl Execute for NoopReadinessCap {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "readiness".into(),
                native: json!({}),
                output: serde_json::Map::new(),
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct ScopedReadiness;

impl Readiness for ScopedReadiness {
    fn at(&self, steps: &mut Vec<Value>, _now: jiff::Timestamp) {
        steps.push(json!({
            "subject": "daemon",
            "step": "disk headroom",
            "order": 10,
            "holds": true,
            "detail": "plenty of disk space"
        }));
        steps.push(json!({
            "subject": "daemon",
            "step": "schedule:tickets.poll.v1:modal@ctx-a",
            "instance": "modal",
            "context": "ctx-a",
            "order": 20,
            "holds": false,
            "last_reason": "SW_EFFECT_FAILED",
            "last_message": "ctx-a-only-diagnostic",
            "detail": "ctx-a schedule failed"
        }));
        steps.push(json!({
            "subject": "daemon",
            "step": "schedule:tickets.poll.v1:modal@ctx-b",
            "instance": "modal",
            "context": "ctx-b",
            "order": 30,
            "holds": false,
            "last_reason": "SW_EFFECT_FAILED",
            "last_message": "ctx-b-top-secret-token",
            "detail": "ctx-b schedule failed"
        }));
    }
}

async fn http_get_raw(socket: &Path, path: &str, context: Option<&str>) -> (u16, Value) {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let ctx_hdr = context
        .map(|c| format!("{CONTEXT_HEADER}: {c}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nX-Sw-API: 1\r\n{ctx_hdr}Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, body) = text.split_once("\r\n\r\n").expect("http split");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16");
    (status, serde_json::from_str(body).expect("json body"))
}

async fn http_get(socket: &Path, path: &str, context: Option<&str>) -> Value {
    let (status, body) = http_get_raw(socket, path, context).await;
    assert_eq!(status, 200, "unexpected status {status}: {body}");
    body
}

#[tokio::test]
async fn readiness_view_isolates_context_schedule_rows_and_paginates_after_filtering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("readiness");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("readiness.poll.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(NoopReadinessCap)),
        "readiness",
    ));
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "readiness".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("readiness.poll.v1").expect("cap"),
        "/steps",
    ));
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(77)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let socket = dir.path().join("readiness-ctx.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_readiness(Arc::new(ScopedReadiness)),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    // Context A sees contextless daemon check + ctx-a schedule, NEVER ctx-b or its secret.
    let view_a = http_get(&socket, "/v1/views/readiness", Some("ctx-a")).await;
    let body_a = view_a.to_string();
    assert!(
        !body_a.contains("ctx-b-top-secret-token"),
        "leaked ctx-b: {body_a}"
    );
    assert!(
        !body_a.contains("modal@ctx-b"),
        "leaked ctx-b step: {body_a}"
    );
    let steps_a: Vec<&str> = view_a["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["step"].as_str())
        .collect();
    assert_eq!(
        steps_a,
        vec!["disk headroom", "schedule:tickets.poll.v1:modal@ctx-a"]
    );

    // Context A pagination (`rows=1`) is computed AFTER filtering (2 visible rows -> 1 omitted).
    let page_1 = http_get(
        &socket,
        "/v1/views/readiness?rows=1&offset=0",
        Some("ctx-a"),
    )
    .await;
    assert_eq!(page_1["rows"].as_array().expect("rows").len(), 1);
    assert_eq!(page_1["rows"][0]["step"].as_str(), Some("disk headroom"));
    assert_eq!(page_1["omissions"]["rows"].as_u64(), Some(1));
    let continuation = page_1["omissions"]["continuation"]
        .as_str()
        .expect("continuation");
    assert!(
        continuation.ends_with("+1"),
        "expected continuation ending with +1, got {continuation:?}"
    );

    let page_2 = http_get(
        &socket,
        &format!(
            "/v1/views/readiness?rows=1&cursor={}",
            continuation.replace('+', "%2B")
        ),
        Some("ctx-a"),
    )
    .await;
    assert_eq!(page_2["rows"].as_array().expect("rows").len(), 1);
    assert_eq!(
        page_2["rows"][0]["step"].as_str(),
        Some("schedule:tickets.poll.v1:modal@ctx-a")
    );
    assert_eq!(page_2["omissions"]["rows"].as_u64(), Some(0));
    assert!(!page_2.to_string().contains("ctx-b-top-secret-token"));

    // Context B sees its own schedule row and NOT ctx-a's.
    let view_b = http_get(&socket, "/v1/views/readiness", Some("ctx-b")).await;
    let steps_b: Vec<&str> = view_b["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["step"].as_str())
        .collect();
    assert_eq!(
        steps_b,
        vec!["disk headroom", "schedule:tickets.poll.v1:modal@ctx-b"]
    );
    assert!(view_b.to_string().contains("ctx-b-top-secret-token"));
    assert!(!view_b.to_string().contains("ctx-a-only-diagnostic"));

    // `?all_contexts=1` sees both contexts' schedule rows.
    let view_all = http_get(&socket, "/v1/views/readiness?all_contexts=1", None).await;
    let steps_all: Vec<&str> = view_all["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["step"].as_str())
        .collect();
    assert_eq!(
        steps_all,
        vec![
            "disk headroom",
            "schedule:tickets.poll.v1:modal@ctx-a",
            "schedule:tickets.poll.v1:modal@ctx-b",
        ]
    );

    let _ = stop.send(());
    let _ = server.await;
}

struct AlwaysFailLiveSecret;

impl Execute for AlwaysFailLiveSecret {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: sw_kernel::Code::Failed,
                reason: sw_kernel::reason::SW_EFFECT_FAILED,
                message: "ctx-b-live-secret".into(),
                chain: Vec::new(),
                retryable: true,
            })
        })
    }
}

#[derive(Debug)]
struct ContextlessReadiness;

impl Readiness for ContextlessReadiness {
    fn at(&self, steps: &mut Vec<Value>, _now: jiff::Timestamp) {
        steps.push(json!({
            "subject": "daemon",
            "step": "disk headroom",
            "order": 10,
            "holds": true,
            "detail": "plenty of disk space"
        }));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_default_context_schedule_synthesized_only_in_scope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let uid = std::fs::metadata(dir.path()).expect("meta").uid();
    let clock = Arc::new(ManualClock::new(
        "2026-11-28T01:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("readiness");
    composer.capability(CapabilityDecl::new(
        CapabilityName::new("readiness.poll.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(NoopReadinessCap)),
        "readiness",
    ));
    let mut failing_cap = CapabilityDecl::new(
        CapabilityName::new("tickets.poll.v1").expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::RepeatableRead(Arc::new(AlwaysFailLiveSecret)),
        "readiness",
    );
    failing_cap.retention = sw_kernel::Retention::LatestOnly;
    failing_cap.schedule = Some(sw_kernel::Recurrence {
        interval: jiff::SignedDuration::from_secs(30),
        jitter: jiff::SignedDuration::ZERO,
        while_failing: None,
        source: Arc::new(|_| Ok("tickets-src".into())),
        budget: sw_kernel::SourceBudget {
            capacity: 32,
            refill: sw_kernel::Rate {
                tokens_per_hour: 3600.0,
            },
        },
    });
    composer.capability(failing_cap);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "readiness".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("readiness.poll.v1").expect("cap"),
        "/steps",
    ));
    let comp = composer.compose(1).expect("compose");
    let started = driver::open(
        &comp,
        Open {
            path: &dir.path().join("store.db"),
            policy: allow_all(),
            kernel: KernelConfig {
                served_beside: sw_transport::VIEWS.iter().map(|v| (*v).into()).collect(),
                ..KernelConfig::default()
            },
            ids: Box::new(RngIds::seeded(88)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open");

    let ctx_b_op = started
        .daemon
        .submit(sw_kernel::Intent {
            principal: Principal::Daemon(started.daemon.info().id),
            delegation: None,
            parent: None,
            key: sw_kernel::IntentKey::new("tickets-ctx-b").expect("key"),
            capability: CapabilityName::new("tickets.poll.v1").expect("cap"),
            arguments: json!({"instance": "modal"}),
            expires: None,
            preconditions: Vec::new(),
            context: "ctx-b".parse().expect("ctx"),
        })
        .await
        .expect("submit")
        .operation();

    // A schedule can still be Waiting on the previous sample when tick()
    // returns. Advance only after the new result and its next wait commit.
    let mut changes = started.daemon.feed().changes();
    for sample in 1..=3 {
        let next = loop {
            changes.borrow_and_update();
            let read = started
                .daemon
                .operation(ctx_b_op)
                .await
                .expect("read recurring operation")
                .expect("ctx-b schedule");
            let record = read.record;
            assert!(!record.settled(), "schedule settled before sample {sample}");
            assert!(record.runs <= sample, "sample {sample} was skipped");
            if record.runs == sample
                && matches!(
                    record.state,
                    sw_kernel::OperationState::Live(sw_kernel::Live::Waiting)
                )
            {
                let schedule = record.schedule.expect("recurring read");
                assert_eq!(u64::from(schedule.consecutive_failures), sample);
                break schedule.next_at.expect("the next read is scheduled");
            }
            changes.changed().await.expect("driver feed");
        };
        let failing = started
            .daemon
            .failing_schedules()
            .await
            .expect("failing_schedules");
        assert_eq!(
            failing.iter().any(|s| s.operation == ctx_b_op),
            sample == 3,
            "ctx-b is reported only after three consecutive failures, at sample {sample}"
        );
        if sample < 3 {
            clock.set(next);
            started.daemon.tick();
        }
    }

    let socket = dir.path().join("readiness-live.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let router = app(
        Transport::new(started.daemon.clone()).with_readiness(Arc::new(ContextlessReadiness)),
        Owner {
            uid,
            principal: Principal::Person("example@mac".into()),
        },
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(sw_transport::serve(listener, router, async move {
        let _ = stopped.await;
    }));

    // Default context sees zero ctx-b schedule diagnostics across direct GET, operations, readiness, issues.
    let (op_status_default, op_body_default) =
        http_get_raw(&socket, &format!("/v1/operations/{ctx_b_op}"), None).await;
    assert_ne!(
        op_status_default, 200,
        "default context must not read daemon-owned non-default operation: {op_body_default}"
    );
    assert!(!op_body_default.to_string().contains("ctx-b-live-secret"));

    let op_b = http_get(
        &socket,
        &format!("/v1/operations/{ctx_b_op}"),
        Some("ctx-b"),
    )
    .await;
    assert!(
        op_b.to_string().contains("ctx-b-live-secret"),
        "ctx-b must be able to read its own daemon-owned operation: {op_b}"
    );

    let ops_default = http_get(&socket, "/v1/views/operations", None).await;
    assert!(!ops_default.to_string().contains("ctx-b-live-secret"));

    let readiness_default = http_get(&socket, "/v1/views/readiness", None).await;
    assert!(!readiness_default.to_string().contains("ctx-b-live-secret"));
    assert!(!readiness_default.to_string().contains("modal@ctx-b"));

    let issues_default = http_get(&socket, "/v1/views/issues", None).await;
    assert!(!issues_default.to_string().contains("ctx-b-live-secret"));

    // Context B sees its live-synthesized failing schedule row in readiness & issues.
    let readiness_b = http_get(&socket, "/v1/views/readiness", Some("ctx-b")).await;
    let body_b = readiness_b.to_string();
    assert!(
        body_b.contains("ctx-b-live-secret"),
        "expected ctx-b secret: {body_b}"
    );
    let steps_b: Vec<&str> = readiness_b["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .filter_map(|r| r["step"].as_str())
        .collect();
    assert_eq!(
        steps_b,
        vec!["disk headroom", "schedule:tickets.poll.v1:modal@ctx-b"]
    );

    // Pagination (`rows=1`) works cleanly across receipt + live schedule rows.
    let page_1 = http_get(
        &socket,
        "/v1/views/readiness?rows=1&offset=0",
        Some("ctx-b"),
    )
    .await;
    assert_eq!(page_1["rows"].as_array().expect("rows").len(), 1);
    assert_eq!(page_1["rows"][0]["step"].as_str(), Some("disk headroom"));
    assert_eq!(page_1["omissions"]["rows"].as_u64(), Some(1));
    let continuation = page_1["omissions"]["continuation"]
        .as_str()
        .expect("continuation");
    let page_2 = http_get(
        &socket,
        &format!(
            "/v1/views/readiness?rows=1&cursor={}",
            continuation.replace('+', "%2B")
        ),
        Some("ctx-b"),
    )
    .await;
    assert_eq!(page_2["rows"].as_array().expect("rows").len(), 1);
    assert_eq!(
        page_2["rows"][0]["step"].as_str(),
        Some("schedule:tickets.poll.v1:modal@ctx-b")
    );
    assert_eq!(page_2["omissions"]["rows"].as_u64(), Some(0));

    // `?subject=machine:local` excludes the daemon-subject schedule row.
    let machine_only = http_get(
        &socket,
        "/v1/views/readiness?subject=machine:local",
        Some("ctx-b"),
    )
    .await;
    assert!(!machine_only.to_string().contains("ctx-b-live-secret"));

    // `?all_contexts=1` includes ctx-b's live schedule row in both readiness and issues.
    let readiness_all = http_get(&socket, "/v1/views/readiness?all_contexts=1", None).await;
    assert!(readiness_all.to_string().contains("ctx-b-live-secret"));
    assert!(readiness_all.to_string().contains("modal@ctx-b"));

    let issues_b = http_get(&socket, "/v1/views/issues", Some("ctx-b")).await;
    assert!(
        issues_b.to_string().contains("ctx-b-live-secret"),
        "expected ctx-b secret in issues: {issues_b}"
    );
    let issues_all = http_get(&socket, "/v1/views/issues?all_contexts=1", None).await;
    assert!(
        issues_all.to_string().contains("ctx-b-live-secret"),
        "expected ctx-b secret in all_contexts issues: {issues_all}"
    );

    let _ = stop.send(());
    let _ = server.await;
}
