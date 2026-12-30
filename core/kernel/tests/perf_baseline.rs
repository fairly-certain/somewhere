//! Deterministic hot-path baseline micro-benchmarks for `sw-kernel`.
//!
//! Marked `#[ignore]` so normal `cargo test` never flakes or slows down. Run with:
//! `cargo test --release --locked -p sw-kernel --test perf_baseline -- --ignored --nocapture`
#![allow(
    clippy::disallowed_methods,
    reason = "micro-benchmark measures elapsed wall-clock time on real SQLite files"
)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectDone, EffectError,
    EffectFuture, EffectOutcome, Execute, Intent, IntentKey, Kernel, KernelConfig, OperationId,
    Principal, Receipt, RegistryBuilder, RngIds, SchemaDoc, Submitted, ViewRequest,
};

#[derive(Debug)]
struct NoopHandler {
    evidence_rows: usize,
}

impl Execute for NoopHandler {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let rows = self.evidence_rows;
        Box::pin(async move {
            let mut output = Map::new();
            if rows > 0 {
                let items: Vec<Value> = (0..rows)
                    .map(|i| {
                        json!({
                            "id": format!("row-{i:04}"),
                            "state": "running",
                            "payload": "x".repeat(512),
                        })
                    })
                    .collect();
                output.insert("items".into(), Value::Array(items));
            }
            Ok(Receipt {
                provider: "bench".into(),
                native: json!({}),
                output,
                summary: "ok".into(),
                resource_generation: None,
            })
        })
    }
}

fn allow_all_policy() -> Policy {
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    Policy {
        layers: vec![
            Layer::shipped("bench").expect("shipped"),
            Layer::parse("policy.yaml", user_yaml).expect("user"),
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
        evaluator: sw_digest::digest("{}").expect("digest"),
    }
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_second(1_767_225_600 + secs).expect("timestamp")
}

fn quantile_us(samples: &mut [u128], num: usize, den: usize) -> u128 {
    samples.sort_unstable();
    let idx = (samples.len().saturating_sub(1) * num) / den;
    samples[idx]
}

fn build_kernel(
    path: &std::path::Path,
    settled_limit: usize,
    compaction: bool,
    evidence_rows: usize,
    now: Timestamp,
) -> Kernel {
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("bench.read.v1").expect("cap"),
            schema.clone(),
            schema.clone(),
            Effect::RepeatableRead(Arc::new(NoopHandler { evidence_rows: 0 })),
            "bench",
        ))
        .expect("register read");
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("bench.write.v1").expect("cap"),
            schema.clone(),
            schema.clone(),
            Effect::IdempotentWrite(Arc::new(NoopHandler { evidence_rows: 0 })),
            "bench",
        ))
        .expect("register write");
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("bench.once.v1").expect("cap"),
            schema.clone(),
            schema.clone(),
            Effect::NonReplayable(Arc::new(NoopHandler { evidence_rows: 0 })),
            "bench",
        ))
        .expect("register once");
    let mut ev_decl = CapabilityDecl::new(
        CapabilityName::new("bench.evidence.v1").expect("cap"),
        schema.clone(),
        schema,
        Effect::RepeatableRead(Arc::new(NoopHandler { evidence_rows })),
        "bench",
    );
    ev_decl.evidence = true;
    builder.register(ev_decl).expect("register evidence");

    let mut cfg = KernelConfig {
        settled_limit: Some(settled_limit),
        ..Default::default()
    };
    cfg.own.compaction = compaction;
    let (kernel, _) = Kernel::open(
        path,
        builder.build().expect("registry"),
        allow_all_policy(),
        cfg,
        Box::new(RngIds::seeded(42)),
        now,
    )
    .expect("open kernel");
    kernel
}

fn admit_and_settle(
    kernel: &mut Kernel,
    cap: &str,
    key: &str,
    expires: Option<Timestamp>,
    now: Timestamp,
    output: Map<String, Value>,
) -> OperationId {
    let intent = Intent {
        principal: Principal::Person("bench@local".into()),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(cap).expect("cap"),
        arguments: json!({}),
        expires,
        preconditions: Vec::new(),
        context: ContextId::default(),
    };
    let op = match kernel.submit(intent, now).expect("submit") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected submit outcome: {other:?}"),
    };
    let req = kernel
        .step(now)
        .expect("step")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == op)
        .expect("effect req");
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "bench".into(),
                    native: json!({}),
                    output,
                    summary: "ok".into(),
                    resource_generation: None,
                })),
            },
            now,
        )
        .expect("effect_done");
    op
}

#[test]
#[ignore = "perf baseline benchmark; run explicitly with --ignored --nocapture"]
fn bench_step_and_idle_at_1000_resident_ops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("kernel-step-bench.sqlite");
    let now = ts(0);
    let mut kernel = build_kernel(&path, 1200, false, 0, now);

    // Populate 1,000 resident Operations.
    for i in 0..1000 {
        admit_and_settle(
            &mut kernel,
            "bench.write.v1",
            &format!("seed-{i:04}"),
            None,
            ts(i as i64),
            Map::new(),
        );
    }
    let bench_now = ts(2000);
    // Warm up idle step
    for _ in 0..20 {
        let step = kernel.step(bench_now).expect("warmup idle step");
        assert!(step.effects.is_empty());
    }

    let mut idle_samples = Vec::with_capacity(500);
    for _ in 0..500 {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): micro-benchmark timing
        let t0 = Instant::now();
        let step = kernel.step(bench_now).expect("idle step");
        let elapsed = t0.elapsed().as_nanos();
        assert!(step.effects.is_empty());
        idle_samples.push(elapsed);
    }
    let idle_p50 = quantile_us(&mut idle_samples, 50, 100) as f64 / 1000.0;
    let idle_p95 = quantile_us(&mut idle_samples, 95, 100) as f64 / 1000.0;
    let idle_mean = (idle_samples.iter().sum::<u128>() as f64 / idle_samples.len() as f64) / 1000.0;

    // Active step benchmark: admit 1 new Intent, time `Kernel::step` dispatching it among 1,000 resident ops.
    let mut active_samples = Vec::with_capacity(100);
    for i in 0..100 {
        let t_now = ts(3000 + i);
        let intent = Intent {
            principal: Principal::Person("bench@local".into()),
            delegation: None,
            parent: None,
            key: IntentKey::new(format!("active-{i:04}")).expect("key"),
            capability: CapabilityName::new("bench.write.v1").expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: ContextId::default(),
        };
        let op = match kernel.submit(intent, t_now).expect("submit") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("expected accepted: {other:?}"),
        };
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): micro-benchmark timing
        let t0 = Instant::now();
        let step = kernel.step(t_now).expect("active step");
        let elapsed = t0.elapsed().as_nanos();
        active_samples.push(elapsed);
        let req = step
            .effects
            .into_iter()
            .find(|e| e.attempt.operation == op)
            .expect("dispatched");
        kernel
            .effect_done(
                EffectDone {
                    attempt: req.attempt,
                    outcome: EffectOutcome::Ran(Ok(Receipt {
                        provider: "bench".into(),
                        native: json!({}),
                        output: Map::new(),
                        summary: "ok".into(),
                        resource_generation: None,
                    })),
                },
                t_now,
            )
            .expect("done");
    }
    let act_p50 = quantile_us(&mut active_samples, 50, 100) as f64 / 1000.0;
    let act_p95 = quantile_us(&mut active_samples, 95, 100) as f64 / 1000.0;
    let act_mean =
        (active_samples.iter().sum::<u128>() as f64 / active_samples.len() as f64) / 1000.0;

    eprintln!(
        "BENCH kernel_step_idle_1000ops p50_us={idle_p50:.2} p95_us={idle_p95:.2} mean_us={idle_mean:.2}"
    );
    eprintln!(
        "BENCH kernel_step_active_1000ops p50_us={act_p50:.2} p95_us={act_p95:.2} mean_us={act_mean:.2}"
    );
}

#[test]
#[ignore = "perf baseline benchmark; run explicitly with --ignored --nocapture"]
fn bench_view_cut_and_evidence_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("kernel-evidence-bench.sqlite");
    let now = ts(0);
    let mut kernel = build_kernel(&path, 256, false, 256, now);

    // Populate one evidence-bearing operation with 256 items (~140 KiB JSON).
    let items: Vec<Value> = (0..256)
        .map(|i| {
            json!({
                "id": format!("item-{i:04}"),
                "status": "active",
                "payload": "a".repeat(512),
            })
        })
        .collect();
    let mut output = Map::new();
    output.insert("items".into(), Value::Array(items));
    let op = admit_and_settle(&mut kernel, "bench.evidence.v1", "ev-1", None, now, output);

    // Fetch the retained evidence reference directly from the settled operation record.
    let evidence_ref = kernel
        .operation(op)
        .expect("settled op")
        .result
        .as_ref()
        .expect("result")
        .artifacts
        .first()
        .expect("retained evidence artifact")
        .reference
        .to_string();
    let op_page = kernel
        .read(
            ViewRequest {
                view: "operations".into(),
                operation: Some(op),
                budget: Budget::default(),
                offset: 0,
                principal: Some(Principal::Person("bench@local".into())),
                delegation: None,
                arguments: BTreeMap::new(),
                context: ContextId::default(),
            },
            ts(1),
        )
        .expect("op view");

    // Benchmark 1: fold::cut over 512 x ~1 KiB rows.
    let rows: Vec<Value> = (0..512)
        .map(|i| json!({"id": i, "body": "b".repeat(1000)}))
        .collect();
    let at = op_page.cursor;
    let mut cut_samples = Vec::with_capacity(500);
    for _ in 0..500 {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): micro-benchmark timing
        let t0 = Instant::now();
        let cut = sw_kernel_types::fold::cut(
            &rows,
            sw_kernel_types::fold::canonical_value_len,
            |_| false,
            Budget {
                rows: Some(256),
                bytes: Some(256 * 1024),
            },
            at,
            0,
        );
        let cloned: Vec<Value> = cut
            .kept
            .iter()
            .filter_map(|&i| rows.get(i).cloned())
            .collect();
        let elapsed = t0.elapsed().as_nanos();
        assert!(!cloned.is_empty());
        cut_samples.push(elapsed);
    }
    let cut_p50 = quantile_us(&mut cut_samples, 50, 100) as f64 / 1000.0;
    let cut_p95 = quantile_us(&mut cut_samples, 95, 100) as f64 / 1000.0;
    let cut_mean = (cut_samples.iter().sum::<u128>() as f64 / cut_samples.len() as f64) / 1000.0;

    // Benchmark 2: evidence View read on 256-row evidence artifact.
    let mut ev_samples = Vec::with_capacity(100);
    let mut kept_rows = 0usize;
    for _ in 0..100 {
        let req = ViewRequest {
            view: sw_kernel::evidence::VIEW.into(),
            operation: None,
            budget: Budget {
                rows: Some(256),
                bytes: Some(256 * 1024),
            },
            offset: 0,
            principal: Some(Principal::Person("bench@local".into())),
            delegation: None,
            arguments: BTreeMap::from([
                ("ref".into(), evidence_ref.clone()),
                ("selector".into(), "/items".into()),
            ]),
            context: ContextId::default(),
        };
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): micro-benchmark timing
        let t0 = Instant::now();
        let page = kernel.read(req, ts(2)).expect("evidence read");
        let elapsed = t0.elapsed().as_nanos();
        kept_rows = page.rows.len();
        ev_samples.push(elapsed);
    }
    let ev_p50 = quantile_us(&mut ev_samples, 50, 100) as f64 / 1000.0;
    let ev_p95 = quantile_us(&mut ev_samples, 95, 100) as f64 / 1000.0;
    let ev_mean = (ev_samples.iter().sum::<u128>() as f64 / ev_samples.len() as f64) / 1000.0;

    eprintln!(
        "BENCH view_cut_512rows p50_us={cut_p50:.2} p95_us={cut_p95:.2} mean_us={cut_mean:.2}"
    );
    eprintln!(
        "BENCH evidence_view_read kept_rows={kept_rows} p50_us={ev_p50:.2} p95_us={ev_p95:.2} mean_us={ev_mean:.2}"
    );
}

#[test]
#[ignore = "perf baseline benchmark; run explicitly with --ignored --nocapture"]
fn bench_intent_keys_growth_under_soak() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("kernel-keys-soak.sqlite");
    let now = ts(0);
    let mut kernel = build_kernel(&path, 64, true, 0, now);

    // Admit & settle 300 ops across the 3 effect classes with short expiry (ts(60)).
    let expiry = now + SignedDuration::from_secs(60);
    for i in 0..100 {
        admit_and_settle(
            &mut kernel,
            "bench.read.v1",
            &format!("read-{i:04}"),
            Some(expiry),
            ts(1),
            Map::new(),
        );
        admit_and_settle(
            &mut kernel,
            "bench.write.v1",
            &format!("write-{i:04}"),
            Some(expiry),
            ts(1),
            Map::new(),
        );
        admit_and_settle(
            &mut kernel,
            "bench.once.v1",
            &format!("once-{i:04}"),
            Some(expiry),
            ts(1),
            Map::new(),
        );
    }

    // Advance well past expiry + compaction interval (601..=661s) and step compaction to completion.
    for sec in [700, 710, 720] {
        let _ = kernel.step(ts(sec)).expect("compaction step");
    }
    drop(kernel);

    let conn = rusqlite::Connection::open(&path).expect("open sqlite");
    let total_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM intent_keys", [], |r| r.get(0))
        .expect("count intent_keys");
    let read_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM intent_keys WHERE key LIKE 'read-%'",
            [],
            |r| r.get(0),
        )
        .expect("count read");
    let write_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM intent_keys WHERE key LIKE 'write-%'",
            [],
            |r| r.get(0),
        )
        .expect("count write");
    let once_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM intent_keys WHERE key LIKE 'once-%'",
            [],
            |r| r.get(0),
        )
        .expect("count once");
    eprintln!(
        "BENCH intent_keys_soak_after_compact total={total_rows} repeatable_read={read_rows} idempotent_write={write_rows} non_replayable={once_rows}"
    );
}
