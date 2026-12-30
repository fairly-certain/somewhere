//! Deterministic hot-path baseline micro-benchmark for `daemon/transport/src/mapping.rs`.
//!
//! Marked `#[ignore]` so normal `cargo test` never flakes or slows down. Run with:
//! `cargo test --release --locked -p sw-transport --test perf_baseline -- --ignored --nocapture`
#![allow(
    clippy::disallowed_methods,
    reason = "micro-benchmark measures elapsed wall-clock time"
)]

use std::collections::BTreeMap;
use std::time::Instant;

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_core::{DaemonInfo, OperationRead};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectDone, EffectError, EffectFuture,
    EffectOutcome, Execute, Intent, IntentKey, Kernel, KernelConfig, Principal, Receipt,
    RegistryBuilder, RngIds, SchemaDoc, Submitted,
};
use sw_transport::mapping;

#[derive(Debug)]
struct BenchHandler;

impl Execute for BenchHandler {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "bench".into(),
                native: json!({"id": "inst-01"}),
                output: Map::from_iter([
                    ("machine".into(), json!({"name": "m1", "state": "running"})),
                    ("elapsed_ms".into(), json!(42)),
                ]),
                summary: "Started m1.".into(),
                resource_generation: Some(3),
            })
        })
    }
}

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_second(1_767_225_600 + secs).expect("timestamp")
}

fn quantile_ns(samples: &mut [u128], num: usize, den: usize) -> u128 {
    samples.sort_unstable();
    let idx = (samples.len().saturating_sub(1) * num) / den;
    samples[idx]
}

#[test]
#[ignore = "perf baseline benchmark; run explicitly with --ignored --nocapture"]
fn bench_mapping_operation_serialisation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("mapping-bench.sqlite");
    let schema = SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
    let mut builder = RegistryBuilder::new(1);
    builder
        .register(CapabilityDecl::new(
            CapabilityName::new("bench.start.v1").expect("cap"),
            schema.clone(),
            schema,
            Effect::IdempotentWrite(std::sync::Arc::new(BenchHandler)),
            "bench",
        ))
        .expect("register");
    let user_yaml = "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {principal: '*', action: '*'}, effect: allow}\n";
    let policy = Policy {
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
    };
    let (mut kernel, _lifetime) = Kernel::open(
        &path,
        builder.build().expect("registry"),
        policy,
        KernelConfig::default(),
        Box::new(RngIds::seeded(7)),
        ts(0),
    )
    .expect("open");
    let intent = Intent {
        principal: Principal::Person("bench@local".into()),
        delegation: None,
        parent: None,
        key: IntentKey::new("map-1").expect("key"),
        capability: CapabilityName::new("bench.start.v1").expect("cap"),
        arguments: json!({"machine": "boat/dev-1", "cpus": 8, "memory_mib": 16384}),
        expires: None,
        preconditions: Vec::new(),
        context: sw_kernel::ContextId::default(),
    };
    let op = match kernel.submit(intent, ts(1)).expect("submit") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("unexpected: {other:?}"),
    };
    let req = kernel
        .step(ts(1))
        .expect("step")
        .effects
        .into_iter()
        .find(|e| e.attempt.operation == op)
        .expect("req");
    kernel
        .effect_done(
            EffectDone {
                attempt: req.attempt,
                outcome: EffectOutcome::Ran(Ok(Receipt {
                    provider: "bench".into(),
                    native: json!({"id": "inst-01"}),
                    output: Map::from_iter([
                        ("machine".into(), json!({"name": "m1", "state": "running"})),
                        ("elapsed_ms".into(), json!(42)),
                    ]),
                    summary: "Started m1.".into(),
                    resource_generation: Some(3),
                })),
            },
            ts(2),
        )
        .expect("done");

    let read = OperationRead {
        record: kernel.operation(op).expect("record").clone(),
        journal: Vec::new(),
        decisions: Vec::new(),
    };
    let (id, epoch) = kernel.daemon();
    let info = DaemonInfo {
        id,
        epoch,
        lifetime: op,
        build: "bench".into(),
        started: ts(0),
        protocol: BTreeMap::new(),
    };

    // Warm up
    for _ in 0..200 {
        let _ = mapping::operation(&read, &info, &|_| None).expect("map");
    }

    let mut samples = Vec::with_capacity(5000);
    for _ in 0..5000 {
        // ast-grep-ignore: no-real-time-in-test-files -- ok(time): micro-benchmark timing
        let t0 = Instant::now();
        let mapped = mapping::operation(&read, &info, &|_| None).expect("map");
        let elapsed = t0.elapsed().as_nanos();
        std::hint::black_box(&mapped);
        samples.push(elapsed);
    }
    let p50 = quantile_ns(&mut samples, 50, 100) as f64 / 1000.0;
    let p95 = quantile_ns(&mut samples, 95, 100) as f64 / 1000.0;
    let mean = (samples.iter().sum::<u128>() as f64 / samples.len() as f64) / 1000.0;
    eprintln!(
        "BENCH transport_mapping_operation iters=5000 p50_us={p50:.2} p95_us={p95:.2} mean_us={mean:.2}"
    );
}
