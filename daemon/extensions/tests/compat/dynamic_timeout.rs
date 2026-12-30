//! Phase 2 (I2) regression test: dynamically loaded bundle capabilities honor their declared
//! `EffectRequest.timeout` instead of falling back to the 10-minute default when absent from
//! `Driver`'s static boot registry.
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

const ANY: &str = r#"{"type":"object"}"#;

struct HungEffect;

impl Execute for HungEffect {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(std::future::pending())
    }
}

#[derive(Debug)]
struct DynamicShortBundle {
    digest: sw_digest::Digest<sw_digest::Bundle>,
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
        digest: &sw_digest::Digest<sw_digest::Bundle>,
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

fn allow_all_policy() -> Policy {
    Policy {
        layers: vec![
            Layer::parse(
                "user",
                "layer: user\nversion: 1\nstatements:\n  - id: allow-modules\n    when:\n      action: \"*\"\n      principal: \"*\"\n    effect: allow\n    reason: \"test\"\n",
            )
            .expect("allow layer"),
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

fn intent(key: &str, capability: &str) -> Intent {
    Intent {
        principal: "p2@host".parse::<Principal>().expect("principal"),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p2_dynamic_bundle_capability_uses_declared_timeout_not_ten_minute_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-08T10:00:00Z".parse().expect("instant"),
    ));
    let digest: sw_digest::Digest<sw_digest::Bundle> =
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
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("p2-dyn.db"),
            policy: allow_all_policy(),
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
    // At rest is not settled: the effect's answer can still be on its way to the driver.
    let mut changes = started.daemon.feed().changes();
    let start_op = loop {
        changes.borrow_and_update();
        let read = started.daemon.operation(start_id).await.expect("start op");
        let read = read.expect("recorded");
        if read.record.settled() {
            break read;
        }
        changes.changed().await.expect("feed");
    };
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
