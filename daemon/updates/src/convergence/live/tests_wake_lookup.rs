//! Real production `DaemonDispatch::lookup_start` test over an in-process `sw_core::Composer`
//! and `Daemon`, proving that child-scope lookup matches the original `machine.start.v1`
//! submission once `WakeObligation::parent_operation` is restored.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sw_compute::ManualClock;
use sw_core::{Composer, DriverConfig, Open, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ContextId, Effect, EffectCall, EffectError, EffectFuture,
    Execute, FoldSpec, Intent, IntentKey, KernelConfig, OperationState, Principal, Receipt, RngIds,
    SchemaDoc,
};

use super::super::wake_obligations::{StartOpOutcome, WakeObligation, WakeOperationLookup};
use super::super::{DaemonDispatch, Route};
use crate::convergence::StepContext;

#[derive(Debug)]
struct ParentCap;

impl Execute for ParentCap {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output: Map::new(),
                summary: "parent done".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct FakeStartCap(Arc<Mutex<Result<Value, EffectError>>>);

impl Execute for FakeStartCap {
    fn execute<'a>(
        &'a self,
        _call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let outcome = self.0.lock().expect("lock").clone();
        Box::pin(async move {
            let val = outcome?;
            let output = val.as_object().cloned().unwrap_or_default();
            Ok(Receipt {
                provider: "test".into(),
                native: json!({}),
                output,
                summary: "started".into(),
                resource_generation: None,
            })
        })
    }
}

fn allow_policy() -> Policy {
    let yaml = r#"
version: 1
layer: user
statements:
  - id: allow-test
    when:
      principal: ["*@*", "dmn_*"]
      action: "*"
    effect: allow
    reason: "allow test"
"#;
    Policy {
        layers: vec![
            Layer::shipped("test").expect("shipped"),
            Layer::parse("user", yaml).expect("user"),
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

async fn run_lookup_case(
    start_outcome: Result<Value, EffectError>,
    key_name: &str,
) -> (StartOpOutcome, StartOpOutcome) {
    let dir = tempfile::tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(
        "2026-12-27T15:00:00Z".parse().expect("ts"),
    ));
    let mut composer = Composer::new();
    composer.adapter("test");
    let slot = composer.daemon();
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::FLEET_CONVERGE_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(ParentCap)),
        "test",
    ));
    composer.capability(CapabilityDecl::new(
        CapabilityName::new(sw_names::MACHINE_START_V1).expect("cap"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("in"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("out"),
        Effect::IdempotentWrite(Arc::new(FakeStartCap(Arc::new(Mutex::new(start_outcome))))),
        "test",
    ));
    let composition = composer.compose(1).expect("compose");
    let started = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: allow_policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(42)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("open daemon");
    let daemon = started.daemon.clone();

    let principal = Principal::Person("ops@example.test".into());
    let context = ContextId::default();

    // Submit a real parent Operation in the daemon store.
    let parent_sub = daemon
        .submit(Intent {
            principal: principal.clone(),
            delegation: None,
            parent: None,
            key: IntentKey::new(format!("parent-{key_name}")).expect("key"),
            capability: CapabilityName::new(sw_names::FLEET_CONVERGE_V1).expect("cap"),
            arguments: json!({}),
            expires: None,
            preconditions: Vec::new(),
            context: context.clone(),
        })
        .await
        .expect("submit parent");
    let parent_op = parent_sub.operation();

    let ctx = StepContext::new(parent_op, principal.clone(), context.clone()).step("sandboxes", 0);
    let start_key = ctx.key("machine", "firecracker/sb-1", "wake");

    // Submit the child `machine.start.v1` under `parent: Some(parent_op)`.
    let child_sub = daemon
        .submit(Intent {
            principal,
            delegation: None,
            parent: Some(parent_op),
            key: IntentKey::new(start_key.clone()).expect("key"),
            capability: CapabilityName::new(sw_names::MACHINE_START_V1).expect("cap"),
            arguments: json!({"machine": "firecracker/sb-1"}),
            expires: None,
            preconditions: Vec::new(),
            context,
        })
        .await
        .expect("submit child");
    let child_op = child_sub.operation();

    // Wait for child operation to settle.
    let mut changes = daemon.feed().changes();
    loop {
        changes.borrow_and_update();
        if let Ok(Some(read)) = daemon.operation(child_op).await
            && matches!(read.record.state, OperationState::Settled(_))
        {
            break;
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), changes.changed()).await;
    }

    let ob = WakeObligation {
        run: ctx.run.clone(),
        sandbox: "firecracker/sb-1".into(),
        machine: "firecracker/sb-1".into(),
        instance: Some("fc".into()),
        owner: None,
        route_peer: None,
        parent_operation: Some(parent_op.to_string()),
        start_op_key: start_key.clone(),
        confirmed_woke: false,
        woken_generation: None,
        woken_boot_id: None,
        caller: ctx.persisted(),
        recorded_at: "2026-12-27T15:00:00Z".parse().expect("ts"),
    };

    let dispatch = DaemonDispatch::new(slot, clock);
    let without_parent = StepContext::replayed(&ob.caller, "reconcile_wake").expect("replay");
    assert_eq!(without_parent.parent, None);
    let missed = dispatch
        .lookup_start(&without_parent, &Route::Local, &ob.start_op_key)
        .await;

    let mut with_parent = without_parent.clone();
    with_parent.parent = ob.parent_operation.as_deref().and_then(|s| s.parse().ok());
    let found = dispatch
        .lookup_start(&with_parent, &Route::Local, &ob.start_op_key)
        .await;
    (missed, found)
}

#[tokio::test]
async fn real_daemon_dispatch_lookup_start_finds_child_operation_with_restored_parent() {
    let (missed, found) = run_lookup_case(
        Ok(json!({
            "changed": true,
            "machine": {
                "name": "firecracker/sb-1",
                "boot_id": "boot-xyz",
                "row": {"resource": {"generation": 5}}
            }
        })),
        "changed",
    )
    .await;
    assert_eq!(
        missed,
        StartOpOutcome::DidNotChange,
        "without restored parent_operation, root scope misses the child start Operation"
    );
    assert_eq!(
        found,
        StartOpOutcome::Changed {
            woken_generation: Some(5),
            woken_boot_id: Some("boot-xyz".into()),
        }
    );

    let (_, unchanged) = run_lookup_case(
        Ok(json!({
            "changed": false,
            "machine": {"name": "firecracker/sb-1", "row": {"resource": {"generation": 5}}}
        })),
        "unchanged",
    )
    .await;
    assert_eq!(unchanged, StartOpOutcome::DidNotChange);

    // Ambiguous settled failure (e.g. interrupted/timed-out) must return Unknown, NEVER DidNotChange.
    let (_, interrupted) = run_lookup_case(
        Err(EffectError {
            code: sw_kernel::Code::Failed,
            reason: sw_kernel::Reason::new("SW_EFFECT_INTERRUPTED"),
            message: "process loss mid-start".into(),
            chain: Vec::new(),
            retryable: false,
        }),
        "interrupted",
    )
    .await;
    assert!(
        matches!(interrupted, StartOpOutcome::Unknown(ref why) if why.contains("SW_EFFECT_INTERRUPTED")),
        "ambiguous failure must stay Unknown, got {interrupted:?}"
    );

    // Definite pre-transition refusal still clears as DidNotChange.
    let (_, refused) = run_lookup_case(
        Err(EffectError {
            code: sw_kernel::Code::Failed,
            reason: sw_kernel::Reason::new("SW_MACHINE_NOT_FOUND"),
            message: "no such machine".into(),
            chain: Vec::new(),
            retryable: false,
        }),
        "refused",
    )
    .await;
    assert_eq!(refused, StartOpOutcome::DidNotChange);
}
