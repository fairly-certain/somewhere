//! The fake world the compute family's failures table and class laws run in: two instances,
//! an in-test inventory read and pool read, the family registered over them, the policy that
//! approves its placements, and the waits on core's real driver loop over the manual clock.
#![allow(dead_code, reason = "each test binary uses part of the world")]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use sw_compute::{
    Allocation, Constraints, Factory, Instance, InstanceId, Isolation, Persistence, PlacementTerms,
    ProviderKind,
};
use sw_core::{Composer, Composition, Daemon};
use sw_family_compute::{Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, OperationId, OperationState, Principal, Receipt, SchemaDoc,
    Submitted, ViewDecl, ViewRequest,
};
use sw_verb::laws;

pub(crate) fn instance(id: &str, capacity: Option<u64>) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut instance = Instance::new(InstanceId::new(id).expect("an ID"), &factory);
    instance.capabilities = vec![CapabilityName::new("machine.start.v1").expect("a name")];
    instance.placement = PlacementTerms {
        capacity_mib: capacity,
        cost: None,
        data_locality: None,
        idle_action: Default::default(),
        tags: Vec::new(),
        catalog_only: false,
    };
    instance
}

/// The machines family's inventory read, in miniature: one machine per instance.
#[derive(Debug)]
pub(crate) struct Inventory;

impl Execute for Inventory {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let instance = call.arguments["instance"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert(
                "machines".into(),
                json!([{"machine": format!("{instance}/m-1"), "state": "stopped"}]),
            );
            Ok(Receipt {
                provider: instance,
                native: json!({}),
                output,
                summary: "listed".into(),
                resource_generation: None,
            })
        })
    }
}

/// The pools family's read, in miniature: the rows it is given, folded into the `pool` View,
/// which a plan reads for the free members it prefers.
#[derive(Debug)]
pub(crate) struct PoolRead;

impl Execute for PoolRead {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let rows = call.arguments["rows"].clone();
        Box::pin(async move {
            let mut output = Map::new();
            output.insert("rows".into(), rows);
            Ok(Receipt {
                provider: "pools".into(),
                native: json!({}),
                output,
                summary: "read".into(),
                resource_generation: None,
            })
        })
    }
}

pub(crate) fn policy() -> Policy {
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::new(),
        saved: Saved::new(
            "approvals",
            vec![SavedPattern {
                scope: LayerName::User,
                principal: "*@*".into(),
                action: "placement.*".into(),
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
        .expect("a digest"),
    }
}

pub(crate) fn composition() -> Composition {
    let mut composer = Composer::new();
    composer.instance(instance("local", Some(3072)));
    composer.instance(instance("spare", None));
    let mut inventory = CapabilityDecl::new(
        CapabilityName::new("inventory.observe.v1").expect("a name"),
        SchemaDoc::parse(r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#)
            .expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        Effect::RepeatableRead(Arc::new(Inventory)),
        "local",
    );
    inventory.instance = Some("/instance".into());
    inventory.publishes = vec!["machines".into(), "operation".into()];
    composer.capability(inventory);
    let mut machines = ViewDecl::new(
        FoldSpec {
            view: "machines".into(),
            key: "/machine".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("inventory.observe.v1").expect("a name"),
        "/machines",
    );
    machines.source = Some("/instance".into());
    composer.fold(machines);
    let mut pool = CapabilityDecl::new(
        CapabilityName::new("pool.observe.v1").expect("a name"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        Effect::RepeatableRead(Arc::new(PoolRead)),
        "pools",
    );
    pool.publishes = vec!["pool".into(), "operation".into()];
    composer.adapter("pools");
    composer.capability(pool);
    composer.fold(ViewDecl::new(
        FoldSpec {
            view: "pool".into(),
            key: "/key".into(),
            replace: true,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new("pool.observe.v1").expect("a name"),
        "/rows",
    ));
    register(
        &mut composer,
        Settings {
            primary: Some(InstanceId::new("local").expect("an ID")),
            contract_version: 8,
            follow: false,
        },
    )
    .expect("the family registers");
    composer.compose(1).expect("the composition")
}

pub(crate) fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: CapabilityName::new(capability).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

/// Core's driver as the class laws step it.
pub(crate) struct Driver {
    pub(crate) daemon: Daemon,
}

impl laws::Driven for Driver {
    async fn restless(&self) -> Vec<String> {
        self.daemon
            .restless()
            .await
            .expect("what keeps the world from rest")
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    async fn step(&self) {
        let mut changes = self.daemon.feed().changes();
        self.daemon.tick();
        // Real time bounds only how long a wait for the next commit lasts: the clock the
        // daemon reads is the manual one, so no row's value depends on it. A slow host can
        // only fail the wait ("never happened"), never change what the table records.
        // ast-grep-ignore: no-real-timeout-in-test-files -- debt(timeout): a step waits out 25 ms when no commit follows the tick
        let _ = tokio::time::timeout(Duration::from_millis(25), changes.changed()).await;
    }
}

/// Waits for `check`, stepping the daemon (laws::until).
pub(crate) async fn until<F, Fut>(daemon: &Daemon, what: &str, check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let driver = Driver {
        daemon: daemon.clone(),
    };
    laws::until(&driver, what, check).await;
}

pub(crate) async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

pub(crate) async fn record(daemon: &Daemon, id: OperationId) -> sw_kernel::Operation {
    daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded")
        .record
}

pub(crate) async fn settled(daemon: &Daemon, id: OperationId) -> sw_kernel::Operation {
    until(daemon, "the Operation settles", || async {
        matches!(record(daemon, id).await.state, OperationState::Settled(_))
    })
    .await;
    record(daemon, id).await
}

pub(crate) fn whole(view: &str) -> ViewRequest {
    ViewRequest {
        view: view.into(),
        operation: None,
        budget: Budget::default(),
        offset: 0,
        principal: None,
        delegation: None,
        arguments: BTreeMap::default(),
        context: Default::default(),
    }
}

pub(crate) async fn rows(daemon: &Daemon, view: &str) -> Vec<Value> {
    daemon
        .view(whole(view))
        .await
        .expect("the View")
        .rows
        .into_iter()
        .filter_map(|r| r.get("current").cloned())
        .collect()
}
