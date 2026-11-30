//! The compute family through core's real driver loop over two in-test provider instances
//! (rule 5 keeps every provider crate out of this one), with an in-test inventory read
//! folding the `machines` View whose coverage is each instance's health: the providers read
//! states each instance's kind, constraints, health and capacity; a plan judges both and
//! selects the first fit without recording anything; two applies of plans read at the same
//! Generation never both admit; and the apply's undo releases the memory.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{
    Allocation, Constraints, Factory, Instance, InstanceId, Isolation, ManualClock, Persistence,
    PlacementTerms, ProviderKind,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_compute::{Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationIntent, OperationState,
    Principal, ReadCause, Receipt, RngIds, SchemaDoc, Submitted, Terminal, ViewDecl, ViewRequest,
};

fn instance(id: &str, capacity: Option<u64>) -> Instance {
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
    // What the families serve on the instance, as the composition root writes it.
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

/// The machines family's inventory read, in miniature: one machine per instance, folded into
/// the `machines` View with the instance as its source.
#[derive(Debug)]
struct Inventory;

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

fn policy() -> Policy {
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

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    clock: Arc<ManualClock>,
}

fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-08T09:00:00Z".parse().expect("an instant"),
    ));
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
    register(
        &mut composer,
        Settings {
            primary: Some(InstanceId::new("local").expect("an ID")),
            contract_version: 8,
            follow: false,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(20)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        _dir: dir,
        daemon,
        clock,
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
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

async fn settled(daemon: &Daemon, id: OperationId) -> sw_core::OperationRead {
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if read.record.settled() {
            return read;
        }
        committed(&mut changes, &format!("{id} never settled")).await;
    }
    panic!("{id} never settled");
}

async fn run(
    daemon: &Daemon,
    key: &str,
    capability: &str,
    arguments: Value,
) -> sw_core::OperationRead {
    let submitted = daemon
        .submit(intent(key, capability, arguments))
        .await
        .expect("accepted");
    settled(daemon, submitted.operation()).await
}

fn output(read: &sw_core::OperationRead) -> Map<String, Value> {
    read.journal
        .iter()
        .rev()
        .find_map(|e| match &e.body {
            sw_kernel::Body::Result(r) => Some(r.output.clone()),
            _ => None,
        })
        .unwrap_or_default()
}

async fn rows(daemon: &Daemon, view: &str) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: view.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: BTreeMap::default(),
            context: Default::default(),
        })
        .await
        .expect("the View")
        .rows
        .into_iter()
        .filter_map(|r| r.get("current").cloned())
        .collect()
}

fn succeeded(read: &sw_core::OperationRead) -> bool {
    read.record.state == OperationState::Settled(Terminal::Succeeded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plans_judge_every_instance_and_two_applies_for_one_capacity_never_both_admit() {
    let rig = rig();
    let daemon = &rig.daemon;
    for instance in ["local", "spare"] {
        let read = run(
            daemon,
            &format!("inventory-{instance}"),
            "inventory.observe.v1",
            json!({"instance": instance}),
        )
        .await;
        assert!(succeeded(&read), "{:?}", read.record);
    }
    // The providers read recurs, so it never settles: its first read is what is waited for.
    let submitted = daemon
        .submit(intent("providers", "providers.observe.v1", json!({})))
        .await
        .expect("accepted");
    let mut providers = Vec::new();
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        providers = rows(daemon, "providers").await;
        if providers.len() == 2 {
            break;
        }
        committed(&mut changes, "the providers View never held two rows").await;
    }
    let _ = submitted;
    assert_eq!(providers.len(), 2, "{providers:#?}");
    let local = &providers[0];
    assert_eq!(local["instance"], "local");
    assert_eq!(local["primary"], true);
    assert_eq!(local["health"], "ok");
    assert_eq!(local["resources"], 1);
    assert_eq!(
        local["capacity"],
        json!({"memory_mib": 3072, "known": true, "reserved_mib": 0, "generation": 0})
    );
    assert_eq!(local["constraints"]["isolation"], "vm");
    assert!(
        local["configuration"]
            .as_str()
            .is_some_and(|c| c.starts_with("sha256:"))
    );
    assert_eq!(providers[1]["capacity"]["known"], false);

    // The route's plan records nothing.
    let plan = daemon
        .plan_placement(json!({"memory_mib": 2048}))
        .await
        .expect("a plan");
    assert_eq!(plan["selected"]["instance"], "local");
    assert_eq!(
        plan["candidates"][1]["reasons"][0]["code"],
        "capacity_unknown"
    );
    let second = daemon
        .plan_placement(json!({"memory_mib": 2048}))
        .await
        .expect("a plan");
    assert_eq!(second["apply"]["resource_generation"], 0);
    let refused = daemon
        .plan_placement(json!({"memory_mib": 0}))
        .await
        .expect_err("refused");
    assert!(refused.to_string().contains("memory_mib"), "{refused}");

    // The Operation records the same plan as its evidence.
    let read = run(
        daemon,
        "plan",
        "placement.plan.v1",
        json!({"memory_mib": 2048}),
    )
    .await;
    assert!(succeeded(&read), "{:?}", read.record);
    assert_eq!(output(&read)["selected"]["instance"], "local");

    // Two applies of plans read at Generation 0: one admits, the other never does.
    let (a, b) = tokio::join!(
        daemon.submit(intent(
            "apply-a",
            "placement.apply.v1",
            plan["apply"].clone()
        )),
        daemon.submit(intent(
            "apply-b",
            "placement.apply.v1",
            second["apply"].clone()
        )),
    );
    let mut admitted = 0;
    let mut first = None;
    for answer in [a, b] {
        match answer {
            Ok(Submitted::Accepted { operation, .. }) => {
                let read = settled(daemon, operation).await;
                if succeeded(&read) {
                    admitted += 1;
                    first = Some(operation);
                } else {
                    let error = read.record.result.as_ref().and_then(|r| r.error.clone());
                    assert!(
                        error
                            .as_ref()
                            .is_some_and(|e| e.reason.as_str() == "SW_PLACEMENT_STALE"),
                        "{error:?}"
                    );
                }
            }
            Ok(other) => panic!("{other:?}"),
            // The second apply arrived while the first held the instance's placements.
            Err(e) => assert!(
                e.to_string().contains("lease") || e.to_string().contains("held"),
                "{e}"
            ),
        }
    }
    assert_eq!(admitted, 1, "exactly one apply admits the capacity");
    let ledger = rows(daemon, "placements").await;
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0]["reserved_mib"], 2048);
    assert_eq!(ledger[0]["generation"], 1);

    let full = daemon
        .plan_placement(json!({"memory_mib": 2048}))
        .await
        .expect("a plan");
    assert!(full["selected"].is_null(), "{full:#}");
    assert_eq!(full["candidates"][0]["reasons"][0]["code"], "capacity");

    // The apply's undo releases the memory, and a new plan fits again.
    let first = first.expect("the admitted apply");
    let undone = daemon
        .deliver(
            first,
            OperationIntent::Undo {
                key: IntentKey::new("undo-apply").expect("a key"),
            },
            "example@gate".parse::<Principal>().expect("a principal"),
        )
        .await
        .expect("the undo is delivered");
    let _ = undone;
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let ledger = rows(daemon, "placements").await;
        if ledger[0]["reserved_mib"] == 0 {
            assert_eq!(ledger[0]["generation"], 2);
            break;
        }
        committed(&mut changes, "the undo never released the memory").await;
    }
    let again = daemon
        .plan_placement(json!({"memory_mib": 2048}))
        .await
        .expect("a plan");
    assert_eq!(again["selected"]["instance"], "local");
    assert_eq!(again["apply"]["resource_generation"], 2);
}

/// Reads `id`'s record until `holds`, or panics with the record it last read.
async fn until(
    daemon: &Daemon,
    id: OperationId,
    what: &str,
    holds: impl Fn(&sw_kernel::Operation) -> bool,
) {
    let mut last = None;
    let mut changes = daemon.feed().changes();
    for _ in 0..4000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if holds(&read.record) {
            return;
        }
        last = Some(read.record);
        committed(&mut changes, &format!("{id} never {what}: {last:#?}")).await;
    }
    panic!("{id} never {what}: {last:#?}");
}

// The warm eval run of 8 November 2026: older `providers.observe.v1` Operations held the
// source budget's four tokens, and the agent's three calls found it empty. Each inventory
// read that settled triggered the older reads, which took every token that came back, so
// two of the calls were delayed again and again and never read. Each delayed call now
// takes a token in turn, one a minute, while the inventory reads go on triggering the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_providers_reads_take_the_returning_tokens_in_turn_while_inventory_triggers_others()
{
    let rig = rig();
    let daemon = &rig.daemon;
    for i in 0..4 {
        let id = daemon
            .submit(intent(
                &format!("watch-{i}"),
                "providers.observe.v1",
                json!({}),
            ))
            .await
            .expect("accepted")
            .operation();
        until(daemon, id, "read", |r| r.runs >= 1).await;
    }
    let mut calls = Vec::new();
    for i in 0..3 {
        let id = daemon
            .submit(intent(
                &format!("call-{i}"),
                "providers.observe.v1",
                json!({}),
            ))
            .await
            .expect("accepted")
            .operation();
        until(daemon, id, "waited for a token", |r| {
            r.runs == 0
                && r.schedule
                    .as_ref()
                    .is_some_and(|s| s.cause == Some(ReadCause::BudgetEmpty))
        })
        .await;
        calls.push(id);
        // The calls come seconds apart, as the agent's did. Reads that fall due in the
        // same millisecond take their turns in the order of their Operation IDs.
        rig.clock.advance(SignedDuration::from_secs(1));
    }
    for (minute, call) in calls.iter().enumerate() {
        rig.clock.advance(SignedDuration::from_secs(60));
        let read = run(
            daemon,
            &format!("inventory-{minute}"),
            "inventory.observe.v1",
            json!({"instance": "local"}),
        )
        .await;
        assert!(succeeded(&read), "{:?}", read.record);
        until(daemon, *call, "took the minute's token", |r| r.runs >= 1).await;
        for later in &calls[minute + 1..] {
            let record = daemon
                .operation(*later)
                .await
                .expect("a read")
                .expect("recorded")
                .record;
            assert_eq!(record.runs, 0, "{later} read before {call}");
        }
    }
}

/// How long a wait for the daemon's next commit may last before the test fails. Each wait is
/// on this process's own driver, so the bound only ends a hang; no wait runs it out.
const COMMIT_WAIT: Duration = Duration::from_secs(10);

/// Waits for the driver's next commit, which is when anything a test reads through the
/// daemon can change, failing with `what` when none comes.
async fn committed(
    changes: &mut tokio::sync::watch::Receiver<Option<sw_kernel::Cursor>>,
    what: &str,
) {
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the driver's next commit
    tokio::time::timeout(COMMIT_WAIT, changes.changed())
        .await
        .unwrap_or_else(|_| panic!("{what}: no commit within {COMMIT_WAIT:?}"))
        .expect("the feed");
}
