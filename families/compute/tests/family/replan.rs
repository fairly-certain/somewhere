//! An apply accepted while its plan was fresh survives a wait past the plan's expiry: when a
//! person's approval arrives after `PLAN_TTL`, `placement.apply.v1` re-plans at admission on
//! the same instance (the `placement` module documentation), and `offload.run.v1`'s `reserve`
//! child proceeds. A re-plan that no longer fits reserves nothing, leaves no daily-spend hold
//! and creates no machine. Every wait is on the manual clock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Allocation, BillingModel, Constraints, DailySpendTracker, DataLocality, DataResidency,
    Economics, EconomicsSource, Factory, HostPressure, HostPressureSource, Instance, InstanceId,
    Isolation, ManualClock, Persistence, PlacementTerms, PressureBand, PriceTier,
    ProviderEconomics, ProviderError, ProviderKind,
};
use sw_core::{Composer, Daemon, DriverConfig, Exit, Open, Started, driver};
use sw_family_compute::{PersonAllowancePolicy, Settings, register_with_policy_and_spend};
use sw_kernel::policy::{Layer, Policy, Saved};
use sw_kernel::{
    CapabilityDecl, CapabilityName, Effect, EffectCall, EffectError, EffectFuture, Execute,
    FoldSpec, Intent, IntentKey, KernelConfig, OperationId, OperationIntent, OperationState,
    Principal, Receipt, Reply, RngIds, SchemaDoc, Submitted, Terminal, ViewDecl,
};

use crate::world::{record, rows, settled, until};

const PERSON: &str = "example@gate";

/// Every write is allowed but `placement.apply.v1`, which waits on a person's approval.
const ASK_APPLY: &str = "layer: default\nversion: 1\nstatements:\n  - id: ask-apply\n    when: {action: ['placement.apply.v1']}\n    effect: ask\n    ask: {replies: [once, reject], deadline: 20m, on_expiry: deny}\n  - {id: allow-rest, when: {action: ['*']}, effect: allow}\n";

/// Economics a test changes while an apply waits.
#[derive(Debug)]
struct SwitchEcon(Mutex<ProviderEconomics>);

impl SwitchEcon {
    fn new(billing_model: BillingModel, per_hour: Option<f64>) -> Arc<Self> {
        let econ = Arc::new(Self(Mutex::new(economics(
            BillingModel::IncludedPool,
            None,
        ))));
        econ.set(billing_model, per_hour);
        econ
    }

    fn set(&self, billing_model: BillingModel, per_hour: Option<f64>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = economics(billing_model, per_hour);
    }
}

impl Economics for SwitchEcon {
    fn observe(&self) -> EffectFuture<'_, Result<ProviderEconomics, ProviderError>> {
        let econ = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(async move { Ok(econ) })
    }
}

/// Economics billed by `billing_model`, priced per hour by one 8 GiB tier when `per_hour`.
fn economics(billing_model: BillingModel, per_hour: Option<f64>) -> ProviderEconomics {
    ProviderEconomics {
        currency: "USD".into(),
        billing_model,
        source: EconomicsSource::Api,
        as_of: None,
        observed_at: Some("2026-11-28T00:00:00Z".into()),
        tiers: per_hour
            .map(|price| PriceTier {
                size: "standard".into(),
                vcpu: 2,
                memory_mib: 8192,
                running_usd_per_hour: price,
                stopped_usd_per_day: None,
                available: Some(true),
                unavailable_reason: None,
            })
            .into_iter()
            .collect(),
        allowance: None,
        quotas: None,
        account_scope: Some("scope-switch".into()),
        server_ttl_exempt: true,
        data_locality: None,
        notes: None,
    }
}

#[derive(Debug)]
struct Saturated;

impl HostPressureSource for Saturated {
    fn pressure(&self) -> HostPressure {
        HostPressure {
            cpu_load_ratio: 1.8,
            mem_available_mib: 2048,
            mem_total_mib: 16384,
            active_heavy_jobs: 3,
            band: PressureBand::Saturated,
            observed_at: Timestamp::UNIX_EPOCH,
        }
    }
}

fn factory() -> Factory {
    Factory {
        kind: ProviderKind::new("test").expect("kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
        verbs: BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into(), "arm64".into()],
            isolation: Isolation::Vm,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("unused")),
    }
}

fn instance(
    id: &str,
    capacity_mib: u64,
    residency: DataResidency,
    econ: Option<Arc<SwitchEcon>>,
) -> Instance {
    let mut inst = Instance::new(InstanceId::new(id).expect("id"), &factory());
    inst.capabilities = vec![CapabilityName::new("machine.start.v1").expect("cap")];
    inst.placement = PlacementTerms {
        capacity_mib: Some(capacity_mib),
        cost: None,
        data_locality: Some(DataLocality {
            residency: Some(residency),
            region: Some(id.into()),
            jurisdiction: None,
        }),
        idle_action: Default::default(),
        tags: vec!["rust".into()],
        catalog_only: false,
    };
    if let Some(econ) = econ {
        inst.economics = Some(econ);
    }
    inst
}

/// The local instance, saturated, so an offload goes remote.
fn saturated_local() -> Instance {
    let mut local = instance("local", 16384, DataResidency::Local, None);
    local.host_pressure = Some(Arc::new(Saturated));
    local
}

/// An inventory with no machines, and machine verbs that record what they were asked.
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
            output.insert("machines".into(), json!([]));
            Ok(Receipt {
                provider: instance,
                native: json!({}),
                output,
                summary: "inventory ok".into(),
                resource_generation: None,
            })
        })
    }
}

#[derive(Debug)]
struct MachineOp(Arc<Mutex<Vec<String>>>);

impl Execute for MachineOp {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        let machine = call.arguments["machine"]
            .as_str()
            .unwrap_or("unknown")
            .to_owned();
        let seen = self.0.clone();
        Box::pin(async move {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(machine.clone());
            let mut output = Map::new();
            output.insert("machine".into(), json!(machine));
            output.insert("status".into(), json!(0));
            output.insert("stdout".into(), json!("ok"));
            output.insert("stderr".into(), json!(""));
            output.insert("truncated".into(), json!(false));
            output.insert("interactive".into(), json!(false));
            Ok(Receipt {
                provider: "machines".into(),
                native: json!({"status": 0}),
                output,
                summary: format!("ok {machine}"),
                resource_generation: None,
            })
        })
    }
}

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    clock: Arc<ManualClock>,
    thread: std::thread::JoinHandle<Exit>,
    spend: Arc<DailySpendTracker>,
    created: Arc<Mutex<Vec<String>>>,
    deleted: Arc<Mutex<Vec<String>>>,
    /// The recurring providers read, once sent.
    providers: Mutex<Option<OperationId>>,
}

impl Rig {
    fn open(mut instances: Vec<Instance>, allowance: Option<PersonAllowancePolicy>) -> Rig {
        if !instances.iter().any(|i| i.id.as_str() == "local") {
            instances.insert(0, saturated_local());
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let clock = Arc::new(ManualClock::new(
            "2026-11-28T00:00:00Z".parse().expect("ts"),
        ));
        let created = Arc::new(Mutex::new(Vec::new()));
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let mut composer = Composer::new();
        for inst in instances {
            composer.instance(inst);
        }
        let any = || SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema");
        let mut inventory = CapabilityDecl::new(
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            SchemaDoc::parse(
                r#"{"type":"object","required":["instance"],"properties":{"instance":{"type":"string"}}}"#,
            )
            .expect("in"),
            any(),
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
            CapabilityName::new(sw_family_compute::INVENTORY).expect("cap"),
            "/machines",
        );
        machines.source = Some("/instance".into());
        composer.fold(machines);
        composer.adapter("machines");
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            any(),
            any(),
            Effect::NonReplayable(Arc::new(MachineOp(Arc::new(Mutex::new(Vec::new()))))),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_CREATE_V1).expect("cap"),
            any(),
            any(),
            Effect::IdempotentWrite(Arc::new(MachineOp(created.clone()))),
            "machines",
        ));
        composer.capability(CapabilityDecl::new(
            CapabilityName::new(sw_names::MACHINE_DELETE_V1).expect("cap"),
            any(),
            any(),
            Effect::IdempotentWrite(Arc::new(MachineOp(deleted.clone()))),
            "machines",
        ));
        let spend = Arc::new(DailySpendTracker::open(None));
        register_with_policy_and_spend(
            &mut composer,
            Settings {
                primary: Some(InstanceId::new("local").expect("id")),
                contract_version: 8,
                follow: false,
            },
            allowance,
            spend.clone(),
        )
        .expect("compute registers");
        let composition = composer.compose(1).expect("compose");
        let policy = Policy {
            layers: vec![Layer::parse("default", ASK_APPLY).expect("policy")],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"replan"}"#).expect("digest"),
        };
        let Started { daemon, thread, .. } = driver::open(
            &composition,
            Open {
                path: &dir.path().join("swd.db"),
                policy,
                kernel: KernelConfig::default(),
                ids: Box::new(RngIds::seeded(113)),
                clock: clock.clone(),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open");
        Rig {
            _dir: dir,
            daemon,
            clock,
            thread,
            spend,
            created,
            deleted,
            providers: Mutex::new(None),
        }
    }

    fn stop(self) {
        self.daemon.stop();
        let _ = self.thread.join();
    }

    /// Reads every instance's inventory and the providers View again under `round`, until
    /// `ready` holds for the providers rows.
    async fn observe(&self, ids: &[&str], round: &str, ready: impl Fn(&[Value]) -> bool) {
        for id in ids {
            let op = self
                .submit(intent(
                    &format!("inv-{id}-{round}"),
                    sw_family_compute::INVENTORY,
                    json!({"instance": id}),
                ))
                .await;
            settled(&self.daemon, op).await;
        }
        let recurring = *self
            .providers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match recurring {
            // The providers read recurs on its schedule: trigger it to read now.
            Some(read) => {
                self.daemon
                    .deliver(
                        read,
                        OperationIntent::Trigger {
                            key: IntentKey::new(format!("trigger-{round}")).expect("key"),
                        },
                        PERSON.parse::<Principal>().expect("principal"),
                    )
                    .await
                    .expect("triggered");
            }
            None => {
                let read = self
                    .submit(intent("providers", "providers.observe.v1", json!({})))
                    .await;
                *self
                    .providers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(read);
            }
        }
        until(&self.daemon, "the providers View reads again", || async {
            let r = rows(&self.daemon, "providers").await;
            ready(&r)
        })
        .await;
    }

    async fn submit(&self, intent: Intent) -> OperationId {
        match self.daemon.submit(intent).await.expect("submitted") {
            Submitted::Accepted { operation, .. } | Submitted::Asked { operation, .. } => operation,
            other => panic!("not accepted: {other:?}"),
        }
    }

    /// Plans `requirements` and sends the plan's apply, which waits on approval.
    async fn plan_and_send(&self, key: &str, requirements: Value) -> OperationId {
        let plan = self
            .daemon
            .plan_placement(requirements)
            .await
            .expect("a plan");
        let mut apply = plan["apply"].clone();
        assert!(apply.is_object(), "the plan selects an instance: {plan}");
        apply["lease_minutes"] = json!(15);
        apply["shards"] = json!(1);
        let op = self.submit(intent(key, "placement.apply.v1", apply)).await;
        self.waiting(op).await;
        op
    }

    async fn waiting(&self, op: OperationId) {
        until(&self.daemon, "the apply waits on approval", || async {
            record(&self.daemon, op).await.state.as_str() == "waiting"
        })
        .await;
    }

    /// Lets the plan expire while the apply waits.
    fn wait_past_the_plan(&self) {
        self.clock.advance(SignedDuration::from_mins(3));
    }

    async fn approve(&self, op: OperationId) {
        self.daemon
            .deliver(
                op,
                OperationIntent::Answer {
                    key: IntentKey::new("attempt-1").expect("key"),
                    reply: Some(Reply::Once),
                    code: None,
                },
                PERSON.parse::<Principal>().expect("principal"),
            )
            .await
            .expect("answered");
    }

    async fn ledger(&self, instance: &str) -> (u64, u64) {
        rows(&self.daemon, "placements")
            .await
            .iter()
            .find(|r| r["instance"] == instance)
            .map_or((0, 0), |r| {
                (
                    r["generation"].as_u64().expect("generation"),
                    r["reserved_mib"].as_u64().expect("reserved"),
                )
            })
    }

    /// The person's placement spend held today, in micro-USD.
    fn spent_today(&self) -> u64 {
        self.spend
            .combined_spent("daily_spend:example@gate:2026-11-28", 0)
    }
}

fn intent(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal: PERSON.parse::<Principal>().expect("principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("key"),
        capability: CapabilityName::new(capability).expect("cap"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

/// The reason and message an Operation failed with.
fn failure(op: &sw_kernel::Operation) -> (String, String) {
    let OperationState::Settled(Terminal::Failed(reason)) = &op.state else {
        panic!("expected a failure, got {:?}", op.state);
    };
    let message = op
        .result
        .as_ref()
        .and_then(|r| r.error.as_ref())
        .map(|e| e.message.clone())
        .unwrap_or_default();
    (reason.as_str().to_owned(), message)
}

/// Whether the `instance` providers row bills `model` at `per_hour` (none: no price).
fn billed(rows: &[Value], instance: &str, model: &str, per_hour: Option<f64>) -> bool {
    rows.iter().any(|r| {
        r["instance"] == instance
            && r["economics"]["billing_model"] == model
            && r["economics"]["tiers"][0]["running_usd_per_hour"].as_f64() == per_hour
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_approved_after_its_plan_expired_is_replanned_and_never_leaks_spend() {
    let econ = SwitchEcon::new(BillingModel::Payg, Some(0.40));
    let rig = Rig::open(
        vec![instance(
            "payg",
            8192,
            DataResidency::Us,
            Some(econ.clone()),
        )],
        Some(PersonAllowancePolicy {
            allow_billing_models: vec!["payg".into()],
            max_usd_per_run: Some(0.25),
            // $0.10 at $0.40/h for 15 minutes, $0.20 at $0.80/h: a leaked hold from any
            // refusal below refuses the next apply SW_PLACEMENT_ALLOWANCE.
            max_usd_per_day: Some(0.22),
            max_concurrent_sandboxes: None,
            max_lease_seconds: Some(900),
        }),
    );
    rig.observe(&["payg"], "0", |r| billed(r, "payg", "payg", Some(0.40)))
        .await;

    // 1. allow_payg unset plans pay-as-you-go, but a re-plan treats it as false.
    let unset = rig
        .plan_and_send(
            "apply-unset",
            json!({"memory_mib": 4096, "providers": ["payg"]}),
        )
        .await;
    rig.wait_past_the_plan();
    rig.approve(unset).await;
    let (reason, message) = failure(&settled(&rig.daemon, unset).await);
    assert_eq!(reason, "SW_PLACEMENT_EXPIRED", "{message}");
    assert!(
        message.contains("payg_disallowed") && message.contains("allow_payg: true"),
        "{message}"
    );
    assert_eq!(rig.ledger("payg").await, (0, 0), "nothing reserved");
    assert_eq!(rig.spent_today(), 0, "the daily-spend hold is refunded");

    // 2. allow_payg true, but the price rose over the budget while the apply waited.
    let dear = rig
        .plan_and_send(
            "apply-dear",
            json!({"memory_mib": 4096, "providers": ["payg"], "allow_payg": true, "budget_per_hour": 0.5}),
        )
        .await;
    econ.set(BillingModel::Payg, Some(0.80));
    rig.observe(&["payg"], "1", |r| billed(r, "payg", "payg", Some(0.80)))
        .await;
    rig.wait_past_the_plan();
    rig.approve(dear).await;
    let (reason, message) = failure(&settled(&rig.daemon, dear).await);
    assert_eq!(reason, "SW_PLACEMENT_EXPIRED", "{message}");
    assert!(message.contains("budget"), "{message}");
    assert_eq!(rig.ledger("payg").await, (0, 0), "nothing reserved");
    assert_eq!(rig.spent_today(), 0, "the daily-spend hold is refunded");

    // 3. allow_payg true within the budget: re-planned and admitted.
    econ.set(BillingModel::Payg, Some(0.40));
    rig.observe(&["payg"], "2", |r| billed(r, "payg", "payg", Some(0.40)))
        .await;
    let fits = rig
        .plan_and_send(
            "apply-fits",
            json!({"memory_mib": 4096, "providers": ["payg"], "allow_payg": true, "budget_per_hour": 0.5}),
        )
        .await;
    rig.wait_past_the_plan();
    let before = rig.ledger("payg").await;
    rig.approve(fits).await;
    let done = settled(&rig.daemon, fits).await;
    assert_eq!(done.state, OperationState::Settled(Terminal::Succeeded));
    let result = done.result.as_ref().expect("a result");
    assert!(result.summary.contains("Re-planned"), "{}", result.summary);
    assert!(
        done.receipts.iter().any(|r| r.native["replanned"] == true),
        "{:?}",
        done.receipts
    );
    assert_eq!(rig.ledger("payg").await, (before.0 + 1, 4096));
    assert_eq!(
        rig.spent_today(),
        100_000,
        "$0.10 held for the admitted run"
    );
    rig.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_apply_replans_on_a_moved_ledger_and_refuses_when_capacity_is_gone() {
    let rig = Rig::open(
        vec![instance(
            "pool",
            8192,
            DataResidency::Eu,
            Some(SwitchEcon::new(BillingModel::IncludedPool, None)),
        )],
        None,
    );
    rig.observe(&["pool"], "0", |r| billed(r, "pool", "included_pool", None))
        .await;
    let asked = |mib: u64| json!({"memory_mib": mib, "providers": ["pool"]});
    // Three plans read at Generation 0 with 8192 MiB free.
    let first = rig.plan_and_send("apply-first", asked(4096)).await;
    let other = rig.plan_and_send("apply-other", asked(4096)).await;
    let last = rig.plan_and_send("apply-last", asked(2048)).await;

    // Another placement is admitted while the first waits: the Generation moves.
    rig.approve(other).await;
    assert_eq!(
        settled(&rig.daemon, other).await.state,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(rig.ledger("pool").await, (1, 4096));

    // The first, approved after its plan expired, re-plans on the live ledger: it fits.
    rig.wait_past_the_plan();
    rig.approve(first).await;
    let done = settled(&rig.daemon, first).await;
    assert_eq!(done.state, OperationState::Settled(Terminal::Succeeded));
    assert!(
        done.result
            .as_ref()
            .is_some_and(|r| r.summary.contains("Re-planned")),
        "{:?}",
        done.result
    );
    assert_eq!(rig.ledger("pool").await, (2, 8192));

    // The last no longer fits: refused, nothing reserved.
    rig.approve(last).await;
    let (reason, message) = failure(&settled(&rig.daemon, last).await);
    assert_eq!(reason, "SW_PLACEMENT_EXPIRED", "{message}");
    assert!(message.contains("capacity"), "{message}");
    assert_eq!(rig.ledger("pool").await, (2, 8192));
    rig.stop();
}

/// Sends a remote offload and waits until its `reserve` child waits on approval.
async fn offload_waiting_on_reserve(rig: &Rig, key: &str) -> (OperationId, OperationId) {
    let offload = rig
        .submit(intent(
            key,
            sw_family_compute::OFFLOAD_RUN,
            json!({
                "workload": "rust-check",
                "command": ["cargo", "test"],
                "mode": "remote",
                "memory_mib": 4096,
                "keep": false
            }),
        ))
        .await;
    let reserve_of = || async {
        record(&rig.daemon, offload)
            .await
            .children
            .iter()
            .find(|c| c.key.as_str() == "reserve")
            .and_then(|c| c.id)
    };
    until(
        &rig.daemon,
        "the reserve child waits on approval",
        || async {
            match reserve_of().await {
                Some(id) => record(&rig.daemon, id).await.state.as_str() == "waiting",
                None => false,
            }
        },
    )
    .await;
    (offload, reserve_of().await.expect("the reserve child"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offload_whose_reserve_waits_past_the_plan_expiry_still_runs_or_fails_clean() {
    let econ = SwitchEcon::new(BillingModel::IncludedPool, None);
    let rig = Rig::open(
        vec![
            saturated_local(),
            instance("pool-eu", 32768, DataResidency::Eu, Some(econ.clone())),
        ],
        None,
    );
    rig.observe(&["local", "pool-eu"], "0", |r| {
        r.len() == 2 && billed(r, "pool-eu", "included_pool", None)
    })
    .await;

    // The reserve child is approved after the plan expired: re-planned, and the offload
    // creates, runs and cleans up.
    let (offload, reserve) = offload_waiting_on_reserve(&rig, "offload-wait").await;
    rig.wait_past_the_plan();
    rig.approve(reserve).await;
    let done = settled(&rig.daemon, offload).await;
    assert_eq!(
        done.state,
        OperationState::Settled(Terminal::Succeeded),
        "{:?}",
        done.result
    );
    let reserved = record(&rig.daemon, reserve).await;
    assert!(
        reserved
            .result
            .as_ref()
            .is_some_and(|r| r.summary.contains("Re-planned")),
        "{:?}",
        reserved.result
    );
    let created = rig
        .created
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(created.len(), 1, "one machine created");
    assert_eq!(
        *rig.deleted.lock().unwrap_or_else(PoisonError::into_inner),
        created,
        "and deleted"
    );
    assert_eq!(
        rig.ledger("pool-eu").await.1,
        0,
        "the placement is released"
    );

    // The instance turned pay-as-you-go while the reserve child waited: allow_payg is false
    // for an offload by default, so the re-plan refuses and nothing is created or held.
    let (offload, reserve) = offload_waiting_on_reserve(&rig, "offload-payg").await;
    econ.set(BillingModel::Payg, Some(0.40));
    // The plan expires and the providers read, due on its schedule by then, sees the change.
    rig.wait_past_the_plan();
    rig.observe(&["local", "pool-eu"], "1", |r| {
        billed(r, "pool-eu", "payg", Some(0.40))
    })
    .await;
    rig.approve(reserve).await;
    let done = settled(&rig.daemon, offload).await;
    assert!(
        matches!(done.state, OperationState::Settled(Terminal::Failed(_))),
        "{:?}",
        done.state
    );
    let (reason, message) = failure(&record(&rig.daemon, reserve).await);
    assert_eq!(reason, "SW_PLACEMENT_EXPIRED", "{message}");
    assert!(message.contains("payg_disallowed"), "{message}");
    assert_eq!(
        rig.created
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len(),
        1,
        "no second machine created"
    );
    assert_eq!(rig.ledger("pool-eu").await.1, 0, "nothing reserved");
    rig.stop();
}
