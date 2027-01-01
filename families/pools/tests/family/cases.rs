//! The pools family through core's real driver loop, over stand-ins for the machines and
//! access families' capabilities: a person fills a pool; a delegated run borrows a member, is
//! granted a destination for it and returns it; the pool's read resets it, revoking the grant
//! before it reverts the member to its own clean checkpoint; a second run never holds a member
//! the first holds, across a daemon restart; and a run whose delegation ends returns its member
//! with nobody acting. Under the planted bug that skips the revoke, the reset row fails, which
//! is what proves the row.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::SignedDuration;
use serde_json::{Map, Value, json};
use sw_compute::{Clock, ManualClock};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_pools::{Pool, Pools, Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityDecl, CapabilityName, Delegation, Effect, EffectCall, EffectError,
    EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, LeaseDecl, Mode, OperationId,
    OperationState, Principal, Receipt, RngIds, SchemaDoc, Scope, Submitted, Terminal, ViewDecl,
    ViewRequest, ViewUpdate,
};

/// Every call a stand-in answered, in order: its capability and its arguments.
type Calls = Arc<Mutex<Vec<(String, Value)>>>;

struct Stub {
    capability: &'static str,
    calls: Calls,
}

impl Execute for Stub {
    fn execute<'a>(
        &'a self,
        call: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((self.capability.to_owned(), call.arguments.clone()));
            let mut output = Map::new();
            let principal = |a: &Value| format!("machine:{}", a["machine"].as_str().unwrap_or(""));
            let destination = |a: &Value| a["destination"].as_str().unwrap_or("").to_owned();
            match self.capability {
                "access.grant.v1" | "access.revoke.v1" => {
                    let a = call.arguments;
                    let state = if self.capability == "access.grant.v1" {
                        "active"
                    } else {
                        "revoked"
                    };
                    output.insert(
                        "grants".into(),
                        json!([{"key": format!("grant:{}/{}", principal(a), destination(a)), "kind": "grant", "principal": principal(a), "destination": destination(a), "state": state}]),
                    );
                }
                "access.observe.v1" => {
                    output.insert("rows".into(), json!([]));
                }
                _ => {}
            }
            Ok(Receipt {
                provider: "stub".into(),
                native: json!({}),
                output,
                summary: format!("{} ran.", self.capability),
                resource_generation: None,
            })
        })
    }
}

fn stand_in(capability: &'static str, calls: &Calls) -> CapabilityDecl {
    let effect = if capability == "access.observe.v1" {
        Effect::RepeatableRead(Arc::new(Stub {
            capability,
            calls: calls.clone(),
        }))
    } else {
        Effect::IdempotentWrite(Arc::new(Stub {
            capability,
            calls: calls.clone(),
        }))
    };
    let mut decl = CapabilityDecl::new(
        CapabilityName::new(capability).expect("a name"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        effect,
        "stub",
    );
    if [
        "machine.stop.v1",
        "machine.start.v1",
        "machine.checkpoint.v1",
        "machine.revert.v1",
    ]
    .contains(&capability)
    {
        // As the machines family's: each acts under the machine's owner, waiting its turn.
        decl.leases = vec![
            LeaseDecl::machine(
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(10),
            )
            .owned()
            .waiting(),
        ];
        decl.resource = Some("/machine".into());
    }
    if capability.starts_with("access.") {
        decl.publishes = vec!["access".into(), "operation".into()];
    }
    decl
}

const CEILING: &str = "layer: ceiling\nversion: 1\nstatements:\n  - {id: pool-runs, when: {action: ['pool.borrow.v1', 'pool.return.v1', 'access.grant.v1']}, effect: allow}\n";

fn policy() -> Policy {
    let saved = |principal: &str, action: &str| SavedPattern {
        scope: LayerName::User,
        principal: principal.into(),
        action: action.into(),
        resources: vec!["*".into()],

        context: Default::default(),
    };
    Policy {
        layers: vec![Layer::shipped("test").expect("the shipped layer")],
        ceilings: BTreeMap::from([(
            "pool-runs".to_owned(),
            Layer::parse("ceilings/pool-runs.yaml", CEILING).expect("the ceiling"),
        )]),
        saved: Saved::new(
            "approvals",
            vec![
                saved("*@*", "pool.*"),
                saved("*@*", "machine.*"),
                saved("*@*", "access.*"),
                saved("*@*", "kernel.delegation.*"),
                saved("agent:*", "pool.*"),
                saved("agent:*", "access.*"),
            ],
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

fn pools() -> Pools {
    Pools::new(
        vec![Pool {
            name: "eval".into(),
            instance: "docker".into(),
            source: "seed".into(),
            checkpoint: None,
            size: 2,
        }],
        &|_| true,
    )
    .expect("the pools")
}

struct Rig {
    daemon: Daemon,
    clock: Arc<ManualClock>,
    schedules: Vec<sw_core::StartRead>,
    /// The driver's thread, which holds the store's lock until it ends.
    thread: Option<std::thread::JoinHandle<driver::Exit>>,
}

fn open(path: &std::path::Path, clock: Arc<ManualClock>, calls: &Calls, seed: u64) -> Rig {
    let mut composer = Composer::new();
    composer.adapter("stub");
    for capability in [
        "machine.fork.v1",
        "machine.stop.v1",
        "machine.start.v1",
        "machine.checkpoint.v1",
        "machine.revert.v1",
        "access.grant.v1",
        "access.revoke.v1",
        "access.observe.v1",
    ] {
        composer.capability(stand_in(capability, calls));
    }
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: "access".into(),
            key: "/key".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new("access.observe.v1").expect("a name"),
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::rows(
                CapabilityName::new("access.grant.v1").expect("a name"),
                "/grants",
            ),
            ViewUpdate::rows(
                CapabilityName::new("access.revoke.v1").expect("a name"),
                "/grants",
            ),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    register(
        &mut composer,
        Settings {
            pools: pools(),
            follow: true,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        daemon,
        clock,
        schedules: composition.schedules,
        thread: Some(thread),
    }
}

fn intent(principal: Principal, key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        principal,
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

fn person() -> Principal {
    "example@gate".parse().expect("a principal")
}

async fn until<F, Fut>(daemon: &Daemon, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut changes = daemon.feed().changes();
    for _ in 0..5000 {
        if check().await {
            return;
        }
        committed(&mut changes, &format!("{what} never happened")).await;
    }
    panic!("{what} never happened");
}

async fn state(daemon: &Daemon, id: OperationId) -> OperationState {
    daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .state
}

async fn settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut changes = daemon.feed().changes();
    for _ in 0..5000 {
        if matches!(state(daemon, id).await, OperationState::Settled(_)) {
            return state(daemon, id).await;
        }
        committed(&mut changes, &format!("{id} never settled")).await;
    }
    let read = daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded");
    let mut children = Vec::new();
    for child in &read.record.children {
        if let Some(c) = child.id {
            let r = daemon
                .operation(c)
                .await
                .expect("a read")
                .expect("recorded");
            children.push(format!(
                "{} {:?} {:?} {:?}",
                r.record.capability,
                r.record.state,
                r.record.waiting,
                r.record.result.map(|x| x.error)
            ));
        } else {
            children.push(format!("{:?} with no Operation", child.key));
        }
    }
    let kinds: Vec<String> = read
        .journal
        .iter()
        .map(|e| format!("{:?}", e.body))
        .collect();
    panic!(
        "{id} {} never settled: {:?} {:?}\nchildren: {children:#?}\njournal: {kinds:#?}",
        read.record.capability, read.record.state, read.record.waiting
    );
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    let key = intent.key.clone();
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("{key:?} was not accepted: {other:?}"),
    }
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
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the View")
        .rows
        .into_iter()
        .map(|r| r["current"].clone())
        .collect()
}

async fn member(daemon: &Daemon, machine: &str) -> Value {
    rows(daemon, "pool")
        .await
        .into_iter()
        .find(|r| r["machine"] == machine)
        .unwrap_or(Value::Null)
}

/// A delegation for `run` under the ceiling pool-runs until `expires`.
async fn delegate(daemon: &Daemon, run: &str, expires: jiff::Timestamp) -> Delegation {
    let granted = accepted(
        daemon,
        intent(
            person(),
            &format!("delegate-{run}"),
            "kernel.delegation.grant.v1",
            json!({"run": format!("agent:claude/{run}"), "ceiling": "pool-runs", "expires": expires}),
        ),
    )
    .await;
    let decision = daemon
        .operation(granted)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .decisions[0];
    until(daemon, "the delegation holds", || async {
        daemon.grant(decision).await.expect("the grant").at.holds()
    })
    .await;
    daemon.grant(decision).await.expect("the grant").delegation
}

fn delegated(
    run: &str,
    delegation: &Delegation,
    key: &str,
    capability: &str,
    arguments: Value,
) -> Intent {
    let mut intent = intent(
        format!("agent:claude/{run}").parse().expect("a run"),
        key,
        capability,
        arguments,
    );
    intent.delegation = Some(delegation.clone());
    intent
}

fn calls_of(calls: &Calls, capability: &str) -> Vec<Value> {
    calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(c, _)| c == capability)
        .map(|(_, a)| a.clone())
        .collect()
}

/// Fills the pool and follows its read: answers the clean checkpoint of each member.
async fn filled(rig: &Rig, calls: &Calls) -> BTreeMap<String, String> {
    let fill = accepted(
        &rig.daemon,
        intent(
            person(),
            "fill-eval",
            "pool.fill.v1",
            json!({"pool": "eval"}),
        ),
    )
    .await;
    assert_eq!(
        settled(&rig.daemon, fill).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(
        calls_of(calls, "machine.fork.v1"),
        [json!({"machine": "seed", "instance": "docker", "copies": ["eval-1", "eval-2"]})]
    );
    assert_eq!(calls_of(calls, "machine.checkpoint.v1").len(), 2);
    for (_, answer) in rig.daemon.submit_schedules(&rig.schedules).await {
        answer.expect("the pool's read is followed");
    }
    let daemon = &rig.daemon;
    until(daemon, "the pool View lists two free members", || async {
        rows(daemon, "pool")
            .await
            .iter()
            .filter(|r| r["state"] == "free")
            .count()
            == 2
    })
    .await;
    let read = daemon
        .operation(fill)
        .await
        .expect("a read")
        .expect("recorded")
        .record;
    let output = read.result.expect("a result").output;
    output["fill"]["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|m| {
            (
                m["machine"].as_str().unwrap_or("").to_owned(),
                m["checkpoint"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

/// The reset row: after the run's return the member's reset revoked its grant before it
/// reverted it to its own clean checkpoint, and no grant of the member stays in force.
async fn reset_row(
    daemon: &Daemon,
    calls: &Calls,
    machine: &str,
    checkpoint: &str,
) -> Result<(), String> {
    let order: Vec<String> = calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(c, a)| {
            (c == "access.revoke.v1" || c == "machine.revert.v1") && a["machine"] == machine
        })
        .map(|(c, _)| c.clone())
        .collect();
    if order != ["access.revoke.v1", "machine.revert.v1"] {
        return Err(format!("the reset's calls on {machine}: {order:?}"));
    }
    let revert = calls_of(calls, "machine.revert.v1");
    if revert.last()
        != Some(
            &json!({"machine": machine, "instance": "docker", "checkpoint": checkpoint, "start": true}),
        )
    {
        return Err(format!("the revert: {revert:?}"));
    }
    let active: Vec<Value> = rows(daemon, "access")
        .await
        .into_iter()
        .filter(|r| r["principal"] == format!("machine:{machine}") && r["state"] == "active")
        .collect();
    if !active.is_empty() {
        return Err(format!("grants still in force: {active:?}"));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_borrows_a_member_alone_across_a_restart_and_its_return_resets_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("swd.db");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let calls: Calls = Arc::default();
    let mut rig = open(&path, clock.clone(), &calls, 21);
    let checkpoints = filled(&rig, &calls).await;
    let daemon = &rig.daemon;
    let expires = clock.now() + SignedDuration::from_hours(4);
    let one = delegate(daemon, "run-1", expires).await;
    let two = delegate(daemon, "run-2", expires).await;

    let borrow = accepted(
        daemon,
        delegated(
            "run-1",
            &one,
            "borrow-1",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-1"}),
        ),
    )
    .await;
    until(daemon, "the borrow lends its member", || async {
        daemon
            .operation(borrow)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .awaiting
    })
    .await;
    // The pool's next read shows it leased (60s interval + up to 3s jitter).
    rig.clock.advance(SignedDuration::from_secs(65));
    daemon.tick();
    until(daemon, "the pool View shows the member leased", || async {
        member(daemon, "eval-1").await["state"] == "leased"
    })
    .await;
    let second = daemon
        .submit(delegated(
            "run-2",
            &two,
            "borrow-2",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-1"}),
        ))
        .await;
    assert!(
        second.is_err(),
        "a second run took a member the first holds: {second:?}"
    );

    // The daemon restarts: the borrow still holds the member, and the second run is refused.
    daemon.stop();
    // The driver's thread releases the store's lock as it ends; the next open waits for it.
    if let Some(thread) = rig.thread.take() {
        thread.join().expect("the driver ends");
    }
    drop(rig);
    let rig = open(&path, clock.clone(), &calls, 22);
    let daemon = &rig.daemon;
    for (_, answer) in daemon.submit_schedules(&rig.schedules).await {
        answer.expect("the pool's read is followed again");
    }
    let again = daemon
        .submit(delegated(
            "run-2",
            &two,
            "borrow-2-again",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-1"}),
        ))
        .await;
    assert!(
        again.is_err(),
        "after a restart a second run took a member the first holds: {again:?}"
    );
    assert!(matches!(
        state(daemon, borrow).await,
        OperationState::Live(_)
    ));

    // The run is granted a destination for its member, then returns it.
    let grant = accepted(
        daemon,
        delegated(
            "run-1",
            &one,
            "grant-1",
            "access.grant.v1",
            json!({"machine": "eval-1", "destination": "gitlab"}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, grant).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let returned = accepted(
        daemon,
        delegated(
            "run-1",
            &one,
            "return-1",
            "pool.return.v1",
            json!({"borrow": borrow.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, returned).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(
        settled(daemon, borrow).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    until(daemon, "the member is free again", || async {
        member(daemon, "eval-1").await["state"] == "free"
    })
    .await;
    let reset = daemon
        .by_key(
            Scope::Child(
                daemon
                    .by_key(
                        Scope::root(Principal::Daemon(daemon.info().id)),
                        IntentKey::new("schedule-pool").expect("a key"),
                    )
                    .await
                    .expect("a lookup")
                    .expect("the pool's read"),
            ),
            IntentKey::new(format!("pool-reset:{borrow}")).expect("a key"),
        )
        .await
        .expect("a lookup")
        .expect("the reset, keyed by the borrow");
    assert_eq!(
        settled(daemon, reset).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(member(daemon, "eval-1").await["resets"], 1);
    let row = reset_row(daemon, &calls, "eval-1", &checkpoints["eval-1"]).await;
    if cfg!(feature = "planted") {
        assert!(row.is_err(), "the planted bug passed the reset row");
        return;
    }
    row.expect("the reset row");

    // The second run borrows the reset member.
    let next = accepted(
        daemon,
        delegated(
            "run-2",
            &two,
            "borrow-3",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-1"}),
        ),
    )
    .await;
    until(daemon, "the second run is lent the member", || async {
        daemon
            .operation(next)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .awaiting
    })
    .await;
    // A run cannot return a member another run borrowed.
    let stolen = accepted(
        daemon,
        delegated(
            "run-1",
            &one,
            "return-stolen",
            "pool.return.v1",
            json!({"borrow": next.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, stolen).await,
        OperationState::Settled(Terminal::Failed(
            sw_family_pools::reason::SW_POOL_NOT_BORROWER
        ))
    );
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_delegation_returns_its_member_with_nobody_acting() {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let calls: Calls = Arc::default();
    let rig = open(&dir.path().join("swd.db"), clock.clone(), &calls, 31);
    filled(&rig, &calls).await;
    let daemon = &rig.daemon;
    let expires = clock.now() + SignedDuration::from_mins(30);
    let run = delegate(daemon, "run-short", expires).await;
    let borrow = accepted(
        daemon,
        delegated(
            "run-short",
            &run,
            "borrow-short",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-2"}),
        ),
    )
    .await;
    until(daemon, "the borrow lends its member", || async {
        daemon
            .operation(borrow)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .awaiting
    })
    .await;
    // Nobody acts: the clock passes the delegation's expiry.
    rig.clock.advance(SignedDuration::from_mins(31));
    daemon.tick();
    let ended = settled(daemon, borrow).await;
    eprintln!("the expired run's borrow: {ended:?}");
    assert!(
        [
            OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_OPERATION_ABANDONED)),
            OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_DELEGATION_EXPIRED)),
        ]
        .contains(&ended),
        "{ended:?}"
    );
    until(daemon, "the member is free again", || async {
        daemon.tick();
        let row = member(daemon, "eval-2").await;
        row["state"] == "free" && row["resets"] == 1
    })
    .await;
    assert_eq!(calls_of(&calls, "machine.revert.v1").len(), 1);
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lent_borrow_does_not_wake_on_pool_reads_and_wakes_promptly_on_return() {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let calls: Calls = Arc::default();
    let mut rig = open(&dir.path().join("swd.db"), clock.clone(), &calls, 41);
    filled(&rig, &calls).await;
    let daemon = &rig.daemon;
    let expires = clock.now() + SignedDuration::from_hours(4);
    let one = delegate(daemon, "run-1", expires).await;
    let two = delegate(daemon, "run-2", expires).await;

    let borrow = accepted(
        daemon,
        delegated(
            "run-1",
            &one,
            "borrow-quiet",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-1"}),
        ),
    )
    .await;
    until(daemon, "the borrow lends its member", || async {
        daemon
            .operation(borrow)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .awaiting
    })
    .await;
    let journal_before = daemon
        .operation(borrow)
        .await
        .expect("a read")
        .expect("recorded")
        .journal
        .len();

    let observe_id = daemon
        .by_key(
            Scope::root(Principal::Daemon(daemon.info().id)),
            IntentKey::new("schedule-pool").expect("a key"),
        )
        .await
        .expect("a lookup")
        .expect("the pool's recurring read");
    let reads_before = daemon
        .operation(observe_id)
        .await
        .expect("a read")
        .expect("recorded")
        .journal
        .iter()
        .filter(|e| matches!(e.body, sw_kernel::Body::Result(_)))
        .count();

    // Advance across 10 consecutive 60s pool reads (~10 minutes): the recurring read runs
    // every minute, yet the lent borrow does not wake or grow its journal (F183).
    for step in 1..=10usize {
        rig.clock.advance(SignedDuration::from_secs(65));
        daemon.tick();
        let target = reads_before + step;
        until(daemon, "pool.observe.v1 runs another read", || async {
            daemon
                .operation(observe_id)
                .await
                .expect("a read")
                .expect("recorded")
                .journal
                .iter()
                .filter(|e| matches!(e.body, sw_kernel::Body::Result(_)))
                .count()
                >= target
        })
        .await;
    }
    assert_eq!(member(daemon, "eval-1").await["state"], "leased");
    let journal_after_reads = daemon
        .operation(borrow)
        .await
        .expect("a read")
        .expect("recorded")
        .journal
        .len();
    assert_eq!(
        journal_after_reads, journal_before,
        "10 periodic pool.observe.v1 reads must not wake a lent borrow or grow its journal"
    );

    // A failed return from another run must not wake the lent borrow either.
    let stolen = accepted(
        daemon,
        delegated(
            "run-2",
            &two,
            "return-stolen-quiet",
            "pool.return.v1",
            json!({"borrow": borrow.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, stolen).await,
        OperationState::Settled(Terminal::Failed(
            sw_family_pools::reason::SW_POOL_NOT_BORROWER
        ))
    );
    assert!(matches!(
        state(daemon, borrow).await,
        OperationState::Live(_)
    ));
    let journal_after_failed_return = daemon
        .operation(borrow)
        .await
        .expect("a read")
        .expect("recorded")
        .journal
        .len();
    assert_eq!(
        journal_after_failed_return, journal_before,
        "a failed pool.return.v1 must not wake the lent borrow"
    );

    // A valid return wakes and settles the borrow immediately without advancing the clock.
    let returned = accepted(
        daemon,
        delegated(
            "run-1",
            &one,
            "return-quiet",
            "pool.return.v1",
            json!({"borrow": borrow.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, returned).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(
        settled(daemon, borrow).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    until(daemon, "the member is free again", || async {
        member(daemon, "eval-1").await["state"] == "free"
    })
    .await;

    daemon.stop();
    if let Some(thread) = rig.thread.take() {
        thread.join().expect("the driver ends");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_delegation_wakes_and_ends_a_lent_borrow_immediately_without_pool_reads() {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let calls: Calls = Arc::default();
    let mut rig = open(&dir.path().join("swd.db"), clock.clone(), &calls, 42);
    filled(&rig, &calls).await;
    let daemon = &rig.daemon;
    let expires = clock.now() + SignedDuration::from_hours(4);

    let grant_op = accepted(
        daemon,
        intent(
            person(),
            "delegate-revoke-test",
            "kernel.delegation.grant.v1",
            json!({"run": "agent:claude/run-rev", "ceiling": "pool-runs", "expires": expires}),
        ),
    )
    .await;
    let decision = daemon
        .operation(grant_op)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .decisions[0];
    until(daemon, "the delegation holds", || async {
        daemon.grant(decision).await.expect("the grant").at.holds()
    })
    .await;
    let run = daemon.grant(decision).await.expect("the grant").delegation;

    let borrow = accepted(
        daemon,
        delegated(
            "run-rev",
            &run,
            "borrow-rev",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": "eval-2"}),
        ),
    )
    .await;
    until(daemon, "the borrow lends its member", || async {
        daemon
            .operation(borrow)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .awaiting
    })
    .await;

    // Revoke the delegation without advancing the clock: the borrow settles immediately.
    daemon
        .deliver(
            grant_op,
            sw_kernel::OperationIntent::Cancel {
                key: IntentKey::new("revoke-now").expect("a key"),
            },
            person(),
        )
        .await
        .expect("the revoke");
    let ended = settled(daemon, borrow).await;
    assert_eq!(
        ended,
        OperationState::Settled(Terminal::Failed(sw_kernel::reason::SW_OPERATION_ABANDONED))
    );
    until(
        daemon,
        "the revoked borrow's member is free again",
        || async { member(daemon, "eval-2").await["state"] == "free" },
    )
    .await;

    daemon.stop();
    if let Some(thread) = rig.thread.take() {
        thread.join().expect("the driver ends");
    }
}

/// Builds a `Composer` with a registered compute instance so `Family::qualified` produces
/// qualified `<instance>/<name>` member names (e.g. `fake/eval-1`), plus an exclusive source
/// lease on `machine.fork.v1` to prove concurrent `pool.fill.v1` calls serialize cleanly.
fn open_qualified(
    path: &std::path::Path,
    clock: Arc<ManualClock>,
    calls: &Calls,
    seed: u64,
    instance_id: &str,
    kind: &str,
    pool_def: Pool,
) -> Rig {
    let factory = sw_compute::Factory {
        kind: sw_compute::ProviderKind::new(kind).expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: sw_compute::Constraints {
            architectures: vec!["x86_64".into()],
            isolation: sw_compute::Isolation::Container,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut composer = Composer::new();
    composer.instance(sw_compute::Instance::new(
        sw_compute::InstanceId::new(instance_id).expect("an ID"),
        &factory,
    ));
    composer.adapter("stub");
    for capability in [
        "machine.fork.v1",
        "machine.stop.v1",
        "machine.start.v1",
        "machine.checkpoint.v1",
        "machine.revert.v1",
        "access.grant.v1",
        "access.revoke.v1",
        "access.observe.v1",
    ] {
        let mut decl = stand_in(capability, calls);
        if capability == "machine.fork.v1" {
            // Non-waiting exclusive lease on the source machine, matching real fork contention
            // when two fills race on the same source.
            decl.leases = vec![LeaseDecl::machine(
                Mode::ExclusiveWrite,
                "/machine",
                SignedDuration::from_mins(10),
            )];
            decl.resource = Some("/machine".into());
        }
        composer.capability(decl);
    }
    composer.fold(ViewDecl {
        fold: FoldSpec {
            view: "access".into(),
            key: "/key".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        capability: CapabilityName::new("access.observe.v1").expect("a name"),
        rows: "/rows".into(),
        updates: vec![
            ViewUpdate::rows(
                CapabilityName::new("access.grant.v1").expect("a name"),
                "/grants",
            ),
            ViewUpdate::rows(
                CapabilityName::new("access.revoke.v1").expect("a name"),
                "/grants",
            ),
        ],
        resources: None,
        completeness: None,
        source: None,
        dynamic: None,
        index: None,
        partition: Default::default(),
    });
    let pools = Pools::new(vec![pool_def], &|_| true).expect("the pools");
    register(
        &mut composer,
        Settings {
            pools,
            follow: true,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let Started { daemon, thread, .. } = driver::open(
        &composition,
        Open {
            path,
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(seed)),
            clock: clock_dyn,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        daemon,
        clock,
        schedules: composition.schedules,
        thread: Some(thread),
    }
}

/// Regression for P0-5a: borrowing a qualified pool member (`fake/eval-1`) by its bare name
/// (`eval-1`) must still be tracked as `leased` in the pool View and MUST trigger a full
/// `pool.reset.v1` (grant revoke + checkpoint revert) on `pool.return.v1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn borrowing_a_qualified_member_by_bare_name_reports_leased_and_resets_on_return() {
    check_qualified_borrow("fake", "eval-1", "fake/eval-1", "fake/eval-2").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn borrowing_by_kind_keeps_the_configured_instance_through_return_and_reset() {
    check_qualified_borrow("lane", "fake/eval-1", "lane/eval-1", "lane/eval-2").await;
}

async fn check_qualified_borrow(instance: &str, selector: &str, first: &str, second_member: &str) {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let calls: Calls = Arc::default();
    let mut rig = open_qualified(
        &dir.path().join("swd.db"),
        clock.clone(),
        &calls,
        51,
        instance,
        "fake",
        Pool {
            name: "eval".into(),
            instance: instance.into(),
            source: format!("{instance}/seed"),
            checkpoint: None,
            size: 2,
        },
    );
    let daemon = &rig.daemon;
    let fill = accepted(
        daemon,
        intent(
            person(),
            "fill-qualified",
            "pool.fill.v1",
            json!({"pool": "eval"}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, fill).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let result = daemon
        .operation(fill)
        .await
        .expect("read")
        .expect("fill")
        .record
        .result
        .expect("fill result");
    let made = result.output["fill"]["members"]
        .as_array()
        .expect("members");
    assert_eq!(made.len(), 2);
    for (row, name) in made.iter().zip([first, second_member]) {
        assert_eq!(row["machine"], name);
        assert_eq!(row["instance"], instance);
    }
    let checkpoint = made[0]["checkpoint"].as_str().expect("checkpoint");
    for (_, answer) in daemon.submit_schedules(&rig.schedules).await {
        answer.expect("the pool's read is followed");
    }
    until(daemon, "qualified members appear free", || async {
        member(daemon, first).await["state"] == "free"
    })
    .await;

    assert_eq!(member(daemon, first).await["instance"], instance);
    assert_eq!(member(daemon, selector).await, Value::Null, "no alias row");
    let expires = clock.now() + SignedDuration::from_hours(4);
    let one = delegate(daemon, "run-bare", expires).await;
    let two = delegate(daemon, "run-bare-2", expires).await;

    // The operation records the submitted selector, even when the member has another name.
    let borrow = accepted(
        daemon,
        delegated(
            "run-bare",
            &one,
            "borrow-bare-1",
            "pool.borrow.v1",
            json!({"pool": "eval", "member": selector}),
        ),
    )
    .await;
    until(daemon, "the alias borrow lends its member", || async {
        daemon
            .operation(borrow)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .awaiting
    })
    .await;

    rig.clock.advance(SignedDuration::from_secs(65));
    daemon.tick();
    until(
        daemon,
        "the pool View shows the canonical member as leased",
        || async { member(daemon, first).await["state"] == "leased" },
    )
    .await;

    // The alias already holds the canonical machine's sub-Lease. Admission
    // must stop a second run before the handler even sees its request.
    let arguments = json!({"pool": "eval", "member": first});
    let second = daemon
        .submit(delegated(
            "run-bare-2",
            &two,
            "borrow-qualified-2",
            "pool.borrow.v1",
            arguments.clone(),
        ))
        .await;
    let Err(sw_core::CoreError::Refused(refusal)) = second else {
        panic!("a second run reached a leased member: {second:?}");
    };
    assert_eq!(refusal.reason, sw_kernel::reason::SW_LEASE_HELD);
    assert_eq!(
        refusal.message,
        format!("resource {first} is held by {borrow}")
    );

    // Exercise the family independently as well. If a caller does reach the
    // handler, the persisted selector must still identify the same loan.
    let leased = super::failures::call(
        daemon.registry(),
        "pool.borrow.v1",
        super::failures::nobody(),
        arguments,
        false,
    )
    .await
    .expect_err("the ledger must also refuse the second borrower");
    assert_eq!(
        leased.reason,
        sw_family_pools::reason::SW_POOL_MEMBER_LEASED
    );
    assert!(leased.message.contains(&borrow.to_string()));

    // Grant access on the canonical member, then return the alias borrow.
    let grant = accepted(
        daemon,
        delegated(
            "run-bare",
            &one,
            "grant-bare-1",
            "access.grant.v1",
            json!({"machine": first, "destination": "gitlab"}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, grant).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let returned = accepted(
        daemon,
        delegated(
            "run-bare",
            &one,
            "return-bare-1",
            "pool.return.v1",
            json!({"borrow": borrow.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, returned).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let output = daemon
        .operation(returned)
        .await
        .expect("read")
        .expect("return")
        .record
        .result
        .expect("return result")
        .output;
    assert_eq!(output["return"]["member"], first);
    assert_eq!(
        settled(daemon, borrow).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    // Return MUST trigger pool.reset.v1, revoking grants and reverting the canonical member, then free it.
    until(
        daemon,
        "the canonical member is reset and free again with resets == 1",
        || async {
            let row = member(daemon, first).await;
            row["state"] == "free" && row["resets"] == 1
        },
    )
    .await;
    let reverts = calls_of(&calls, "machine.revert.v1");
    assert_eq!(reverts.len(), 1, "expected one revert: {reverts:?}");
    assert_eq!(
        reverts[0],
        json!({"machine":first,"instance":instance,"checkpoint":checkpoint,"start":true})
    );
    let revokes = calls_of(&calls, "access.revoke.v1");
    if cfg!(feature = "planted") {
        assert!(
            revokes.is_empty(),
            "the planted bug should skip revokes: {revokes:?}"
        );
    } else {
        assert_eq!(revokes.len(), 1, "expected one revoke: {revokes:?}");
        assert_eq!(revokes[0]["machine"], first);
        assert_eq!(revokes[0]["destination"], "gitlab");
    }

    daemon.stop();
    if let Some(thread) = rig.thread.take() {
        thread.join().expect("the driver ends");
    }
}

/// Regression for P0-5b: firing 3 concurrent `pool.fill.v1` calls against an empty pool
/// (and then 3 more against the now-full pool) must serialize cleanly so every single call
/// settles `Succeeded`, the source machine is forked only once with zero `SW_LEASE_HELD`,
/// and zero operations stay stuck in `running`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_pool_fills_serialize_cleanly_on_empty_and_full_pools() {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-14T09:00:00Z".parse().expect("an instant"),
    ));
    let calls: Calls = Arc::default();
    let mut rig = open_qualified(
        &dir.path().join("swd.db"),
        clock.clone(),
        &calls,
        52,
        "fake",
        "fake",
        Pool {
            name: "eval".into(),
            instance: "fake".into(),
            source: "fake/seed".into(),
            checkpoint: None,
            size: 2,
        },
    );
    let daemon = &rig.daemon;

    // 1. Fire 3 concurrent fills against an empty pool.
    let mut empty_fills = Vec::new();
    for i in 0..3 {
        empty_fills.push(
            accepted(
                daemon,
                intent(
                    person(),
                    &format!("fill-empty-{i}"),
                    "pool.fill.v1",
                    json!({"pool": "eval"}),
                ),
            )
            .await,
        );
    }
    let mut made_counts = Vec::new();
    for id in &empty_fills {
        assert_eq!(
            settled(daemon, *id).await,
            OperationState::Settled(Terminal::Succeeded),
            "empty-pool concurrent fill {id} must succeed"
        );
        let rec = daemon
            .operation(*id)
            .await
            .expect("a read")
            .expect("recorded")
            .record;
        let made = rec.result.expect("result").output["fill"]["made"]
            .as_u64()
            .expect("made count");
        made_counts.push(made);
    }
    assert_eq!(
        made_counts,
        vec![2, 0, 0],
        "first fill creates both members; subsequent serialized fills see the full pool"
    );
    assert_eq!(
        calls_of(&calls, "machine.fork.v1").len(),
        1,
        "concurrent fills must fork the source machine at most once"
    );

    // 2. Fire 3 concurrent fills against the now-full pool.
    let mut full_fills = Vec::new();
    for i in 0..3 {
        full_fills.push(
            accepted(
                daemon,
                intent(
                    person(),
                    &format!("fill-full-{i}"),
                    "pool.fill.v1",
                    json!({"pool": "eval"}),
                ),
            )
            .await,
        );
    }
    for id in &full_fills {
        assert_eq!(
            settled(daemon, *id).await,
            OperationState::Settled(Terminal::Succeeded),
            "full-pool concurrent fill {id} must succeed with no stuck running op"
        );
        let rec = daemon
            .operation(*id)
            .await
            .expect("a read")
            .expect("recorded")
            .record;
        assert_eq!(rec.result.expect("result").output["fill"]["made"], 0);
    }
    assert_eq!(
        calls_of(&calls, "machine.fork.v1").len(),
        1,
        "full-pool fills must never fork again"
    );

    // Confirm zero live/stuck `pool.fill.v1` or `pool.fill.read.v1` ops remain.
    let all_fills = daemon
        .operations_of(vec![
            CapabilityName::new("pool.fill.v1").expect("a name"),
            CapabilityName::new("pool.fill.read.v1").expect("a name"),
        ])
        .await
        .expect("operations_of");
    let stuck: Vec<_> = all_fills
        .iter()
        .filter(|op| matches!(op.state, OperationState::Live(_)))
        .map(|op| (op.id, op.capability.as_str(), op.state.clone()))
        .collect();
    assert!(stuck.is_empty(), "found stuck live fill ops: {stuck:?}");

    daemon.stop();
    if let Some(thread) = rig.thread.take() {
        thread.join().expect("the driver ends");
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
