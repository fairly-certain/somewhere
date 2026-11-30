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
    // The pool's next read shows it leased.
    rig.clock.advance(SignedDuration::from_secs(61));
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
