//! The driver tells the kernel when the host slept (finding F50). The driver compares how
//! far the wall clock moved with how far the host's awake time moved, both read from its
//! injected clock, and reports a sleep with `Kernel::clock_moved`. A pending lookup's
//! recovery budget then keeps what was left of it across the sleep. Without the report the
//! lookup after the wake ends unknown, because the wall clock spent its budget.
#![allow(
    clippy::disallowed_methods,
    reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use serde_json::json;
use sw_compute::Clock;
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, CapabilityName, Code, Disposition, DispositionKind, Effect, EffectCall, EffectError,
    EffectFuture, Execute, FoldSpec, Intent, IntentKey, KernelConfig, Observation, OperationId,
    OperationState, Principal, Receipt, Reconcilable, RngIds, SchemaDoc, Submitted, ViewRequest,
    reason,
};

/// A host's clock a test moves: the wall clock and the awake time apart.
#[derive(Debug)]
struct HostClock {
    wall: Mutex<Timestamp>,
    awake: Mutex<Duration>,
}

impl HostClock {
    /// The host sleeps for `span`: the wall clock moves and the awake time does not.
    fn sleep_for(&self, span: SignedDuration) {
        let mut wall = self.wall.lock().unwrap_or_else(PoisonError::into_inner);
        *wall = wall.checked_add(span).expect("a later instant");
    }
}

impl Clock for HostClock {
    fn now(&self) -> Timestamp {
        *self.wall.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sleep(&self, _: SignedDuration) -> EffectFuture<'_, ()> {
        Box::pin(async {})
    }

    fn awake(&self) -> Duration {
        *self.awake.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A write whose answer is always lost and whose provider always answers pending, as a
/// frozen VM's runtime does.
struct Frozen;

impl Execute for Frozen {
    fn execute<'a>(&'a self, _: EffectCall<'a>) -> EffectFuture<'a, Result<Receipt, EffectError>> {
        Box::pin(async {
            Err(EffectError {
                code: Code::OutcomeUnknown,
                reason: reason::SW_OUTCOME_UNKNOWN,
                message: "the answer was lost on the way back".into(),
                chain: Vec::new(),
                retryable: false,
            })
        })
    }
}

impl Reconcilable for Frozen {
    fn reconcile<'a>(
        &'a self,
        _: EffectCall<'a>,
    ) -> EffectFuture<'a, Result<Disposition, EffectError>> {
        Box::pin(async {
            Ok(Disposition::Pending {
                observation: Observation {
                    provider: "frozen".into(),
                    native: json!({"state": "frozen"}),
                },
                retry: SignedDuration::from_secs(30),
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
        .expect("a digest"),
    }
}

/// How long a wait on the daemon may last before the test fails. It bounds a hang; no test
/// waits it out, since each wait ends at the commit it waits for.
const WAIT: Duration = Duration::from_secs(60);

/// Reads a View, which makes the driver read its clock at its next turn.
async fn poke(daemon: &Daemon) {
    let _ = daemon
        .view(ViewRequest {
            view: "operation".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await;
}

/// The Operation's pending answers so far, and its state.
async fn read(daemon: &Daemon, id: OperationId) -> (Vec<Option<Timestamp>>, OperationState) {
    let record = daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded")
        .record;
    let pending = record
        .receipts
        .iter()
        .filter(|r| r.disposition == Some(DispositionKind::Pending))
        .map(|r| r.observation.as_ref().and_then(|o| o.budget_ends))
        .collect();
    (pending, record.state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_lookup_keeps_its_budget_across_a_sleep_the_driver_reports() {
    let dir = tempfile::tempdir().expect("a directory");
    let started: Timestamp = "2026-11-10T09:00:00Z".parse().expect("an instant");
    let clock = Arc::new(HostClock {
        wall: Mutex::new(started),
        awake: Mutex::new(Duration::from_secs(100)),
    });
    let mut frozen = sw_kernel::CapabilityDecl::new(
        CapabilityName::new("machine.start.v1").expect("a name"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        Effect::ReconcilableWrite(Arc::new(Frozen)),
        "frozen",
    );
    frozen.recovery_budget = SignedDuration::from_mins(2);
    frozen
        .recovery
        .histories
        .push(sw_kernel::InterruptedHistory::own(
            0,
            json!({}),
            DispositionKind::Pending,
        ));
    // Its provider stays frozen, so no effect of it ever finishes.
    frozen.recovery.cannot_perform = Some(sw_kernel::CannotPerform::NeverFinishes);
    let mut instances = sw_compute::InstanceRegistry::new();
    instances
        .register(sw_provider_fake::factory().expect("the fake kind"))
        .expect("register");
    let instance = sw_compute::InstanceId::new("frozen").expect("an ID");
    instances
        .configure(
            &sw_compute::InstanceConfig {
                id: instance.clone(),
                kind: sw_compute::ProviderKind::new("fake").expect("a kind"),
                configuration: json!({}),
            },
            &sw_compute::Deps::clock(clock.clone()),
        )
        .expect("configure");
    let mut composer = Composer::new();
    composer
        .capability(frozen)
        .instance(instances.get(&instance).expect("the instance").clone());
    let composition = composer.compose(1).expect("the composition");
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(11)),
            clock: clock.clone(),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let intent = Intent {
        principal: "example@mac".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new("start-1").expect("a key"),
        capability: CapabilityName::new("machine.start.v1").expect("a name"),
        arguments: json!({}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let Submitted::Accepted { operation, .. } = daemon.submit(intent).await.expect("submitted")
    else {
        panic!("not accepted");
    };
    // Each read waits for the driver's next commit; the timeout bounds a hang and no read
    // waits it out.
    let mut changes = daemon.feed().changes();
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the first pending answer's commit
    let first = tokio::time::timeout(WAIT, async {
        loop {
            changes.borrow_and_update();
            let first = read(&daemon, operation).await.0;
            if !first.is_empty() {
                return first;
            }
            changes.changed().await.expect("the feed");
        }
    })
    .await
    .expect("the first pending answer");
    assert_eq!(
        first,
        [Some(started + SignedDuration::from_mins(2))],
        "the first pending answer journals the budget's end"
    );

    // The lid closes for an hour: the wall clock moves, the awake time does not.
    clock.sleep_for(SignedDuration::from_hours(1));
    // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the commit after the lid opens
    let after = tokio::time::timeout(WAIT, async {
        loop {
            changes.borrow_and_update();
            poke(&daemon).await;
            let after = read(&daemon, operation).await;
            if after.0.len() > 1 || matches!(after.1, OperationState::Settled(_)) {
                return after;
            }
            changes.changed().await.expect("the feed");
        }
    })
    .await
    .expect("a pending answer after the wake");
    assert_eq!(
        after.1,
        OperationState::Live(sw_kernel::Live::Waiting),
        "the lookup after the wake is still pending, not unknown"
    );
    assert_eq!(
        after.0.last().copied().flatten(),
        Some(started + SignedDuration::from_hours(1) + SignedDuration::from_mins(2)),
        "the budget's end moved by the sleep the driver reported"
    );
    daemon.stop();
}
