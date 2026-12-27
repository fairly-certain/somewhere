//! A forced delete on an instance's verbs under kills and lost answers (K1 phase 3, decision
//! 5). The family stops a running machine through the lifecycle inside the delete's own
//! effect, then calls the allocator's delete. Both converge, so a delete run again from the
//! machine's state after a death between the two stops nothing more and deletes once. The
//! delete's lookup reads whether the instance still lists the machine, so it never calls a
//! delete done while the machine stands.
//!
//! The kernel is stepped by hand over the family's real registry, and the process dies by
//! dropping the kernel with the delete's effect begun and no receipt. Rule 5 keeps provider
//! crates out of this crate, so the instance is an in-test one with an engine's truth.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::json;
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, Constraints,
    CoverageScope, Factory, Instance, InstanceId, Inventory, InventoryPage, InventoryQuery,
    Lifecycle, LifecycleAction, LookupContext, MachineState, OperationContext, PageCoverage,
    Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId, Standing,
    TransitionReceipt, TransitionRequest, Verb, reason,
};
use sw_core::Composer;
use sw_family_machines::{Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, CoverageStatus, Disposition, EffectFuture, EffectRequest, FoldSpec, Intent,
    IntentKey, Kernel, KernelConfig, Observation, OperationId, Principal, RequestKind, RngIds,
    SchemaDoc, Submitted,
};

const MACHINE: &str = "int-1";
const DELETE: &str = "machine.delete.v1";

/// One container: its state as the engine names it and its Generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Running,
    Archiving,
    Exited,
    Dead,
}

/// The engine's truth, which the verdict reads, and the answers it is told to lose once.
#[derive(Debug, Default)]
struct Truth {
    containers: BTreeMap<String, (Status, u64)>,
    stops: usize,
    graceful_stop_attempts: usize,
    force_stops: usize,
    deletes: usize,
    lose_stop: bool,
    lose_delete: bool,
    supports_force_stop: bool,
    graceful_stop_fails: bool,
    graceful_stop_constraint: Option<String>,
    graceful_stop_stays_running: bool,
    graceful_stop_leaves_archiving: bool,
    force_stop_stays_running: bool,
}

#[derive(Clone, Default)]
struct Engine(Arc<Mutex<Truth>>);

impl Engine {
    fn holding(status: Option<Status>) -> Engine {
        let engine = Engine::default();
        if let Some(status) = status {
            engine
                .truth()
                .containers
                .insert(MACHINE.to_owned(), (status, 1));
        }
        engine
    }

    fn truth(&self) -> std::sync::MutexGuard<'_, Truth> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn resource(name: &str, status: Status, generation: u64) -> Resource {
        Resource {
            id: ResourceId(format!("res_test_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(generation),
            state: match status {
                Status::Running => MachineState::Running,
                Status::Archiving => MachineState::Moving {
                    native: "archiving".into(),
                },
                Status::Exited => MachineState::Stopped,
                Status::Dead => MachineState::Broken {
                    native: "dead".into(),
                },
            },
            platform: Platform::default(),
            memory_mib: None,
            actions: match status {
                Status::Dead => Default::default(),
                _ => LifecycleAction::both(),
            },
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    /// The engine's stop: a running container exits, and any other is left as it is.
    fn stop(&self) -> Result<(Resource, bool), ProviderError> {
        let mut truth = self.truth();
        let Some((status, generation)) = truth.containers.get_mut(MACHINE) else {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TARGET_ABSENT,
                Action::STOP,
                "no such container",
            ));
        };
        let changed = matches!(*status, Status::Running | Status::Archiving);
        if changed {
            *status = Status::Exited;
            *generation += 1;
        }
        let resource = Self::resource(MACHINE, *status, *generation);
        if changed {
            truth.stops += 1;
        }
        Ok((resource, changed))
    }

    /// The engine's remove, without force: a running container is refused.
    fn remove(&self, id: &ResourceId) -> Result<Resource, ProviderError> {
        let mut truth = self.truth();
        let found = truth
            .containers
            .get(MACHINE)
            .map(|(s, g)| Self::resource(MACHINE, *s, *g))
            .filter(|r| &r.id == id);
        let Some(resource) = found else {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TARGET_ABSENT,
                Action::DELETE,
                "no such container",
            ));
        };
        Verb::Delete.admit(MACHINE, &Standing::Listed(resource.state.clone()))?;
        truth.containers.remove(MACHINE);
        truth.deletes += 1;
        Ok(resource)
    }

    fn unknown(op: &OperationContext, action: Action) -> ProviderError {
        ProviderError::OutcomeUnknown {
            action,
            operation: op.attempt.operation,
            cause: "the answer was lost".into(),
        }
    }
}

fn observation() -> Observation {
    Observation {
        provider: "local".into(),
        native: json!({}),
    }
}

impl Inventory for Engine {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let page = InventoryPage {
            resources: self
                .truth()
                .containers
                .iter()
                .map(|(name, (s, g))| Self::resource(name, *s, *g))
                .collect(),
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            etag: None,
            not_modified: false,
        };
        Box::pin(async move { Ok(page) })
    }
}

impl Lifecycle for Engine {
    fn supports_force_stop(&self) -> bool {
        self.truth().supports_force_stop
    }

    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let answer = match request.action {
            LifecycleAction::Stop => {
                let (
                    graceful_fails,
                    graceful_constraint,
                    graceful_stays,
                    graceful_archiving,
                    force_stays,
                ) = {
                    let t = self.truth();
                    (
                        t.graceful_stop_fails,
                        t.graceful_stop_constraint.clone(),
                        t.graceful_stop_stays_running,
                        t.graceful_stop_leaves_archiving,
                        t.force_stop_stays_running,
                    )
                };
                if request.force {
                    self.truth().force_stops += 1;
                    if force_stays {
                        let (status, generation) = self
                            .truth()
                            .containers
                            .get(MACHINE)
                            .copied()
                            .unwrap_or((Status::Running, 1));
                        Ok(TransitionReceipt {
                            action: request.action,
                            resource: Self::resource(MACHINE, status, generation),
                            changed: false,
                            repeated: false,
                            native: json!({}),
                        })
                    } else {
                        self.stop().map(|(resource, changed)| TransitionReceipt {
                            action: request.action,
                            resource,
                            changed,
                            repeated: false,
                            native: json!({}),
                        })
                    }
                } else if graceful_fails {
                    self.truth().graceful_stop_attempts += 1;
                    let mut refusal = sw_compute::ProviderRefusal::new(
                        reason::SW_PROVIDER_TIMEOUT,
                        "graceful stop timed out while snapshotting",
                    )
                    .action(Action::STOP);
                    if let Some(c) = graceful_constraint {
                        refusal = refusal.constraint(c);
                    }
                    Err(ProviderError::from(refusal))
                } else if graceful_stays {
                    self.truth().graceful_stop_attempts += 1;
                    let (status, generation) = self
                        .truth()
                        .containers
                        .get(MACHINE)
                        .copied()
                        .unwrap_or((Status::Running, 1));
                    Ok(TransitionReceipt {
                        action: request.action,
                        resource: Self::resource(MACHINE, status, generation),
                        changed: true,
                        repeated: false,
                        native: json!({}),
                    })
                } else if graceful_archiving {
                    let mut t = self.truth();
                    t.graceful_stop_attempts += 1;
                    let (status, generation) = t
                        .containers
                        .get_mut(MACHINE)
                        .expect("running container to archive");
                    *status = Status::Archiving;
                    *generation += 1;
                    let resource = Self::resource(MACHINE, *status, *generation);
                    Ok(TransitionReceipt {
                        action: request.action,
                        resource,
                        changed: true,
                        repeated: false,
                        native: json!({}),
                    })
                } else {
                    self.truth().graceful_stop_attempts += 1;
                    self.stop().and_then(|(resource, changed)| {
                        if std::mem::take(&mut self.truth().lose_stop) {
                            return Err(Engine::unknown(op, Action::STOP));
                        }
                        Ok(TransitionReceipt {
                            action: request.action,
                            resource,
                            changed,
                            repeated: false,
                            native: json!({}),
                        })
                    })
                }
            }
            LifecycleAction::Start => Err(ProviderError::refused(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::START,
                "the test starts nothing",
            )),
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: observation(),
            })
        })
    }
}

impl Allocator for Engine {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        Ok(AllocationPlan {
            request,
            detail: json!({}),
        })
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        let answer = match plan.request {
            AllocationRequest::Delete { id, .. } => self.remove(&id).and_then(|resource| {
                if std::mem::take(&mut self.truth().lose_delete) {
                    return Err(Engine::unknown(op, Action::DELETE));
                }
                Ok(AllocationReceipt {
                    action: Action::DELETE,
                    resource,
                    repeated: false,
                    native: json!({}),
                })
            }),
            AllocationRequest::Create { .. } => Err(ProviderError::refused(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::CREATE,
                "the test creates nothing",
            )),
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(async {
            Ok(Disposition::Unknown {
                observation: observation(),
            })
        })
    }
}

fn instance(engine: &Engine) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Container,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut instance = Instance::new(InstanceId::new("local").expect("an ID"), &factory);
    instance.inventory = Some(Arc::new(engine.clone()));
    instance.lifecycle = Some(Arc::new(engine.clone()));
    instance.allocator = Some(Arc::new(engine.clone()));
    instance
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
                action: "machine.*".into(),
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

fn now() -> Timestamp {
    "2026-11-13T09:00:00Z".parse().expect("an instant")
}

fn open(path: &std::path::Path, engine: &Engine, seed: u64) -> Kernel {
    let mut composer = Composer::new();
    composer.instance(instance(engine));
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs: Default::default(),
            profiles: Default::default(),
            channels: None,
            terminals: None,
            forwarder: None,
            resizer: None,
            hostdir: None,
        },
    )
    .expect("the family registers");
    let composition = composer.compose(1).expect("the composition");
    let config = KernelConfig {
        views: composition.views,
        ..KernelConfig::default()
    };
    Kernel::open(
        path,
        composition.registry,
        policy(),
        config,
        Box::new(RngIds::seeded(seed)),
        now(),
    )
    .expect("the kernel opens")
    .0
}

fn run(request: EffectRequest) -> sw_kernel::EffectDone {
    let mut future = pin!(request.start());
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(done) = future.as_mut().poll(&mut context) else {
        panic!("the in-test instance answers at once");
    };
    done
}

/// Answers every effect until the kernel is idle, and counts the delete's runs and lookups.
fn drive(kernel: &mut Kernel) -> (usize, usize) {
    let (mut runs, mut lookups) = (0, 0);
    for _ in 0..200 {
        let step = kernel.step(now()).expect("a step");
        if step.effects.is_empty() && step.published.is_empty() {
            return (runs, lookups);
        }
        for request in step.effects {
            if request.capability.as_str() == DELETE {
                match request.kind {
                    RequestKind::Run => runs += 1,
                    _ => lookups += 1,
                }
            }
            kernel.effect_done(run(request), now()).expect("recorded");
        }
    }
    panic!("the kernel never went idle");
}

fn submit(kernel: &mut Kernel, force: bool) -> OperationId {
    let mut arguments = json!({"machine": MACHINE, "instance": "local"});
    if force {
        arguments["force"] = json!(true);
    }
    let intent = Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new("delete-int-1").expect("a key"),
        capability: CapabilityName::new(DELETE).expect("a name"),
        arguments,
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    match kernel.submit(intent, now()).expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

fn state(kernel: &Kernel, op: OperationId) -> String {
    kernel
        .operation(op)
        .expect("recorded")
        .state
        .as_str()
        .to_owned()
}

fn reason_of(kernel: &Kernel, op: OperationId) -> Option<String> {
    kernel
        .operation(op)
        .and_then(|r| r.result.as_ref())
        .and_then(|r| r.error.as_ref())
        .map(|e| format!("{}: {}", e.reason.as_str(), e.message))
}

/// Where the process dies, or the answer the engine loses, in a forced delete of a running
/// machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interruption {
    /// The stop's answer is lost: the effect ends unknown with the machine stopped.
    StopAnswerLost,
    /// The delete's answer is lost: the effect ends unknown with the machine gone.
    DeleteAnswerLost,
    /// The process dies after the engine stopped the machine and before the delete.
    DiesBetweenTheSteps,
    /// The process dies after the engine deleted the machine and before the receipt.
    DiesAfterTheDelete,
}

#[test]
fn a_forced_delete_of_a_running_machine_stops_and_deletes_once_through_every_interruption() {
    for interruption in [
        Interruption::StopAnswerLost,
        Interruption::DeleteAnswerLost,
        Interruption::DiesBetweenTheSteps,
        Interruption::DiesAfterTheDelete,
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("swd.db");
        let engine = Engine::holding(Some(Status::Running));
        let mut kernel = open(&path, &engine, 1);
        let op = submit(&mut kernel, true);
        let (runs, lookups) = match interruption {
            Interruption::StopAnswerLost | Interruption::DeleteAnswerLost => {
                let mut truth = engine.truth();
                truth.lose_stop = interruption == Interruption::StopAnswerLost;
                truth.lose_delete = interruption == Interruption::DeleteAnswerLost;
                drop(truth);
                drive(&mut kernel)
            }
            Interruption::DiesBetweenTheSteps | Interruption::DiesAfterTheDelete => {
                // Step until the delete's effect has begun, do part of its work on the
                // engine, and die with no receipt.
                'died: for _ in 0..200 {
                    let step = kernel.step(now()).expect("a step");
                    for request in step.effects {
                        if request.capability.as_str() == DELETE && request.kind == RequestKind::Run
                        {
                            let (stopped, _) = engine.stop().expect("stopped");
                            if interruption == Interruption::DiesAfterTheDelete {
                                engine.remove(&stopped.id).expect("deleted");
                            }
                            break 'died;
                        }
                        kernel.effect_done(run(request), now()).expect("recorded");
                    }
                }
                drop(kernel);
                kernel = open(&path, &engine, 2);
                drive(&mut kernel)
            }
        };
        assert_eq!(
            state(&kernel, op),
            "succeeded",
            "{interruption:?}: {:?}",
            reason_of(&kernel, op)
        );
        let truth = engine.truth();
        assert!(
            truth.containers.is_empty(),
            "{interruption:?}: the machine is gone"
        );
        assert_eq!(
            (truth.stops, truth.deletes),
            (1, 1),
            "{interruption:?}: one stop and one delete"
        );
        // Each interruption is looked up once. The lookup reads the instance's listing: a
        // machine still listed reads absent, so the effect runs again from the machine's
        // state, which is stopped, and deletes it. A machine gone reads completed.
        assert_eq!(lookups, 1, "{interruption:?}: looked up once");
        let ran_again = match interruption {
            Interruption::StopAnswerLost | Interruption::DiesBetweenTheSteps => 1,
            Interruption::DeleteAnswerLost | Interruption::DiesAfterTheDelete => 0,
        };
        let first = match interruption {
            // The first run happened in the kernel this test drove.
            Interruption::StopAnswerLost | Interruption::DeleteAnswerLost => 1,
            // The first run's request was dropped with the dead process.
            Interruption::DiesBetweenTheSteps | Interruption::DiesAfterTheDelete => 0,
        };
        assert_eq!(
            runs,
            first + ran_again,
            "{interruption:?}: the effect ran again only while the machine was listed"
        );
    }
}

#[test]
fn a_forced_delete_takes_a_broken_machine_without_a_stop_and_refuses_one_already_gone() {
    // A broken machine: the allocator deletes it, and nothing is stopped.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Dead));
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(
        state(&kernel, op),
        "succeeded",
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert_eq!((truth.stops, truth.deletes), (0, 1));
    drop(truth);

    // A machine already gone: refused before any effect, naming its absence.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(None);
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(state(&kernel, op), "failed");
    assert!(
        reason_of(&kernel, op).is_some_and(|r| r.contains("SW_PROVIDER_TARGET_ABSENT")),
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert_eq!((truth.stops, truth.deletes), (0, 0));
    drop(truth);

    // A running machine without force: refused before any effect, naming its state.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Running));
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, false);
    drive(&mut kernel);
    assert_eq!(state(&kernel, op), "failed");
    assert!(
        reason_of(&kernel, op).is_some_and(|r| r.contains("is running")),
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert_eq!((truth.stops, truth.deletes), (0, 0));
    assert_eq!(
        truth.containers.get(MACHINE).map(|(s, _)| *s),
        Some(Status::Running)
    );
}

#[test]
fn a_forced_delete_escalates_to_force_stop_when_graceful_stop_fails_or_stays_running() {
    // Graceful stop times out on a force-stop-capable provider: escalate once and delete.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Running));
    {
        let mut t = engine.truth();
        t.supports_force_stop = true;
        t.graceful_stop_fails = true;
    }
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(
        state(&kernel, op),
        "succeeded",
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert!(truth.containers.is_empty());
    assert_eq!(
        (
            truth.graceful_stop_attempts,
            truth.force_stops,
            truth.deletes
        ),
        (1, 1, 1)
    );
    drop(truth);

    // Graceful stop returns running on a force-stop-capable provider: escalate once and delete.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Running));
    {
        let mut t = engine.truth();
        t.supports_force_stop = true;
        t.graceful_stop_stays_running = true;
    }
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(
        state(&kernel, op),
        "succeeded",
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert!(truth.containers.is_empty());
    assert_eq!(
        (
            truth.graceful_stop_attempts,
            truth.force_stops,
            truth.deletes
        ),
        (1, 1, 1)
    );
    drop(truth);

    // Even force-stop leaves it running: refuse cleanly without telling the caller to pass force.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Running));
    {
        let mut t = engine.truth();
        t.supports_force_stop = true;
        t.graceful_stop_fails = true;
        t.force_stop_stays_running = true;
    }
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(state(&kernel, op), "failed");
    let msg = reason_of(&kernel, op).expect("failure reason");
    assert!(msg.contains("even with --force"), "{msg}");
    assert!(!msg.contains("delete it with force"), "{msg}");
    let truth = engine.truth();
    assert_eq!(
        (
            truth.graceful_stop_attempts,
            truth.force_stops,
            truth.deletes
        ),
        (1, 1, 0)
    );
    assert_eq!(
        truth.containers.get(MACHINE).map(|(s, _)| *s),
        Some(Status::Running)
    );
    drop(truth);

    // Provider without force-stop support: do NOT send a second duplicate stop, and preserve refusal detail.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Running));
    {
        let mut t = engine.truth();
        t.supports_force_stop = false;
        t.graceful_stop_fails = true;
        t.graceful_stop_constraint = Some("stop: snapshot timeout".into());
    }
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(state(&kernel, op), "failed");
    let msg = reason_of(&kernel, op).expect("failure reason");
    assert!(msg.contains("even with --force"), "{msg}");
    assert!(!msg.contains("delete it with force"), "{msg}");
    let truth = engine.truth();
    assert_eq!(
        (
            truth.graceful_stop_attempts,
            truth.force_stops,
            truth.deletes
        ),
        (1, 0, 0)
    );
    assert_eq!(
        truth.containers.get(MACHINE).map(|(s, _)| *s),
        Some(Status::Running)
    );
}

#[test]
fn a_forced_delete_force_stops_a_stuck_archiving_machine_directly_or_after_graceful_stop() {
    // Graceful stop leaves the machine archiving on a force-stop-capable provider: escalate to force-stop and delete.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Running));
    {
        let mut t = engine.truth();
        t.supports_force_stop = true;
        t.graceful_stop_leaves_archiving = true;
    }
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(
        state(&kernel, op),
        "succeeded",
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert!(truth.containers.is_empty());
    assert_eq!(
        (
            truth.graceful_stop_attempts,
            truth.force_stops,
            truth.deletes
        ),
        (1, 1, 1)
    );
    drop(truth);

    // Already stuck in archiving when forced delete begins: skip graceful stop, force-stop directly, and delete.
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::holding(Some(Status::Archiving));
    engine.truth().supports_force_stop = true;
    let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
    let op = submit(&mut kernel, true);
    drive(&mut kernel);
    assert_eq!(
        state(&kernel, op),
        "succeeded",
        "{:?}",
        reason_of(&kernel, op)
    );
    let truth = engine.truth();
    assert!(truth.containers.is_empty());
    assert_eq!(
        (
            truth.graceful_stop_attempts,
            truth.force_stops,
            truth.deletes
        ),
        (0, 1, 1)
    );
    drop(truth);

    // Already archiving without force-stop support (or without --force): refused before any effect.
    for (supports_force, force_flag) in [(false, true), (true, false)] {
        let dir = tempfile::tempdir().expect("a directory");
        let engine = Engine::holding(Some(Status::Archiving));
        engine.truth().supports_force_stop = supports_force;
        let mut kernel = open(&dir.path().join("swd.db"), &engine, 1);
        let op = submit(&mut kernel, force_flag);
        drive(&mut kernel);
        assert_eq!(state(&kernel, op), "failed");
        assert!(
            reason_of(&kernel, op).is_some_and(|r| r.contains("SW_PROVIDER_ACTION_UNSUPPORTED")),
            "{:?}",
            reason_of(&kernel, op)
        );
        let truth = engine.truth();
        assert_eq!(
            (
                truth.graceful_stop_attempts,
                truth.force_stops,
                truth.deletes
            ),
            (0, 0, 0)
        );
    }
}
