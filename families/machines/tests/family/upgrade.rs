//! A create in flight across the upgrade to K1 phase 3 (upgrade.md; provider-kinds.md, phase
//! 3). The build before the phase ran a create's machine stage as one effect that made the
//! machine and started it. This build composes a create on an instance's verbs as the machine
//! stage, an allocation that leaves the machine stopped, then a `machine.start.v1` child, and
//! bumps the machine stage's semantic revision for it.
//!
//! The store is written by the earlier build: the family over an instance that brings the
//! one-stage program, with the machine stage at semantic revision 0, which pins the revision
//! the earlier build pinned. The process dies with the stage's effect begun and no receipt:
//! after the effect ran to its end, after it made the machine and before it started it, and
//! before the provider received anything. A fourth case dies after the stage's receipt and
//! before the create composed. This build then opens the same store over the same machines,
//! now reached through their verbs.
//!
//! Each create finishes once: one machine made, one start, never run twice and never lost.
//! Without the history of the earlier revision, this build refuses the store by name.
//! Rule 5 keeps provider crates out of this crate, so the instance is an in-test one.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, AttemptKey,
    Constraints, CoverageScope, Factory, Instance, InstanceId, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LifecycleAction, LookupContext, MachineState, OperationContext,
    PageCoverage, Platform, ProviderError, ProviderKind, Resource, ResourceGeneration, ResourceId,
    TransitionReceipt, TransitionRequest, reason,
};
use sw_core::Composer;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{Program, Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityName, CoverageStatus, Disposition, EffectFuture, EffectRequest, FoldSpec, HistoryOf,
    Intent, IntentKey, InterruptedHistory, Interruption, Kernel, KernelConfig, Observation,
    OperationId, Principal, Registry, RegistryBuilder, RequestKind, RngIds, SchemaDoc, Submitted,
    ViewDecl,
};
use sw_kernel::{DeriveLease, LeaseOn, ResourceAt, ResourceKind};

const MACHINE: &str = "int-1";
const STAGE: &str = "machine.stage.machine.v1";

/// One container on the engine both builds reach: its state, its Generation and the attempt
/// that made it, as a kind labels it.
#[derive(Debug, Clone)]
struct Container {
    running: bool,
    generation: u64,
    made_by: AttemptKey,
}

/// The engine's truth, which the verdict reads.
#[derive(Debug, Default)]
struct Truth {
    containers: BTreeMap<String, Container>,
    creates: usize,
    starts: usize,
    /// Allocations this build's verbs performed or answered again.
    allocations: usize,
}

#[derive(Clone, Default)]
struct Engine(Arc<Mutex<Truth>>);

impl Engine {
    fn truth(&self) -> std::sync::MutexGuard<'_, Truth> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn resource(name: &str, c: &Container) -> Resource {
        Resource {
            id: ResourceId(format!("res_test_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(c.generation),
            state: if c.running {
                MachineState::Running
            } else {
                MachineState::Stopped
            },
            platform: Platform::default(),
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    /// Makes the container `name` under `key`, stopped, or answers the one `key` made.
    fn create(&self, name: &str, key: &AttemptKey) -> Result<(Resource, bool), ProviderError> {
        let mut truth = self.truth();
        if let Some(c) = truth.containers.get(name) {
            if &c.made_by == key {
                return Ok((Self::resource(name, c), true));
            }
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_RESOURCE_EXISTS,
                Action::CREATE,
                "the name is held",
            ));
        }
        truth.creates += 1;
        let c = Container {
            running: false,
            generation: 1,
            made_by: key.clone(),
        };
        let resource = Self::resource(name, &c);
        truth.containers.insert(name.to_owned(), c);
        Ok((resource, false))
    }

    /// Starts or stops `name`; a container already there changes nothing.
    fn transition(&self, name: &str, start: bool) -> Result<(Resource, bool), ProviderError> {
        let mut truth = self.truth();
        let Some(c) = truth.containers.get_mut(name) else {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TARGET_ABSENT,
                Action::START,
                "no such container",
            ));
        };
        let changed = c.running != start;
        if changed {
            c.running = start;
            c.generation += 1;
        }
        let resource = Self::resource(name, c);
        if changed && start {
            truth.starts += 1;
        }
        Ok((resource, changed))
    }

    fn made_by(&self, name: &str, key: &AttemptKey) -> Option<Resource> {
        self.truth()
            .containers
            .get(name)
            .filter(|c| &c.made_by == key)
            .map(|c| Self::resource(name, c))
    }
}

fn observation() -> Observation {
    Observation {
        provider: "local".into(),
        native: json!({}),
    }
}

fn local() -> InstanceId {
    InstanceId::new("local").expect("an ID")
}

impl Inventory for Engine {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let page = InventoryPage {
            resources: self
                .truth()
                .containers
                .iter()
                .map(|(name, c)| Self::resource(name, c))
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
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let start = request.action == LifecycleAction::Start;
        let answer = self
            .transition(&request.resource, start)
            .map(|(resource, changed)| TransitionReceipt {
                action: request.action,
                resource,
                changed,
                repeated: false,
                native: json!({}),
            });
        Box::pin(async move { answer })
    }

    /// A start and a stop converge, so the lookup is the container's state.
    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let wanted = request.action == LifecycleAction::Start;
        let found = self
            .truth()
            .containers
            .get(&request.resource)
            .map(|c| (c.running == wanted, Self::resource(&request.resource, c)));
        let answer = match found {
            Some((true, resource)) => Disposition::Completed {
                outcome: TransitionReceipt {
                    action: request.action,
                    resource,
                    changed: true,
                    repeated: true,
                    native: json!({}),
                }
                .receipt(&local()),
                observation: observation(),
            },
            Some((false, _)) => Disposition::absent(observation(), "the container's state"),
            None => Disposition::Unknown {
                observation: observation(),
            },
        };
        Box::pin(async move { Ok(answer) })
    }
}

/// This build's verbs: an allocation leaves the machine stopped, labelled with its attempt.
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
        self.truth().allocations += 1;
        let answer = match plan.request {
            AllocationRequest::Create { name, .. } => self
                .create(&name.unwrap_or_default(), &op.key)
                .map(|(resource, repeated)| AllocationReceipt {
                    action: Action::CREATE,
                    resource,
                    repeated,
                    native: json!({}),
                }),
            AllocationRequest::Delete { .. } => Err(ProviderError::refused(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::DELETE,
                "the upgrade test deletes nothing",
            )),
        };
        Box::pin(async move { answer })
    }

    /// Completed when a container carries the attempt's key under the request's name, as the
    /// Docker kind's lookup reads its label, whether the container runs or not.
    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let answer = match request {
            AllocationRequest::Create { name, .. } => {
                match self.made_by(name.as_deref().unwrap_or_default(), &at.key) {
                    Some(resource) => Disposition::Completed {
                        outcome: AllocationReceipt {
                            action: Action::CREATE,
                            resource,
                            repeated: true,
                            native: json!({}),
                        }
                        .receipt(&local()),
                        observation: observation(),
                    },
                    None => Disposition::absent(observation(), "no container under the attempt"),
                }
            }
            AllocationRequest::Delete { .. } => Disposition::Unknown {
                observation: observation(),
            },
        };
        Box::pin(async move { Ok(answer) })
    }
}

/// The earlier build's machine stage: one effect that makes the machine under the attempt
/// and starts it.
struct OneStage(Engine);

impl Provisioner for OneStage {
    fn plan(&self, _: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        Ok(vec![Stage::Machine])
    }

    fn run_stage<'a>(
        &'a self,
        op: &'a OperationContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        let answer = self
            .0
            .create(&request.machine, &op.key)
            .and_then(|_| self.0.transition(&request.machine, true))
            .map(|_| StageReport {
                stage,
                ran: true,
                result: Map::new(),
            });
        Box::pin(async move { answer })
    }

    fn lookup_stage<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        let answer = match self.0.made_by(&request.machine, &at.key) {
            Some(r) if r.state == MachineState::Running => StageLookup::InPlace {
                report: StageReport {
                    stage,
                    ran: true,
                    result: Map::new(),
                },
            },
            _ => StageLookup::Absent {
                read: "no running container under the attempt".into(),
            },
        };
        Box::pin(async move { Ok(answer) })
    }

    fn delete<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a str,
        _: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::refused(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::DELETE,
                "unused",
            ))
        })
    }

    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        let absent = !self.0.truth().containers.contains_key(machine);
        Box::pin(async move { Ok(absent) })
    }
}

fn factory() -> Factory {
    Factory {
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
    }
}

/// The instance as the earlier build composed it, with its own one-stage program, which the
/// composition root now gives the family beside the instance.
fn earlier_instance(engine: &Engine) -> (Instance, Option<Program>) {
    let mut instance = Instance::new(local(), &factory());
    instance.inventory = Some(Arc::new(engine.clone()));
    instance.lifecycle = Some(Arc::new(engine.clone()));
    let program = Program {
        provisioner: Arc::new(OneStage(engine.clone())),
        ready: None,
    };
    (instance, Some(program))
}

/// The instance as this build composes it: its verbs, and no program.
fn this_instance(engine: &Engine) -> (Instance, Option<Program>) {
    let mut instance = Instance::new(local(), &factory());
    instance.inventory = Some(Arc::new(engine.clone()));
    instance.lifecycle = Some(Arc::new(engine.clone()));
    instance.allocator = Some(Arc::new(engine.clone()));
    (instance, None)
}

fn composed((instance, program): (Instance, Option<Program>)) -> (Registry, Vec<ViewDecl>) {
    let programs = program
        .map(|p| (instance.id.clone(), p))
        .into_iter()
        .collect();
    let mut composer = Composer::new();
    composer.instance(instance);
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs,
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
    (composition.registry, composition.views)
}

/// The one-stage program can be installed with either spelling. Pin the
/// historical lease and policy keys independently of today's resolver.
#[derive(Clone, Copy, Debug)]
enum Keys {
    Kind,
    Instance,
}

impl Keys {
    fn resource(self) -> &'static str {
        match self {
            Self::Kind => "test/int-1",
            Self::Instance => "local/int-1",
        }
    }
}

/// Rebuild the registry with the requested key format and stage revision.
fn rebuilt(
    registry: &Registry,
    keys: Keys,
    change: impl Fn(&mut sw_kernel::CapabilityDecl),
) -> Registry {
    let mut builder = RegistryBuilder::new(1);
    if matches!(keys, Keys::Instance) {
        builder.machine_instance("local", "test");
    }
    // The kernel's own capabilities the builder registers itself.
    for decl in registry
        .decls()
        .filter(|d| !d.name.as_str().starts_with("kernel."))
    {
        let mut decl = (**decl).clone();
        if matches!(keys, Keys::Kind) && matches!(decl.name.as_str(), "machine.create.v1" | STAGE) {
            let kind_key = DeriveLease(Arc::new(|args, _| {
                let name = args.get("machine")?.as_str()?.rsplit('/').next()?;
                Some(format!("test/{name}"))
            }));
            let [lease] = decl.leases.as_mut_slice() else {
                panic!("expected one machine lease");
            };
            lease.on = LeaseOn::Derived(kind_key.clone());
            decl.resource = Some(ResourceAt::Derived(kind_key));
        }
        if decl.name.as_str() == STAGE {
            change(&mut decl);
        }
        builder.register(decl).expect("registered");
    }
    builder.build().expect("the registry")
}

/// The earlier build: the machine stage at semantic revision 0 with its own histories, over
/// the one-stage program.
fn earlier_build(engine: &Engine, keys: Keys) -> (Registry, Vec<ViewDecl>) {
    let (registry, views) = composed(earlier_instance(engine));
    let registry = rebuilt(&registry, keys, |decl| {
        decl.recovery.semantic = 0;
        let arguments = json!({"operation": "create", "machine": "int-0002"});
        decl.recovery.histories = vec![
            InterruptedHistory::own(0, arguments.clone(), sw_kernel::DispositionKind::Absent),
            InterruptedHistory::effect_ran(HistoryOf::Own { semantic: 0 }, arguments),
        ];
    });
    (registry, views)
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

fn open(path: &std::path::Path, build: (Registry, Vec<ViewDecl>), seed: u64) -> Kernel {
    let (registry, views) = build;
    let config = KernelConfig {
        views,
        ..KernelConfig::default()
    };
    Kernel::open(
        path,
        registry,
        policy(),
        config,
        Box::new(RngIds::seeded(seed)),
        now(),
    )
    .expect("the kernel opens")
    .0
}

/// Runs `request` to its answer.
fn run(request: EffectRequest) -> sw_kernel::EffectDone {
    let mut future = pin!(request.start());
    let mut context = Context::from_waker(Waker::noop());
    let Poll::Ready(done) = future.as_mut().poll(&mut context) else {
        panic!("the in-test instance answers at once");
    };
    done
}

/// Answers every effect until the kernel is idle.
fn drive(kernel: &mut Kernel) {
    for _ in 0..200 {
        let step = kernel.step(now()).expect("a step");
        if step.effects.is_empty() && step.published.is_empty() {
            return;
        }
        for request in step.effects {
            kernel.effect_done(run(request), now()).expect("recorded");
        }
    }
    panic!("the kernel never went idle");
}

/// Where the earlier build's process died.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Died {
    /// The machine stage's effect ran to its end: the machine made and started.
    EffectRan,
    /// The effect made the machine and died before starting it.
    MadeNotStarted,
    /// The effect began and the provider received nothing.
    NothingDone,
    /// The machine stage's receipt was recorded, and the create had not composed.
    StageSettled,
}

/// The earlier build accepts a create and dies where `died` says. Answers the create and its
/// machine stage.
fn interrupted(
    path: &std::path::Path,
    engine: &Engine,
    keys: Keys,
    died: Died,
) -> (OperationId, OperationId) {
    let mut kernel = open(path, earlier_build(engine, keys), 1);
    let intent = Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new("create-int-1").expect("a key"),
        capability: CapabilityName::new("machine.create.v1").expect("a name"),
        arguments: json!({"machine": MACHINE, "instance": "local"}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    };
    let Submitted::Accepted { operation, .. } = kernel.submit(intent, now()).expect("submitted")
    else {
        panic!("not accepted");
    };
    for _ in 0..200 {
        let step = kernel.step(now()).expect("a step");
        for request in step.effects {
            let stage = request.capability.as_str() == STAGE && request.kind == RequestKind::Run;
            if !stage {
                kernel.effect_done(run(request), now()).expect("recorded");
                continue;
            }
            let child = request.attempt.operation;
            match died {
                Died::EffectRan => drop(run(request)),
                Died::MadeNotStarted => {
                    engine
                        .create(MACHINE, &AttemptKey::of(&request.attempt))
                        .expect("made");
                }
                Died::NothingDone => {}
                Died::StageSettled => {
                    kernel.effect_done(run(request), now()).expect("recorded");
                    // The next step would dispatch nothing more and compose: the process
                    // dies before it.
                }
            }
            assert!(
                kernel
                    .operation(child)
                    .and_then(|r| r.pinned.recovery)
                    .is_some(),
                "the machine stage pinned its recovery revision"
            );
            assert_eq!(
                kernel
                    .leases()
                    .holder(ResourceKind::Workflow, keys.resource())
                    .expect("original workflow lease")
                    .holder,
                operation
            );
            assert!(
                kernel
                    .leases()
                    .holder(ResourceKind::Resource, keys.resource())
                    .is_some(),
                "original resource owner {keys:?} {died:?}"
            );
            return (operation, child);
        }
    }
    panic!("the machine stage never ran");
}

fn stage_of(kernel: &Kernel, create: OperationId) -> Vec<String> {
    kernel
        .operation(create)
        .expect("recorded")
        .children
        .iter()
        .map(|c| c.key.as_str().to_owned())
        .collect()
}

#[test]
fn a_create_interrupted_under_the_one_stage_shape_finishes_once_under_phase_three() {
    check_recovery(Keys::Instance);
}

#[test]
fn the_pre_instance_kind_key_resumes_every_create_interruption_once() {
    check_recovery(Keys::Kind);
}

fn check_recovery(keys: Keys) {
    for died in [
        Died::EffectRan,
        Died::MadeNotStarted,
        Died::NothingDone,
        Died::StageSettled,
    ] {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("swd.db");
        let engine = Engine::default();
        let (create, stage) = interrupted(&path, &engine, keys, died);

        let this = composed(this_instance(&engine));
        // Without the history of the earlier revision, this build refuses the store, naming
        // the interrupted stage and the revision it pinned. A stage that settled pins nothing
        // live, so only the create is in flight then.
        let unproven = rebuilt(&this.0, Keys::Instance, |decl| {
            decl.recovery
                .histories
                .retain(|h| !matches!(h.of, HistoryOf::Earlier(_)));
        });
        let check = sw_kernel::inspect::check_store(&path, &unproven);
        if died == Died::StageSettled {
            check.expect("a settled stage pins nothing this build must resume");
        } else {
            let Err(refused) = check else {
                panic!(
                    "{died:?}: a build with no history of the earlier revision opened the store"
                );
            };
            assert!(
                refused.to_string().contains(&stage.to_string()),
                "{died:?}: the refusal names the stage: {refused}"
            );
        }
        sw_kernel::inspect::check_store(&path, &this.0)
            .unwrap_or_else(|e| panic!("{died:?}: the history proves the earlier revision: {e}"));

        let mut kernel = open(&path, this, 2);
        assert_eq!(
            kernel
                .leases()
                .holder(ResourceKind::Workflow, Keys::Instance.resource())
                .map(|lease| lease.holder),
            Some(create),
            "a new create must see the in-flight workflow under the exact ID: {keys:?} {died:?}"
        );
        drive(&mut kernel);
        let state = kernel
            .operation(create)
            .expect("recorded")
            .state
            .as_str()
            .to_owned();
        assert_eq!(
            state,
            "succeeded",
            "{died:?}: {:?}",
            kernel.operation(create).expect("recorded").result
        );
        // The lookup of the first finds the machine running, so there is nothing to start.
        // The stage that settled under the earlier build names no row, so a start still runs.
        let children: &[&str] = match died {
            Died::EffectRan => &["machine"],
            _ => &["machine", "start"],
        };
        assert_eq!(stage_of(&kernel, create), children, "{died:?}");
        let truth = engine.truth();
        assert_eq!(truth.creates, 1, "{died:?}: one machine made");
        assert_eq!(truth.starts, 1, "{died:?}: one start");
        assert!(
            truth.containers.get(MACHINE).is_some_and(|c| c.running),
            "{died:?}: the machine runs"
        );
        let rerun = match died {
            // The provider received nothing: the lookup reads absent, and the stage runs again
            // under the same attempt as an allocation.
            Died::NothingDone => 1,
            // The machine is there under the attempt: the lookup reads it completed and the
            // stage never runs again.
            Died::EffectRan | Died::MadeNotStarted | Died::StageSettled => 0,
        };
        assert_eq!(
            truth.allocations, rerun,
            "{died:?}: allocations by this build"
        );
    }
}

/// The interruption a replay proves is the earlier revision's too: a history of each ending,
/// with the earlier build's arguments, replays through this build's hook.
#[test]
fn this_build_declares_the_earlier_revision_by_the_digest_its_creates_pinned() {
    let dir = tempfile::tempdir().expect("a directory");
    let engine = Engine::default();
    let (_, stage) = interrupted(
        &dir.path().join("swd.db"),
        &engine,
        Keys::Kind,
        Died::NothingDone,
    );
    let earlier = open(
        &dir.path().join("swd.db"),
        earlier_build(&engine, Keys::Kind),
        3,
    );
    let pinned = earlier
        .operation(stage)
        .and_then(|r| r.pinned.recovery)
        .expect("pinned");
    drop(earlier);
    let (registry, _) = composed(this_instance(&engine));
    let decl = registry
        .get(&CapabilityName::new(STAGE).expect("a name"))
        .expect("the machine stage");
    let declared: Vec<Interruption> = decl
        .recovery
        .histories
        .iter()
        .filter(|h| h.of == HistoryOf::Earlier(pinned))
        .map(|h| h.at)
        .collect();
    assert_eq!(
        declared,
        [
            Interruption::NothingDone {
                answers: sw_kernel::DispositionKind::Absent
            },
            Interruption::EffectRan
        ]
    );
}
