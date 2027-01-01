//! The checkpoint boundary against the machines family's real lifecycle composites (finding
//! F60): `machine.create.v1`, `machine.provision.v1` and `machine.refresh.v1` each take the
//! machine's sub-Lease only inside a stage. A stage settles in the call that records its
//! answer, and the next stage is dispatched at the next step. A checkpoint accepted between
//! the two would take the free sub-Lease and capture the machine half-built, so the boundary
//! refuses it, naming the composite. The kernel is stepped by hand here, so the checkpoint
//! lands in exactly that gap. Rule 5 keeps provider crates out of this crate, so the instance
//! is an in-test one.

use std::collections::BTreeMap;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use jiff::Timestamp;
use serde_json::{Map, json};
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, Captures, Constraints, Factory, Instance,
    InstanceId, LifecycleAction, MachineState, OperationContext, Platform, ProviderError,
    ProviderKind, Resource, ResourceGeneration, ResourceId, TransitionReceipt, TransitionRequest,
};
use sw_core::Composer;
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{Program, Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Disposition, EffectFuture, EffectRequest, FoldSpec, Intent, IntentKey, Kernel, KernelConfig,
    Observation, OperationId, Principal, RequestKind, RngIds, SchemaDoc, Submitted, reason,
};

/// The machine every case acts on, as the family names it once it qualifies a bare name: the
/// instance it lives on, never its kind.
const MACHINE: &str = "local/int-1";

/// The same machine named by its provider kind, which resolution still accepts.
const BY_KIND: &str = "test/int-1";

/// A stopped machine, two no-op stages, and captures of a stopped machine.
#[derive(Default)]
struct Provider {
    captures: Mutex<Vec<OperationId>>,
}

impl Provider {
    fn resource() -> Resource {
        Resource {
            id: ResourceId("res_test_int-1".into()),
            name: "int-1".into(),
            external_id: None,
            generation: ResourceGeneration(1),
            state: MachineState::Stopped,
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    fn captures(&self) -> usize {
        self.captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl sw_compute::Lifecycle for Provider {
    fn transition<'a>(
        &'a self,
        _: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let receipt = TransitionReceipt {
            action: request.action,
            resource: Self::resource(),
            changed: false,
            repeated: false,
            native: json!({}),
        };
        Box::pin(async move { Ok(receipt) })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: "local".into(),
            native: json!({}),
        };
        Box::pin(async move { Ok(Disposition::absent(observation, "never asked")) })
    }
}

impl Captures for Provider {
    fn plan(&self, _: &CaptureRequest) -> Result<(), ProviderError> {
        Ok(())
    }

    fn sealed(&self, capture: &serde_json::Value) -> Option<CaptureId> {
        capture
            .get("capture")
            .and_then(serde_json::Value::as_str)
            .map(|c| CaptureId(c.to_owned()))
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        _: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        self.captures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(op.attempt.operation);
        let receipt = CaptureReceipt {
            action: Action::CHECKPOINT,
            capture: CaptureId("capture-1".into()),
            resource: Self::resource(),
            repeated: false,
            native: json!({"capture": "capture-1"}),
        };
        Box::pin(async move { Ok(receipt) })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: "local".into(),
            native: json!({}),
        };
        Box::pin(async move { Ok(Disposition::absent(observation, "never asked")) })
    }

    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a serde_json::Value,
        _: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<sw_compute::ExportedCapture, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::new("checkpoint.export"),
                "exports nothing",
            ))
        })
    }

    fn import<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<sw_compute::ImportedCapture, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::new("checkpoint.import"),
                "imports nothing",
            ))
        })
    }
}

impl Provisioner for Provider {
    fn plan(&self, _: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        Ok(vec![Stage::Database, Stage::Build])
    }

    fn run_stage<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        Box::pin(async move {
            Ok(StageReport {
                stage,
                ran: true,
                result: Map::new(),
            })
        })
    }

    fn lookup_stage<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a LifecycleRequest,
        _: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        Box::pin(async {
            Ok(StageLookup::Absent {
                read: "nothing in place".into(),
            })
        })
    }

    fn delete<'a>(
        &'a self,
        _: &'a OperationContext,
        machine: &'a str,
        _: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        let deleted = Deleted {
            machine: machine.to_owned(),
            deleted: true,
            credentials_removed: false,
            observed: false,
        };
        Box::pin(async move { Ok(deleted) })
    }

    fn absent<'a>(&'a self, _: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        Box::pin(async { Ok(false) })
    }
}

fn instance(provider: &Arc<Provider>) -> Instance {
    let factory = Factory {
        kind: ProviderKind::new("test").expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: std::collections::BTreeSet::new(),
        class: sw_kernel::ProviderClass::EvidenceOnly,
        constraints: Constraints {
            architectures: vec!["amd64".into()],
            isolation: sw_compute::Isolation::Vm,
            persistence: sw_compute::Persistence::Persistent,
            max_memory_mib: None,
            allocation: sw_compute::Allocation::Enroll,
            hosts: Vec::new(),
            channel: false,
        },
        build: Arc::new(|_, _, _| unreachable!("built by hand")),
    };
    let mut instance = Instance::new(InstanceId::new("local").expect("an ID"), &factory);
    instance.lifecycle = Some(provider.clone());
    instance.captures = Some(provider.clone());
    instance
}

/// The provider's lifecycle program, which the composition root gives the family for the
/// instance.
fn programs(provider: &Arc<Provider>) -> BTreeMap<InstanceId, Program> {
    let program = Program {
        provisioner: provider.clone(),
        ready: None,
    };
    [(InstanceId::new("local").expect("an ID"), program)].into()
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

fn intent(key: &str, capability: &str, machine: &str) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
        arguments: json!({"machine": machine, "instance": "local"}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

/// A kernel over the family's real registry, stepped by hand.
struct Rig {
    _dir: tempfile::TempDir,
    kernel: Kernel,
    now: Timestamp,
}

impl Rig {
    fn new(provider: &Arc<Provider>) -> Rig {
        let dir = tempfile::tempdir().expect("a directory");
        let mut composer = Composer::new();
        composer.instance(instance(provider));
        register(
            &mut composer,
            &Settings {
                host: "gate".into(),
                idle_timeout: None,
                managed_guests: Default::default(),
                idle_probe: Default::default(),
                programs: programs(provider),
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
        let now: Timestamp = "2026-11-10T09:00:00Z".parse().expect("an instant");
        let config = KernelConfig {
            views: composition.views.clone(),
            ..KernelConfig::default()
        };
        let (kernel, _) = Kernel::open(
            &dir.path().join("swd.db"),
            composition.registry,
            policy(),
            config,
            Box::new(RngIds::seeded(9)),
            now,
        )
        .expect("the kernel opens");
        Rig {
            _dir: dir,
            kernel,
            now,
        }
    }

    fn submit(&mut self, intent: Intent) -> OperationId {
        match self.kernel.submit(intent, self.now).expect("submitted") {
            Submitted::Accepted { operation, .. } => operation,
            other => panic!("not accepted: {other:?}"),
        }
    }

    /// Runs `request` to its answer and records it.
    fn answer(&mut self, request: EffectRequest) {
        let mut future = pin!(request.start());
        let mut context = Context::from_waker(Waker::noop());
        let Poll::Ready(done) = future.as_mut().poll(&mut context) else {
            panic!("the in-test instance answers at once");
        };
        self.kernel.effect_done(done, self.now).expect("recorded");
    }

    /// Steps until the first stage of `composite` has been answered and recorded, and stops
    /// before the step that would dispatch the next one.
    fn run_until_the_first_stage_is_answered(&mut self, composite: OperationId) {
        for _ in 0..50 {
            let step = self.kernel.step(self.now).expect("a step");
            for request in step.effects {
                let stage = self
                    .kernel
                    .operation(request.attempt.operation)
                    .is_some_and(|r| r.parent == Some(composite));
                let run = request.kind == RequestKind::Run;
                self.answer(request);
                if stage && run {
                    return;
                }
            }
        }
        panic!("the composite's first stage never ran");
    }

    fn drive(&mut self) {
        for _ in 0..200 {
            let step = self.kernel.step(self.now).expect("a step");
            if step.effects.is_empty() && step.published.is_empty() {
                return;
            }
            for request in step.effects {
                self.answer(request);
            }
        }
        panic!("the kernel never went idle");
    }

    fn state(&self, op: OperationId) -> String {
        self.kernel
            .operation(op)
            .expect("recorded")
            .state
            .as_str()
            .to_owned()
    }
}

/// For each composite, and for the machine named both as the family qualifies it and bare:
/// a checkpoint accepted between the composite's first and second stage is refused with
/// `SW_CHECKPOINT_COMPOSITE`, naming the composite, and captures nothing; once the
/// composite settles, a checkpoint seals.
#[test]
fn a_checkpoint_between_a_real_lifecycles_stages_is_refused_naming_it() {
    for capability in [
        "machine.create.v1",
        "machine.provision.v1",
        "machine.refresh.v1",
    ] {
        for named in [MACHINE, BY_KIND, "int-1"] {
            let provider = Arc::new(Provider::default());
            let mut rig = Rig::new(&provider);
            let composite = rig.submit(intent("lifecycle-1", capability, named));
            rig.run_until_the_first_stage_is_answered(composite);
            let checkpoint = rig.submit(intent("checkpoint-1", "machine.checkpoint.v1", named));
            rig.drive();
            let refused = rig.kernel.operation(checkpoint).expect("recorded").clone();
            let error = refused
                .result
                .as_ref()
                .and_then(|r| r.error.clone())
                .unwrap_or_else(|| {
                    panic!(
                        "{capability} on {named}: the checkpoint was not refused but {}",
                        refused.state.as_str()
                    )
                });
            assert_eq!(
                error.reason,
                reason::SW_CHECKPOINT_COMPOSITE,
                "{capability} on {named}: {}",
                error.message
            );
            assert!(
                error.message.contains(&composite.to_string()),
                "{capability} on {named}: the refusal names the composite: {}",
                error.message
            );
            assert_eq!(provider.captures(), 0, "{capability} on {named}: captured");
            assert_eq!(
                rig.state(composite),
                "succeeded",
                "{capability} on {named}: the lifecycle finished"
            );
            let sealed = rig.submit(intent("checkpoint-2", "machine.checkpoint.v1", named));
            rig.drive();
            assert_eq!(rig.state(sealed), "succeeded", "{capability} on {named}");
            assert_eq!(
                rig.kernel.checkpoint(MACHINE).map(|s| s.checkpoint),
                Some(sealed),
                "{capability} on {named}: the second checkpoint sealed"
            );
        }
    }
}
