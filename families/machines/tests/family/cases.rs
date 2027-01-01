//! The machines family through core's real driver loop over an in-test provider instance
//! (rule 5 keeps every provider crate out of this one): the daemon's start read lists the
//! instance's machines in the `machines` View, a live machine it never wrote is unaccounted
//! work, a wake and a sleep update their rows and the resource Generation fold, and a write
//! that read an older Generation is refused before anything runs.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, AttemptKey, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Constraints, CoverageScope, Factory, Instance,
    InstanceId, Inventory, InventoryPage, InventoryQuery, Lifecycle, LifecycleAction, MachineState,
    ManualClock, OperationContext, PageCoverage, Platform, ProviderError, ProviderKind, Resource,
    ResourceGeneration, ResourceId, Standing, TransitionReceipt, TransitionRequest, Verb,
};
use sw_core::{Composer, Daemon, DriverConfig, Open, Started, driver};
use sw_family_machines::stages::{
    Deleted, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{Program, Settings, register};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    Budget, Code, CoverageStatus, Disposition, EffectFuture, FoldSpec, Intent, IntentKey,
    KernelConfig, Observation, OperationId, OperationState, Principal, RngIds, SchemaDoc,
    Submitted, Terminal, ViewRequest,
};

/// What the in-memory instance holds: each machine's state and Generation by name, and each
/// performed transition by the attempt that asked for it.
#[derive(Default)]
struct Held {
    machines: BTreeMap<String, (String, u64)>,
    attempts: BTreeMap<OperationId, TransitionReceipt>,
    captures: BTreeMap<OperationId, CaptureReceipt>,
    /// The attempt each allocated machine was made under, as a kind labels it.
    made: BTreeMap<String, AttemptKey>,
    /// An allocation answers with a running machine, as a cloud's does.
    allocates_running: bool,
    /// Each guest's identity as the identity command leaves it, by machine.
    guests: BTreeMap<String, Guest>,
}

/// A guest's identity: the marker in `/etc/forge-identity`, and how many times its machine ID
/// and SSH host keys were made new.
#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
struct Guest {
    marker: String,
    identified: u32,
}

/// A provider instance in memory.
#[derive(Default)]
struct Machines {
    state: Mutex<Held>,
}

impl Machines {
    fn new(machines: &[(&str, &str)]) -> Arc<Self> {
        let machines = machines
            .iter()
            .map(|(name, state)| ((*name).to_owned(), ((*state).to_owned(), 1)))
            .collect();
        Arc::new(Self {
            state: Mutex::new(Held {
                machines,
                ..Held::default()
            }),
        })
    }

    fn resource(name: &str, state: &str, generation: u64) -> Resource {
        Resource {
            id: ResourceId(format!("res_test_{name}")),
            name: name.to_owned(),
            external_id: None,
            generation: ResourceGeneration(generation),
            state: MachineState::from_word(state),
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
}

impl Inventory for Machines {
    fn observe(&self, _: InventoryQuery) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let page = InventoryPage {
            resources: held
                .machines
                .iter()
                .map(|(name, (state, generation))| Self::resource(name, state, *generation))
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

impl Lifecycle for Machines {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let to = match request.action {
            LifecycleAction::Start => "running",
            LifecycleAction::Stop => "stopped",
        };
        let answer = match held.machines.get_mut(&request.resource) {
            None => Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                request.action.action(),
                "no such machine",
            )),
            Some((state, generation)) => {
                let changed = state != to;
                if changed {
                    *state = to.to_owned();
                    *generation += 1;
                }
                Ok(TransitionReceipt {
                    action: request.action,
                    resource: Self::resource(&request.resource, state, *generation),
                    changed,
                    repeated: false,
                    native: json!({}),
                })
            }
        };
        if let Ok(receipt) = &answer {
            held.attempts.insert(op.attempt.operation, receipt.clone());
        }
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a sw_compute::LookupContext,
        _: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let observation = Observation {
            provider: "local".into(),
            native: json!({}),
        };
        let answer = match held.attempts.get(&at.attempt.operation) {
            Some(receipt) => Disposition::Completed {
                outcome: receipt.receipt(&InstanceId::new("local").expect("an ID")),
                observation,
            },
            None => Disposition::absent(observation, "the attempts held now"),
        };
        Box::pin(async move { Ok(answer) })
    }
}

/// Allocates and deletes in memory, as a kind on the K1 contract does: a create leaves the
/// machine stopped under its attempt's key, and a delete takes a stopped or broken machine.
impl Allocator for Machines {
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
        let mut held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = match plan.request {
            AllocationRequest::Create { name, .. } => {
                let name = name.unwrap_or_default();
                let repeated = held.made.get(&name) == Some(&op.key);
                match held.machines.get(&name) {
                    Some(_) if !repeated => Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_RESOURCE_EXISTS,
                        Action::CREATE,
                        "the name is held",
                    )),
                    _ => {
                        let state = if held.allocates_running {
                            "running"
                        } else {
                            "stopped"
                        };
                        let (state, generation) = held
                            .machines
                            .entry(name.clone())
                            .or_insert_with(|| (state.into(), 1))
                            .clone();
                        held.made.insert(name.clone(), op.key.clone());
                        Ok(AllocationReceipt {
                            action: Action::CREATE,
                            resource: Self::resource(&name, &state, generation),
                            repeated,
                            native: json!({}),
                        })
                    }
                }
            }
            AllocationRequest::Delete { id, generation } => {
                let found = held
                    .machines
                    .iter()
                    .map(|(name, (state, g))| Self::resource(name, state, *g))
                    .find(|r| r.id == id);
                match found {
                    None => Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                        Action::DELETE,
                        "no such machine",
                    )),
                    Some(r) if r.generation != generation => Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_TARGET_CHANGED,
                        Action::DELETE,
                        "another Generation",
                    )),
                    Some(r) => {
                        match Verb::Delete.admit(&r.name, &Standing::Listed(r.state.clone())) {
                            Err(refused) => Err(refused.into()),
                            Ok(()) => {
                                held.machines.remove(&r.name);
                                held.made.remove(&r.name);
                                Ok(AllocationReceipt {
                                    action: Action::DELETE,
                                    resource: r,
                                    repeated: false,
                                    native: json!({}),
                                })
                            }
                        }
                    }
                }
            }
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a sw_compute::LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let observation = Observation {
            provider: "local".into(),
            native: json!({}),
        };
        let answer = match request {
            AllocationRequest::Create { name, .. } => {
                let name = name.clone().unwrap_or_default();
                match (held.made.get(&name), held.machines.get(&name)) {
                    (Some(key), Some((state, generation))) if *key == at.key => {
                        Disposition::Completed {
                            outcome: AllocationReceipt {
                                action: Action::CREATE,
                                resource: Self::resource(&name, state, *generation),
                                repeated: true,
                                native: json!({}),
                            }
                            .receipt(&InstanceId::new("local").expect("an ID")),
                            observation,
                        }
                    }
                    _ => Disposition::absent(observation, "the machines made under each attempt"),
                }
            }
            AllocationRequest::Delete { id, .. } => {
                if held
                    .machines
                    .keys()
                    .any(|name| ResourceId(format!("res_test_{name}")) == *id)
                {
                    Disposition::absent(observation, "the machine is still listed")
                } else {
                    Disposition::Unknown { observation }
                }
            }
        };
        Box::pin(async move { Ok(answer) })
    }
}

/// Runs the fork's identity command in a running machine as its guest script does: when the
/// marker differs from the key the command compares it with, the guest's machine ID and host
/// keys are made new and the marker set to the key. It answers a machine ID of the machine's
/// name and how many times it was made new, as a guest's new one would differ for each copy.
impl sw_compute::Executor for Machines {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        request: sw_compute::RunRequest,
    ) -> EffectFuture<'a, Result<sw_compute::RunReply, ProviderError>> {
        let mut held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let running = held
            .machines
            .get(&request.machine)
            .map(|(state, _)| state.clone());
        let reply = match running {
            Some(state) if state == "running" => {
                let script = request.argv.join(" ");
                let key = script
                    .split("!= \"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    .unwrap_or_default()
                    .to_owned();
                let guest = held.guests.entry(request.machine.clone()).or_default();
                let made_new = guest.marker != key;
                if made_new {
                    guest.identified += 1;
                    guest.marker = key;
                }
                let keys = if made_new { "host-keys new\n" } else { "" };
                sw_compute::RunReply::Ran(sw_compute::ExecSession::from(sw_compute::RunOutput {
                    status: 0,
                    stdout: format!(
                        "{keys}machine-id {}-{}\nhostname {}\n",
                        request.machine, guest.identified, request.machine
                    )
                    .into_bytes(),
                    stderr: Vec::new(),
                    truncated: false,
                }))
            }
            Some(state) => sw_compute::RunReply::NotRunning {
                state: MachineState::from_word(&state),
            },
            None => {
                return Box::pin(async {
                    Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                        Action::EXEC,
                        "no such machine",
                    ))
                });
            }
        };
        Box::pin(async move { Ok(reply) })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a sw_compute::LookupContext,
        _: &'a sw_compute::RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = Observation {
            provider: "local".into(),
            native: json!({}),
        };
        Box::pin(async move { Ok(Disposition::Unknown { observation }) })
    }
}

impl Captures for Machines {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        match request {
            CaptureRequest::Capture { .. }
            | CaptureRequest::Retire { .. }
            | CaptureRequest::Restore { .. } => Ok(()),
        }
    }

    fn sealed(&self, capture: &serde_json::Value) -> Option<CaptureId> {
        capture
            .get("capture")
            .and_then(serde_json::Value::as_str)
            .map(|c| CaptureId(c.to_owned()))
    }

    /// A capture of a stopped machine, which changes nothing on it.
    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let mut held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let answer = match &request {
            CaptureRequest::Capture { resource, .. } => match held.machines.get(resource) {
                Some((state, generation)) if state == "stopped" => {
                    let capture = format!("capture-{}", held.captures.len() + 1);
                    Ok(CaptureReceipt {
                        action: Action::CHECKPOINT,
                        capture: CaptureId(capture.clone()),
                        resource: Self::resource(resource, state, *generation),
                        repeated: false,
                        native: json!({"capture": capture}),
                    })
                }
                Some((state, _)) => Err(ProviderError::refused(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    Action::CHECKPOINT,
                    format!("captures only a stopped machine, and it is {state}"),
                )),
                None => Err(ProviderError::refused(
                    sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
                    Action::CHECKPOINT,
                    "no such machine",
                )),
            },
            // A restore in place of a stopped machine moves its Generation.
            CaptureRequest::Restore {
                capture,
                into: sw_compute::RestoreInto::InPlace { resource, .. },
            } => match held.machines.get_mut(resource) {
                Some((state, generation)) if state == "stopped" => {
                    *generation += 1;
                    let resource = Self::resource(resource, state, *generation);
                    Ok(CaptureReceipt {
                        action: Action::RESTORE,
                        capture: capture.clone(),
                        resource,
                        repeated: false,
                        native: json!({"restored": capture.0}),
                    })
                }
                _ => Err(ProviderError::refused(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    Action::RESTORE,
                    "restores a stopped machine in place only",
                )),
            },
            CaptureRequest::Retire { capture, resource } => Ok(CaptureReceipt {
                action: Action::RETIRE,
                capture: capture.clone(),
                resource: Self::resource(resource, "stopped", 1),
                repeated: false,
                native: json!({"retired": capture.0}),
            }),
            // A new stopped machine from a capture, made once under its attempt's key.
            CaptureRequest::Restore {
                capture,
                into: sw_compute::RestoreInto::New { name, .. },
            } => match held.machines.get(name) {
                Some(_) if held.made.get(name) != Some(&op.key) => Err(ProviderError::refused(
                    sw_compute::reason::SW_PROVIDER_RESOURCE_EXISTS,
                    Action::RESTORE,
                    "the name is held",
                )),
                _ => {
                    held.machines
                        .entry(name.clone())
                        .or_insert_with(|| ("stopped".into(), 1));
                    held.made.insert(name.clone(), op.key.clone());
                    let (state, generation) = held.machines[name].clone();
                    Ok(CaptureReceipt {
                        action: Action::RESTORE,
                        capture: capture.clone(),
                        resource: Self::resource(name, &state, generation),
                        repeated: false,
                        native: json!({"restored": name}),
                    })
                }
            },
        };
        if let Ok(receipt) = &answer {
            held.captures.insert(op.attempt.operation, receipt.clone());
        }
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a sw_compute::LookupContext,
        _: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let observation = Observation {
            provider: "local".into(),
            native: json!({}),
        };
        let answer = match held.captures.get(&at.attempt.operation) {
            Some(receipt) => Disposition::Completed {
                outcome: receipt.receipt(&InstanceId::new("local").expect("an ID")),
                observation,
            },
            None => Disposition::absent(observation, "the captures held now"),
        };
        Box::pin(async move { Ok(answer) })
    }

    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a Value,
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

fn instance(machines: &Arc<Machines>) -> Instance {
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
    instance.inventory = Some(machines.clone());
    instance.lifecycle = Some(machines.clone());
    instance.captures = Some(machines.clone());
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

struct Rig {
    _dir: tempfile::TempDir,
    daemon: Daemon,
    schedules: Vec<sw_core::StartRead>,
}

fn rig(machines: &Arc<Machines>) -> Rig {
    rig_of(instance(machines))
}

/// A rig whose instance also allocates machines and runs commands, as Docker's does: the
/// family composes its lifecycle from the verbs, so it creates and forks.
fn verbs_rig(machines: &Arc<Machines>) -> Rig {
    let mut served = instance(machines);
    served.allocator = Some(machines.clone());
    served.executor = Some(machines.clone());
    rig_of(served)
}

/// The family composed over `served`.
fn composed(served: Instance) -> sw_core::Composition {
    let mut composer = Composer::new();
    composer.instance(served);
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
    composer.compose(1).expect("the composition")
}

fn rig_of(served: Instance) -> Rig {
    let dir = tempfile::tempdir().expect("a directory");
    let clock = Arc::new(ManualClock::new(
        "2026-11-07T09:00:00Z".parse().expect("an instant"),
    ));
    let composition = composed(served);
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(5)),
            clock,
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    Rig {
        _dir: dir,
        daemon,
        schedules: composition.schedules,
    }
}

async fn read_once(daemon: &Daemon, id: OperationId) {
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if read.record.runs >= 1 {
            return;
        }
        committed(&mut changes, &format!("{id} never ran")).await;
    }
    panic!("{id} never ran");
}

async fn run_inventory_schedules(daemon: &Daemon, schedules: &[sw_core::StartRead]) {
    let inv: Vec<sw_core::StartRead> = schedules
        .iter()
        .filter(|s| s.capability.as_str() == sw_family_machines::INVENTORY_POLL)
        .cloned()
        .collect();
    for (name, answer) in daemon.submit_schedules(&inv).await {
        let Submitted::Accepted { operation, .. } = answer.expect("the inventory schedule") else {
            panic!("{name} was not accepted");
        };
        read_once(daemon, operation).await;
    }
}

async fn settled(daemon: &Daemon, id: OperationId) -> OperationState {
    let mut changes = daemon.feed().changes();
    for _ in 0..2000 {
        let read = daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded");
        if read.record.settled() {
            return read.record.state;
        }
        committed(&mut changes, &format!("{id} never settled")).await;
    }
    panic!("{id} never settled");
}

async fn machines(daemon: &Daemon) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the machines View")
        .rows
}

async fn ownership(daemon: &Daemon) -> Vec<Value> {
    daemon
        .view(ViewRequest {
            view: sw_kernel::ledger::VIEW.into(),
            operation: None,
            budget: Budget::default(),
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        })
        .await
        .expect("the ownership View")
        .rows
}

/// Where the ownership View says `machine` stands, if it lists it.
async fn standing(daemon: &Daemon, machine: &str) -> Option<String> {
    ownership(daemon)
        .await
        .iter()
        .find(|r| r["resource"] == machine)
        .and_then(|r| r["standing"].as_str().map(str::to_owned))
}

fn row<'a>(rows: &'a [Value], machine: &str) -> &'a Value {
    rows.iter()
        .find(|r| r["current"]["machine"] == machine)
        .unwrap_or_else(|| panic!("no row for {machine}: {rows:?}"))
}

fn write(key: &str, capability: &str, machine: &str, generation: &Value) -> Intent {
    Intent {
        principal: "example@gate".parse::<Principal>().expect("a principal"),
        delegation: None,
        parent: None,
        key: IntentKey::new(key).expect("a key"),
        capability: sw_kernel::CapabilityName::new(capability).expect("a name"),
        arguments: json!({"machine": machine, "instance": "local", "resource_generation": generation}),
        expires: None,
        preconditions: Vec::new(),
        context: Default::default(),
    }
}

async fn accepted(daemon: &Daemon, intent: Intent) -> OperationId {
    match daemon.submit(intent).await.expect("submitted") {
        Submitted::Accepted { operation, .. } => operation,
        other => panic!("not accepted: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_start_lists_live_work_as_unaccounted_and_a_write_on_it_waits_for_adoption() {
    let provider = Machines::new(&[("int-1", "stopped"), ("int-2", "running")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;
    run_inventory_schedules(daemon, &rig.schedules).await;
    let rows = machines(daemon).await;
    assert_eq!(rows.len(), 2);
    let stopped = row(&rows, "local/int-1");
    assert_eq!(stopped["key"], "res_test_int-1");
    assert_eq!(stopped["current"]["host"], "gate");
    assert_eq!(stopped["current"]["provider_instance"], "local");
    assert_eq!(stopped["current"]["can_wake"], true);
    let ledger = ownership(daemon).await;
    assert_eq!(
        ledger.len(),
        1,
        "a stopped machine does no work: {ledger:?}"
    );
    assert_eq!(ledger[0]["resource"], "local/int-2");
    assert_eq!(
        ledger[0]["standing"], "unaccounted",
        "live work this daemon never started is unaccounted"
    );
    assert_eq!(ledger[0]["next_action"]["capability"], "machine.adopt.v1");
    assert_eq!(
        ledger[0]["next_action"]["arguments"]["machine"],
        "local/int-2"
    );

    let read = stopped["current"]["resource"]["generation"].clone();
    let wake = accepted(
        daemon,
        write("wake-1", "machine.start.v1", "test/int-1", &read),
    )
    .await;
    assert_eq!(
        settled(daemon, wake).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let record = daemon
        .operation(wake)
        .await
        .expect("a read")
        .expect("recorded")
        .record;
    assert_eq!(
        record.pinned.resource,
        read.as_u64(),
        "pinned from the fold"
    );
    let rows = machines(daemon).await;
    let woken = row(&rows, "local/int-1");
    assert_eq!(woken["current"]["observed"], "running");
    assert_eq!(woken["current"]["resource"]["generation"], 2);
    let ledger = ownership(daemon).await;
    let started = ledger
        .iter()
        .find(|r| r["resource"] == "local/int-1")
        .expect("this daemon owns what it started");
    assert_eq!(started["standing"], "confirmed");
    assert_eq!(started["observed"]["state"], "running");

    let stale = daemon
        .submit(write("wake-2", "machine.stop.v1", "test/int-1", &read))
        .await
        .expect_err("a write that read Generation 1");
    let sw_core::CoreError::Refused(refusal) = stale else {
        panic!("not a refusal: {stale:?}");
    };
    assert_eq!(refusal.code, Code::StaleGeneration);

    // A write on live work this daemon never started is refused, and nothing runs, until the
    // person adopts the machine; adoption creates its owner, and the sleep acts under it.
    let live = row(&rows, "local/int-2")["current"]["resource"]["generation"].clone();
    let refused = daemon
        .submit(write("sleep-2", "machine.stop.v1", "test/int-2", &live))
        .await
        .expect_err("a write on unaccounted work");
    let sw_core::CoreError::Refused(refusal) = refused else {
        panic!("not a refusal: {refused:?}");
    };
    assert_eq!(refusal.reason.as_str(), "SW_RESOURCE_UNACCOUNTED");
    let adopt = accepted(
        daemon,
        write("adopt-2", "machine.adopt.v1", "test/int-2", &live),
    )
    .await;
    assert_eq!(
        settled(daemon, adopt).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let owner = daemon
        .operation(adopt)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .owner
        .expect("the adoption created the machine's owner");
    let sleep = accepted(
        daemon,
        write("sleep-2", "machine.stop.v1", "test/int-2", &live),
    )
    .await;
    assert_eq!(
        daemon
            .operation(sleep)
            .await
            .expect("a read")
            .expect("recorded")
            .record
            .owner,
        Some(owner),
        "the sleep acts under the owner the adoption created"
    );
    assert_eq!(
        settled(daemon, sleep).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let rows = machines(daemon).await;
    let slept = row(&rows, "local/int-2");
    assert_eq!(slept["current"]["observed"], "stopped");
    assert_eq!(
        standing(daemon, "local/int-2").await.as_deref(),
        Some("confirmed")
    );

    let unknown = accepted(
        daemon,
        write("wake-3", "machine.start.v1", "other/int-1", &json!(9)),
    )
    .await;
    assert_eq!(
        settled(daemon, unknown).await,
        OperationState::Settled(Terminal::Failed(
            sw_family_machines::reason::SW_MACHINE_NAME_INVALID
        )),
        "a machine of another kind than the instance it names fails, and nothing runs"
    );
    daemon.stop();
}

/// A machine has one name for its whole life (finding F44): a write by its bare name before
/// any read lists it takes the owner the View's qualified name will carry, so the next write
/// after a read lists it acts under the same owner rather than meeting it as unaccounted work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bare_name_before_any_read_and_the_qualified_name_after_name_one_owner() {
    let provider = Machines::new(&[("int-5", "stopped")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;
    let wake = accepted(
        daemon,
        write("wake-5", "machine.start.v1", "int-5", &json!(1)),
    )
    .await;
    assert_eq!(
        settled(daemon, wake).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let record = |id| async move {
        daemon
            .operation(id)
            .await
            .expect("a read")
            .expect("recorded")
            .record
    };
    let owner = record(wake).await.owner.expect("the wake's owner");
    assert_eq!(
        record(owner).await.arguments["id"],
        "local/int-5",
        "the owner carries the name the View will give the machine"
    );
    let read = accepted(
        daemon,
        Intent {
            key: IntentKey::new("inventory-after-wake").expect("a key"),
            capability: sw_kernel::CapabilityName::new("inventory.observe.v1").expect("a name"),
            arguments: json!({"instance": "local"}),
            ..write("unused", "machine.start.v1", "int-5", &json!(1))
        },
    )
    .await;
    read_once(daemon, read).await;
    let rows = machines(daemon).await;
    let listed = row(&rows, "local/int-5");
    assert_ne!(
        standing(daemon, "local/int-5").await.as_deref(),
        Some("unaccounted"),
        "this daemon's own write accounts for it under the View's name: {listed}"
    );
    let generation = listed["current"]["resource"]["generation"].clone();
    let sleep = accepted(
        daemon,
        write("sleep-5", "machine.stop.v1", "test/int-5", &generation),
    )
    .await;
    assert_eq!(
        settled(daemon, sleep).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert_eq!(
        record(sleep).await.owner,
        Some(owner),
        "one owner for the machine"
    );
    daemon.stop();
}

/// The person's resolution of unaccounted work (R3): adoption takes a machine into the
/// daemon's account as it is, running or at rest, without a transition, and refuses a
/// Generation that moved since the person read it and a machine its instance does not list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adoption_accounts_for_a_machine_as_it_is_and_never_transitions_it() {
    let provider = Machines::new(&[("int-1", "stopped"), ("int-2", "running")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;
    run_inventory_schedules(daemon, &rig.schedules).await;
    let rows = machines(daemon).await;
    assert_eq!(
        standing(daemon, "local/int-2").await.as_deref(),
        Some("unaccounted")
    );
    let live = row(&rows, "local/int-2")["current"]["resource"]["generation"].clone();

    let stale = daemon
        .submit(write(
            "adopt-0",
            "machine.adopt.v1",
            "test/int-2",
            &json!(9),
        ))
        .await
        .expect_err("a Generation the person never read");
    let sw_core::CoreError::Refused(refusal) = stale else {
        panic!("not a refusal: {stale:?}");
    };
    assert_eq!(refusal.code, Code::StaleGeneration);

    for (key, machine, generation) in [
        ("adopt-2", "test/int-2", live.clone()),
        (
            "adopt-1",
            "test/int-1",
            row(&rows, "local/int-1")["current"]["resource"]["generation"].clone(),
        ),
    ] {
        let adopt = accepted(daemon, write(key, "machine.adopt.v1", machine, &generation)).await;
        assert_eq!(
            settled(daemon, adopt).await,
            OperationState::Settled(Terminal::Succeeded),
            "{machine}"
        );
    }
    let rows = machines(daemon).await;
    let adopted = row(&rows, "local/int-2");
    assert_ne!(
        standing(daemon, "local/int-2").await.as_deref(),
        Some("unaccounted"),
        "adopted: {adopted}"
    );
    assert_eq!(adopted["current"]["observed"], "running", "left running");
    assert_eq!(adopted["current"]["resource"]["generation"], live);
    assert_eq!(row(&rows, "local/int-1")["current"]["observed"], "stopped");
    {
        let held = provider
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(held.attempts.is_empty(), "adoption ran no transition");
    }

    let missing = accepted(
        daemon,
        write("adopt-3", "machine.adopt.v1", "test/int-9", &json!(1)),
    )
    .await;
    assert_eq!(
        settled(daemon, missing).await,
        OperationState::Settled(Terminal::Failed(sw_family_machines::SW_MACHINE_NOT_FOUND)),
    );
    daemon.stop();
}

/// `machine.checkpoint.v1` through the instance's capture verbs (durability/checkpoint.md): a
/// stopped machine's capture seals the journal cursor it covers in its result, under the
/// machine's owner, and a running machine is refused by its instance with nothing captured
/// and the last seal standing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_of_a_stopped_machine_seals_and_a_running_one_is_refused() {
    let provider = Machines::new(&[("int-1", "stopped")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;
    let generation = json!(1);
    let first = accepted(
        daemon,
        write(
            "checkpoint-1",
            "machine.checkpoint.v1",
            "test/int-1",
            &generation,
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, first).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let record = daemon
        .operation(first)
        .await
        .expect("a read")
        .expect("recorded")
        .record;
    assert!(record.owner.is_some(), "under the machine's owner");
    let seal = record
        .result
        .and_then(|r| r.sealed)
        .expect("the result carries its seal");
    assert_eq!(seal.resource, "local/int-1");
    assert_eq!(seal.capture["capture"], "capture-1");

    let start = accepted(
        daemon,
        write("start-1", "machine.start.v1", "test/int-1", &generation),
    )
    .await;
    assert_eq!(
        settled(daemon, start).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let running = accepted(
        daemon,
        write(
            "checkpoint-2",
            "machine.checkpoint.v1",
            "test/int-1",
            &json!(2),
        ),
    )
    .await;
    let OperationState::Settled(Terminal::Failed(reason)) = settled(daemon, running).await else {
        panic!("a running machine is not captured");
    };
    assert_eq!(reason, sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED);
    let refused = daemon
        .operation(running)
        .await
        .expect("a read")
        .expect("recorded")
        .record;
    assert!(refused.result.and_then(|r| r.sealed).is_none());
    daemon.stop();
}

fn asked(key: &str, capability: &str, arguments: Value) -> Intent {
    Intent {
        arguments,
        ..write(key, capability, "", &json!(0))
    }
}

async fn output(daemon: &Daemon, id: OperationId) -> serde_json::Map<String, Value> {
    daemon
        .operation(id)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .result
        .map(|r| r.output)
        .unwrap_or_default()
}

/// Track D's revert (D1 commit 2): a stopped machine goes back to its last seal and stays
/// stopped; a running one is stopped, put back to the checkpoint it names and started again;
/// and a checkpoint of another machine is refused `SW_CHECKPOINT_UNSEALED` by the revert's
/// read, before any stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_puts_a_machine_back_to_its_seal_and_refuses_another_machines() {
    let provider = Machines::new(&[("int-1", "stopped"), ("int-2", "running")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;
    let generation = |p: &Arc<Machines>, m: &str| {
        p.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .machines
            .get(m)
            .cloned()
    };
    let checkpoint = accepted(
        daemon,
        write(
            "checkpoint-1",
            "machine.checkpoint.v1",
            "test/int-1",
            &json!(1),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, checkpoint).await,
        OperationState::Settled(Terminal::Succeeded)
    );

    let stopped = accepted(
        daemon,
        asked(
            "revert-1",
            "machine.revert.v1",
            json!({"machine": "test/int-1", "instance": "local"}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, stopped).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let revert = output(daemon, stopped).await["revert"].clone();
    assert_eq!(revert["checkpoint"], checkpoint.to_string(), "{revert}");
    assert_eq!(revert["capture"], "capture-1");
    assert_eq!(revert["started"], false, "a stopped machine stays stopped");
    assert_eq!(revert["disk_only"], true);
    assert_eq!(
        generation(&provider, "int-1"),
        Some(("stopped".into(), 2)),
        "the restore moved the Generation"
    );

    let start = accepted(
        daemon,
        write("start-1", "machine.start.v1", "test/int-1", &json!(2)),
    )
    .await;
    settled(daemon, start).await;
    let running = accepted(
        daemon,
        asked(
            "revert-2",
            "machine.revert.v1",
            json!({"machine": "test/int-1", "instance": "local", "checkpoint": checkpoint.to_string()}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, running).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let revert = output(daemon, running).await["revert"].clone();
    assert_eq!(
        revert["started"], true,
        "a machine that ran runs again: {revert}"
    );
    assert_eq!(
        generation(&provider, "int-1").map(|(s, _)| s),
        Some("running".into())
    );

    let other = accepted(
        daemon,
        asked(
            "revert-3",
            "machine.revert.v1",
            json!({"machine": "test/int-2", "instance": "local", "checkpoint": checkpoint.to_string()}),
        ),
    )
    .await;
    let OperationState::Settled(Terminal::Failed(_)) = settled(daemon, other).await else {
        panic!("a revert to another machine's seal is refused");
    };
    let error = daemon
        .operation(other)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .result
        .and_then(|r| r.error)
        .expect("an error");
    assert!(
        error.message.contains("SW_CHECKPOINT_UNSEALED"),
        "{}",
        error.message
    );
    assert_eq!(
        generation(&provider, "int-2"),
        Some(("running".into(), 1)),
        "nothing was stopped or restored"
    );
    daemon.stop();
}

/// Track D's retire (D1 commit 3): an older seal is retired, its result says so and the
/// last seal stands; the machine's last seal is refused `SW_CHECKPOINT_PINNED` while the
/// machine exists, and nothing is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_removes_an_older_seal_and_the_last_one_is_pinned() {
    let provider = Machines::new(&[("int-1", "stopped")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;
    let mut seals = Vec::new();
    for key in ["checkpoint-1", "checkpoint-2"] {
        let op = accepted(
            daemon,
            write(key, "machine.checkpoint.v1", "test/int-1", &json!(1)),
        )
        .await;
        assert_eq!(
            settled(daemon, op).await,
            OperationState::Settled(Terminal::Succeeded)
        );
        seals.push(op);
    }
    let retire = |key: &str, checkpoint: OperationId| {
        asked(
            key,
            "machine.checkpoint.retire.v1",
            json!({"checkpoint": checkpoint.to_string()}),
        )
    };
    let older = accepted(daemon, retire("retire-1", seals[0])).await;
    assert_eq!(
        settled(daemon, older).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let retired = output(daemon, older).await["retire"].clone();
    assert_eq!(retired["checkpoint"], seals[0].to_string(), "{retired}");
    assert_eq!(retired["capture"], "capture-1");

    let last = accepted(daemon, retire("retire-2", seals[1])).await;
    let OperationState::Settled(Terminal::Failed(_)) = settled(daemon, last).await else {
        panic!("the last seal is pinned");
    };
    let error = daemon
        .operation(last)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .result
        .and_then(|r| r.error)
        .expect("an error");
    assert!(
        error.message.contains("SW_CHECKPOINT_PINNED") && error.message.contains("last seal"),
        "{}",
        error.message
    );
    daemon.stop();
}

/// Track D's fork (D1 commit 4): a stopped machine is forked three ways from its own
/// checkpoint, each copy restored from the capture, running and given its own identity, and
/// the checkpoint is retired. A fork with a copy whose name is held fails once every child
/// settled, the copies it made stand, and its undo deletes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_makes_copies_with_their_own_identity_and_its_undo_deletes_them() {
    let provider = Machines::new(&[("src", "stopped"), ("held", "stopped")]);
    let rig = verbs_rig(&provider);
    let daemon = &rig.daemon;
    let fork = accepted(
        daemon,
        asked(
            "fork-1",
            "machine.fork.v1",
            json!({"machine": "test/src", "instance": "local", "copies": ["a", "b", "c"]}),
        ),
    )
    .await;
    assert_eq!(
        settled(daemon, fork).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let forked = output(daemon, fork).await["fork"].clone();
    let copies = forked["copies"].as_array().cloned().unwrap_or_default();
    assert_eq!(copies.len(), 3, "{forked}");
    let ids: std::collections::BTreeSet<String> = copies
        .iter()
        .filter_map(|c| c["identity"]["machine_id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(ids.len(), 3, "each copy has its own machine ID: {forked}");
    assert_eq!(
        forked["kept"], false,
        "the fork's own checkpoint is retired"
    );
    let held = |p: &Arc<Machines>| {
        p.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .machines
            .clone()
    };
    for copy in ["a", "b", "c"] {
        assert_eq!(
            held(&provider).get(copy).map(|(s, _)| s.clone()),
            Some("running".into()),
            "{copy}"
        );
    }

    let failed = accepted(
        daemon,
        asked(
            "fork-2",
            "machine.fork.v1",
            json!({"machine": "test/src", "instance": "local", "copies": ["d", "held"]}),
        ),
    )
    .await;
    let OperationState::Settled(Terminal::Failed(_)) = settled(daemon, failed).await else {
        panic!("a fork with a copy whose name is held fails");
    };
    assert_eq!(
        held(&provider).get("d").map(|(s, _)| s.clone()),
        Some("running".into()),
        "a copy that failed does not undo the others"
    );
    let undo = daemon
        .deliver(
            failed,
            sw_kernel::OperationIntent::Undo {
                key: IntentKey::new("undo-fork-2").expect("a key"),
            },
            "example@gate".parse::<Principal>().expect("a principal"),
        )
        .await
        .expect("delivered");
    let sw_kernel::Submitted::Accepted { operation, .. } = undo else {
        panic!("the undo was not accepted: {undo:?}");
    };
    assert_eq!(
        settled(daemon, operation).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    assert!(
        !held(&provider).contains_key("d"),
        "the undo deleted the copy"
    );
    assert!(held(&provider).contains_key("held"), "and nothing else");
    daemon.stop();
}

/// The guests' identities, as the class laws observe them.
struct Guests<'a>(&'a Machines);

impl sw_verb::laws::World for Guests<'_> {
    async fn observe(&self) -> Value {
        let held = self.0.state.lock().unwrap_or_else(PoisonError::into_inner);
        json!(held.guests)
    }
}

/// F193: the identity stage run again as the kernel runs it after a lost answer, the same
/// Operation with its restart raised by one, leaves the copy the machine ID and host keys its
/// first run gave it (checkpoints-grants-pools.md, D1: the rerun does nothing when the guest's
/// marker names it). A new Operation that runs the stage gives the copy a new identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_run_again_after_a_lost_answer_keeps_the_identity_it_gave() {
    use sw_verb::laws::{self, Case, Verdict};
    let provider = Machines::new(&[("copy", "running")]);
    let mut served = instance(&provider);
    served.allocator = Some(provider.clone());
    served.executor = Some(provider.clone());
    let composition = composed(served);
    let decl = composition
        .registry
        .get(&sw_kernel::CapabilityName::new("machine.stage.identity.v1").expect("a name"))
        .expect("the identity stage is registered");
    let arguments = json!({"machine": "test/copy", "instance": "local"});
    let guest = || {
        provider
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .guests
            .get("copy")
            .cloned()
            .unwrap_or_default()
    };

    let case = Case::new(arguments.clone())
        .varies(
            "/done/native/attempt",
            "the answer names the call's attempt, whose restart a rerun raises",
        )
        .varies("/done/output/identity/attempt", "and its output does too")
        .varies(
            "/done/native/host_keys_new",
            "the rerun finds the keys the first run made and makes none",
        )
        .varies("/done/output/identity/host_keys_new", "and says so");
    let verdict = laws::idempotent_write(&Guests(&provider), decl, &case).await;
    assert!(
        matches!(verdict, Ok(Verdict::Holds { .. })),
        "the rerun must leave the copy's identity as the first run left it: {verdict:?}"
    );
    assert_eq!(
        guest().identified,
        1,
        "one identity for one Operation, however often the kernel runs it"
    );

    let again = Case::new(arguments).operation(OperationId::from_parts(
        "2026-11-07T10:00:00Z".parse().expect("an instant"),
        8,
    ));
    let answered = laws::step(decl, &again, None).await;
    assert!(answered.is_ok(), "{answered:?}");
    assert_eq!(
        guest().identified,
        2,
        "a new Operation re-identifies the copy"
    );
}

/// A program whose refresh replaces the database in one stage that fails.
struct FailingDatabase;

impl Provisioner for FailingDatabase {
    fn plan(&self, request: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        let _ = request;
        Ok(vec![Stage::Database])
    }

    fn run_stage<'a>(
        &'a self,
        _: &'a OperationContext,
        _: &'a LifecycleRequest,
        _: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        Box::pin(async {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "the QA database dump did not load".into(),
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
        Box::pin(async move {
            Ok(Deleted {
                machine: machine.to_owned(),
                deleted: false,
                credentials_removed: false,
                observed: false,
            })
        })
    }

    fn absent<'a>(&'a self, _: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        Box::pin(async { Ok(false) })
    }
}

/// A cloud's allocation answers with a machine that runs, so the create starts nothing. The
/// `machines` View and the ownership ledger must still hold what a start's result would have
/// put there, at once: the machine running, and this daemon as its owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_starts_only_the_machine_its_provider_left_stopped() {
    for (running, steps) in [(true, &["machine"][..]), (false, &["machine", "start"][..])] {
        let provider = Machines::new(&[]);
        provider
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allocates_running = running;
        let rig = verbs_rig(&provider);
        let daemon = &rig.daemon;
        let create = accepted(
            daemon,
            asked(
                "create-1",
                "machine.create.v1",
                json!({"machine": "test/int-1", "instance": "local"}),
            ),
        )
        .await;
        assert_eq!(
            settled(daemon, create).await,
            OperationState::Settled(Terminal::Succeeded)
        );
        let record = daemon
            .operation(create)
            .await
            .expect("a read")
            .expect("recorded")
            .record;
        let children: Vec<&str> = record.children.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(children, steps);
        let output = &record.result.as_ref().expect("a result").output["machine"];
        assert_eq!(output["result"]["state"], "running");
        let rows = machines(daemon).await;
        let made = row(&rows, "local/int-1");
        assert_eq!(made["current"]["observed"], "running");
        assert_eq!(
            standing(daemon, "local/int-1").await.as_deref(),
            Some("confirmed")
        );
        // A stop pinned to the Generation the View shows acts on it, with nothing to adopt.
        let generation = made["current"]["resource"]["generation"].clone();
        let stop = accepted(
            daemon,
            write("stop-1", "machine.stop.v1", "test/int-1", &generation),
        )
        .await;
        assert_eq!(
            settled(daemon, stop).await,
            OperationState::Settled(Terminal::Succeeded)
        );
    }
}

/// Track D's refresh_db undo (D1 commit 5): a refresh that replaces the database on an
/// instance that can revert stops the machine, checkpoints it and starts it again before any
/// stage changes its disk; its database stage fails, and its undo reverts to that checkpoint.
/// The instance took one capture and made one restore, and the result says the capture is of
/// the disk only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_database_refresh_reverts_through_its_undo() {
    let provider = Machines::new(&[("int-1", "running")]);
    let served = instance(&provider);
    let id = served.id.clone();
    let dir = tempfile::tempdir().expect("a directory");
    let mut composer = Composer::new();
    composer.instance(served);
    register(
        &mut composer,
        &Settings {
            host: "gate".into(),
            idle_timeout: None,
            managed_guests: Default::default(),
            idle_probe: Default::default(),
            programs: [(
                id,
                Program {
                    provisioner: Arc::new(FailingDatabase),
                    ready: None,
                },
            )]
            .into(),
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
    let Started { daemon, .. } = driver::open(
        &composition,
        Open {
            path: &dir.path().join("swd.db"),
            policy: policy(),
            kernel: KernelConfig::default(),
            ids: Box::new(RngIds::seeded(7)),
            clock: Arc::new(ManualClock::new(
                "2026-11-07T09:00:00Z".parse().expect("an instant"),
            )),
            runtime: tokio::runtime::Handle::current(),
            driver: DriverConfig::default(),
        },
    )
    .expect("the driver opens");
    let refresh = accepted(
        &daemon,
        asked(
            "refresh-1",
            "machine.refresh.v1",
            json!({"machine": "test/int-1", "instance": "local", "refresh_db": true}),
        ),
    )
    .await;
    let OperationState::Settled(Terminal::Failed(_)) = settled(&daemon, refresh).await else {
        panic!("the database stage fails the refresh");
    };
    let children: Vec<String> = daemon
        .operation(refresh)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .children
        .iter()
        .map(|c| c.key.as_str().to_owned())
        .collect();
    assert_eq!(children, ["stop", "checkpoint", "start", "database"]);
    let undo = daemon
        .deliver(
            refresh,
            sw_kernel::OperationIntent::Undo {
                key: IntentKey::new("undo-refresh-1").expect("a key"),
            },
            "example@gate".parse::<Principal>().expect("a principal"),
        )
        .await
        .expect("delivered");
    let sw_kernel::Submitted::Accepted { operation, .. } = undo else {
        panic!("the undo was not accepted: {undo:?}");
    };
    assert_eq!(
        settled(&daemon, operation).await,
        OperationState::Settled(Terminal::Succeeded)
    );
    let revert = output(&daemon, operation).await["revert"].clone();
    assert_eq!(revert["compensates"], refresh.to_string(), "{revert}");
    assert_eq!(revert["disk_only"], true);
    assert_eq!(revert["started"], true, "the machine ran, so it runs again");
    let held = provider
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let captures = held
        .captures
        .values()
        .filter(|r| r.action == Action::CHECKPOINT)
        .count();
    let restores = held
        .captures
        .values()
        .filter(|r| r.action == Action::RESTORE)
        .count();
    assert_eq!((captures, restores), (1, 1), "one capture and one restore");
    drop(held);
    daemon.stop();
}

/// A host's inventory is larger than one entry carries: the kernel retains the read's
/// output whole as an artifact, and the View folds every row from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inventory_larger_than_an_entry_folds_every_row() {
    let names: Vec<String> = (0..30).map(|i| format!("int-{:04}", 7000 + i)).collect();
    let listed: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "stopped")).collect();
    let provider = Machines::new(&listed);
    let rig = rig(&provider);
    run_inventory_schedules(&rig.daemon, &rig.schedules).await;
    assert_eq!(machines(&rig.daemon).await.len(), 30);
    rig.daemon.stop();
}

#[test]
fn with_no_instance_the_family_registers_nothing() {
    let mut composer = Composer::new();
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
    .expect("registers");
    let composition = composer.compose(1).expect("composes");
    // The kernel's own grant is in every registry.
    assert!(
        composition
            .registry
            .decls()
            .all(|d| d.name.as_str().starts_with("kernel."))
    );
    assert!(composition.views.is_empty());
    assert!(composition.at_start.is_empty());
}

/// Regression for #15: `machine.revert.v1` targeting a nonexistent machine must fail with
/// `SW_MACHINE_NOT_FOUND` rather than `SW_CHECKPOINT_UNSEALED`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revert_on_nonexistent_machine_fails_with_machine_not_found() {
    let provider = Machines::new(&[("int-1", "stopped")]);
    let rig = rig(&provider);
    let daemon = &rig.daemon;

    let op = accepted(
        daemon,
        asked(
            "revert-missing",
            "machine.revert.v1",
            json!({"machine": "does-not-exist", "instance": "local"}),
        ),
    )
    .await;
    let OperationState::Settled(Terminal::Failed(reason)) = settled(daemon, op).await else {
        panic!("revert on a nonexistent machine must fail");
    };
    let error = daemon
        .operation(op)
        .await
        .expect("a read")
        .expect("recorded")
        .record
        .result
        .and_then(|r| r.error)
        .expect("an error");
    assert_eq!(
        reason,
        sw_kernel::reason::SW_CHILD_FAILED,
        "composite revert wraps child failure: {reason} ({})",
        error.message
    );
    assert!(
        error.message.contains("SW_MACHINE_NOT_FOUND")
            && !error.message.contains("SW_CHECKPOINT_UNSEALED"),
        "expected SW_MACHINE_NOT_FOUND (not SW_CHECKPOINT_UNSEALED) in error detail: {}",
        error.message
    );
    daemon.stop();
}

/// Regression for P0-4 (#07): `machine.create.v1`, `machine.exec.v1`, and
/// `machine.service.{ensure,ready,stop,inspect}.v1` must all derive the exact same canonical
/// resource scope whether invoked with `<instance>/<name>` (e.g. `local-docker/app-1`),
/// `<kind>/<name>` (`docker/app-1`), or bare `<name>` (`app-1`), so `always` approvals stick.
#[test]
fn machine_verbs_derive_consistent_canonical_resource_scope_across_instance_kind_and_bare_names() {
    let provider = Machines::new(&[("app-1", "running")]);
    let mut composer = Composer::new();
    let factory = sw_compute::Factory {
        kind: sw_compute::ProviderKind::new("docker").expect("kind"),
        schema: sw_kernel::SchemaDoc::parse(r#"{"type":"object"}"#).expect("schema"),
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
    let mut inst = sw_compute::Instance::new(
        sw_compute::InstanceId::new("local-docker").expect("id"),
        &factory,
    );
    inst.inventory = Some(provider.clone());
    inst.allocator = Some(provider.clone());
    inst.lifecycle = Some(provider.clone());
    inst.executor = Some(provider.clone());
    composer.instance(inst);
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
    .expect("registers");
    let composition = composer.compose(1).expect("composes");

    let cases = [
        json!({"machine": "local-docker/app-1", "instance": "local-docker"}),
        json!({"machine": "local-docker/app-1"}),
        json!({"machine": "docker/app-1"}),
        json!({"machine": "app-1"}),
    ];

    // Mirror `core/kernel`'s `resources_in()` derivation across every machine verb used in `sw up`
    // and lifecycle flows: owned-lease resource if present, otherwise `decl.resource`.
    let derive_approval_resource = |decl: &sw_kernel::CapabilityDecl, args: &Value| {
        let owned = decl
            .resource
            .as_ref()
            .and_then(|_| decl.leases.iter().find(|l| l.owned))
            .and_then(|lease| lease.resource_in(args, &sw_kernel::AsWritten));
        owned.or_else(|| {
            decl.resource
                .as_ref()
                .and_then(|at| at.find(args, &sw_kernel::AsWritten))
        })
    };

    for cap in [
        sw_names::MACHINE_CREATE_V1,
        sw_names::MACHINE_START_V1,
        sw_names::MACHINE_STOP_V1,
        sw_names::MACHINE_DELETE_V1,
        sw_names::MACHINE_EXEC_V1,
        sw_names::MACHINE_SERVICE_ENSURE_V1,
        sw_names::MACHINE_SERVICE_READY_V1,
        sw_names::MACHINE_SERVICE_STOP_V1,
        sw_names::MACHINE_SERVICE_INSPECT_V1,
        sw_names::MACHINE_URL_V1,
    ] {
        let decl = composition
            .registry
            .get(&sw_kernel::CapabilityName::new(cap).expect("cap"))
            .unwrap_or_else(|| panic!("{cap} registered"));
        for args in &cases {
            let derived = derive_approval_resource(decl, args);
            assert_eq!(
                derived.as_deref(),
                Some("local-docker/app-1"),
                "{cap} derived inconsistent approval resource for {args}: {derived:?}"
            );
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
