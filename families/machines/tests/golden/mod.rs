//! The world the machines family's golden proofs run in (development-loop-plan.md, "Phase
//! 5"): three provider instances in memory and the family composed over them as forged
//! composes it, so every one of its capabilities registers.
//!
//! - `local`, of the kind `test`, an evidence-only instance whose lifecycle the family
//!   composes from its verbs: it lists, allocates, transitions, captures and runs commands,
//!   and hosts no managed guest, so its reads are refused.
//! - `fc`, of the kind `firecracker`, an authoritative instance that hosts managed guests and
//!   brings its own lifecycle program, a scripted [`Provisioner`], with a readiness step of
//!   its own beside the kind's. Its machines are given no broker channel, so it serves no
//!   fork.
//! - `bare`, of the kind `bare`, which has a readiness checklist and nothing else, so every
//!   write on its machines is refused.
//!
//! The host is `local`, so a call's provider, the declaration's provider, is `local`
//! whichever instance its arguments name: a receipt that names `fc` names the instance its
//! handler resolved.
#![allow(dead_code, reason = "each golden test binary uses a part of the world")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Map, Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, AttemptKey, CaptureId,
    CaptureReceipt, CaptureRequest, Captures, Constraints, CoverageScope, ExecSession,
    ExportedCapture, Factory, ImportedCapture, InstanceId, Inventory, InventoryPage,
    InventoryQuery, Lifecycle, LifecycleAction, LookupContext, MachineState, OperationContext,
    PageCoverage, Platform, ProviderError, ProviderKind, ReadinessReading, Ready, Resource,
    ResourceGeneration, ResourceId, RestoreInto, RunOutput, RunReply, RunRequest, Standing,
    TransitionReceipt, TransitionRequest, Verb,
};
use sw_core::{Composer, Composition};
use sw_family_machines::reap::ProviderReapQualification;
use sw_family_machines::stages::{
    Deleted, LifecycleKind, LifecycleRequest, Provisioner, Stage, StageLookup, StageReport,
};
use sw_family_machines::{
    ContextOptions, DurabilityOptions, Program, Settings, register_with_durability,
};
use sw_kernel::policy::{Layer, LayerName, Policy, Saved, SavedPattern};
use sw_kernel::{
    CapabilityDecl, CapabilityName, ChildOutcome, CoverageStatus, Disposition, EffectFuture,
    FoldSpec, IntentKey, Observation, OperationId, ProviderClass, SchemaDoc, TerminalKind,
};

/// How a provider's lookup of an attempt answers: from what it did, or as a world state
/// fixed for the case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Completed with what the attempt did, else absent: the provider keeps a record.
    Kept,
    /// Completed with the machine as it stands now, whoever asks.
    Done,
    /// Absent, from the provider's record of attempts.
    Absent,
    /// Unknown: the provider cannot say.
    Unknown,
    /// Pending: the provider has not settled the attempt.
    Pending,
    /// The lookup fails.
    Fails,
}

/// One scripted command: the first whose needle the command line holds answers it.
#[derive(Debug, Clone)]
pub(crate) enum Reply {
    Ran {
        status: i32,
        stdout: String,
        stderr: String,
    },
    Fails(String),
}

/// What an instance holds.
#[derive(Debug)]
pub(crate) struct Held {
    pub(crate) machines: BTreeMap<String, (String, u64)>,
    pub(crate) metadata: BTreeMap<String, BTreeMap<String, String>>,
    pub(crate) attempts: BTreeMap<String, TransitionReceipt>,
    pub(crate) captures: BTreeMap<String, CaptureReceipt>,
    pub(crate) made: BTreeMap<String, AttemptKey>,
    pub(crate) answer: Answer,
    /// The inventory read is whole.
    pub(crate) complete: bool,
    /// The inventory read fails.
    pub(crate) unreadable: bool,
    pub(crate) script: Vec<(String, Reply)>,
    /// The commands run, in order.
    pub(crate) ran: Vec<String>,
    /// The program's stages put in place, by machine.
    pub(crate) placed: BTreeSet<(String, String)>,
    /// The program's next stage run fails.
    pub(crate) stage_fails: bool,
    /// The readiness steps that hold.
    pub(crate) holding: BTreeSet<String>,
    /// The instance reads no capture in a seal.
    pub(crate) unsealable: bool,
}

impl Default for Held {
    fn default() -> Self {
        Self {
            machines: BTreeMap::new(),
            metadata: BTreeMap::new(),
            attempts: BTreeMap::new(),
            captures: BTreeMap::new(),
            made: BTreeMap::new(),
            answer: Answer::Kept,
            complete: true,
            unreadable: false,
            script: Vec::new(),
            ran: Vec::new(),
            placed: BTreeSet::new(),
            stage_fails: false,
            holding: BTreeSet::new(),
            unsealable: false,
        }
    }
}

/// A provider instance in memory, named for the receipts and observations it writes.
#[derive(Debug)]
pub(crate) struct World {
    pub(crate) id: &'static str,
    pub(crate) held: Mutex<Held>,
}

impl World {
    pub(crate) fn new(id: &'static str, machines: &[(&str, &str)]) -> Arc<Self> {
        Arc::new(Self {
            id,
            held: Mutex::new(Held {
                machines: machines
                    .iter()
                    .map(|(n, s)| ((*n).to_owned(), ((*s).to_owned(), 1)))
                    .collect(),
                ..Held::default()
            }),
        })
    }

    pub(crate) fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn resource(name: &str, state: &str, generation: u64) -> Resource {
        Resource {
            id: ResourceId(format!("res_{name}")),
            name: name.to_owned(),
            external_id: Some(format!("ext-{name}")),
            generation: ResourceGeneration(generation),
            state: MachineState::from_word(state),
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: Some(4096),
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    fn observation(&self) -> Observation {
        Observation {
            provider: format!("{}-provider", self.id),
            native: json!({"looked": self.id}),
        }
    }

    fn instance(&self) -> InstanceId {
        InstanceId::new(self.id).expect("an ID")
    }

    /// What a lookup answers for `at`, with `kept` the receipt the attempt left, if any, and
    /// `now` the receipt of the machine as it stands.
    fn lookup(
        &self,
        answer: Answer,
        kept: Option<sw_kernel::Receipt>,
        now: Option<sw_kernel::Receipt>,
    ) -> Result<Disposition, ProviderError> {
        let observation = self.observation();
        Ok(match answer {
            Answer::Kept => match kept {
                Some(outcome) => Disposition::Completed {
                    outcome,
                    observation,
                },
                None => Disposition::absent(observation, "the attempts held now"),
            },
            Answer::Done => match now {
                Some(outcome) => Disposition::Completed {
                    outcome,
                    observation,
                },
                None => Disposition::Unknown { observation },
            },
            Answer::Absent => Disposition::absent(observation, "the attempts held now"),
            Answer::Unknown => Disposition::Unknown { observation },
            Answer::Pending => Disposition::Pending {
                observation,
                retry: SignedDuration::from_secs(5),
            },
            Answer::Fails => {
                return Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
                    message: format!("{} cannot read its attempts", self.id),
                });
            }
        })
    }
}

fn absent(action: Action) -> ProviderError {
    ProviderError::refused(
        sw_compute::reason::SW_PROVIDER_TARGET_ABSENT,
        action,
        "no such machine",
    )
}

impl Inventory for World {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        let held = self.held();
        let answer = if held.unreadable {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_READ_FAILED,
                message: format!("{} cannot list its machines", self.id),
            })
        } else {
            Ok(InventoryPage {
                resources: held
                    .machines
                    .iter()
                    .filter(|(n, _)| query.names.is_empty() || query.names.contains(n))
                    .map(|(n, (s, g))| {
                        let mut resource = Self::resource(n, s, *g);
                        if let Some(meta) = held.metadata.get(n) {
                            resource.metadata = meta.clone();
                        }
                        resource
                    })
                    .collect(),
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: if held.complete {
                        CoverageStatus::Checked
                    } else {
                        CoverageStatus::Unavailable
                    },
                    complete: held.complete,
                    detail: (!held.complete).then(|| "the second page timed out".to_owned()),
                }],
                etag: None,
                not_modified: false,
            })
        };
        Box::pin(async move { answer })
    }
}

impl Lifecycle for World {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        let mut held = self.held();
        let to = match request.action {
            LifecycleAction::Start => "running",
            LifecycleAction::Stop => "stopped",
        };
        let answer = match held.machines.get_mut(&request.resource) {
            None => Err(absent(request.action.action())),
            Some((state, _)) if state == "broken" => Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                request.action.action(),
                "the machine is broken",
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
                    native: json!({"transitioned": request.resource}),
                })
            }
        };
        if let Ok(receipt) = &answer {
            held.attempts
                .insert(op.attempt.operation.to_string(), receipt.clone());
        }
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let held = self.held();
        let kept = held
            .attempts
            .get(&at.attempt.operation.to_string())
            .map(|r| r.receipt(&self.instance()));
        let now = held.machines.get(&request.resource).map(|(s, g)| {
            TransitionReceipt {
                action: request.action,
                resource: Self::resource(&request.resource, s, *g),
                changed: false,
                repeated: true,
                native: json!({"found": request.resource}),
            }
            .receipt(&self.instance())
        });
        let answer = self.lookup(held.answer, kept, now);
        Box::pin(async move { answer })
    }

    fn adopt<'a>(
        &'a self,
        _: &'a OperationContext,
        resource: &'a str,
    ) -> EffectFuture<'a, Result<(), ProviderError>> {
        let refused = resource == "fenced";
        Box::pin(async move {
            if refused {
                Err(ProviderError::refused(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    Action::new("adopt"),
                    "another daemon holds it",
                ))
            } else {
                Ok(())
            }
        })
    }
}

impl Allocator for World {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        if let AllocationRequest::Create {
            spec:
                sw_compute::Spec {
                    memory_mib: Some(m),
                    ..
                },
            ..
        } = &request
            && *m > 65536
        {
            return Err(ProviderError::refused(
                sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                Action::CREATE,
                format!("{m} MiB is more than the instance holds"),
            ));
        }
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
        let mut held = self.held();
        let answer = match plan.request {
            AllocationRequest::Create { name, .. } => {
                let name = name.unwrap_or_default();
                let repeated = held.made.get(&name) == Some(&op.key);
                if held.machines.contains_key(&name) && !repeated {
                    Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_RESOURCE_EXISTS,
                        Action::CREATE,
                        "the name is held",
                    ))
                } else {
                    let (state, generation) = held
                        .machines
                        .entry(name.clone())
                        .or_insert_with(|| ("stopped".into(), 1))
                        .clone();
                    held.made.insert(name.clone(), op.key.clone());
                    Ok(AllocationReceipt {
                        action: Action::CREATE,
                        resource: Self::resource(&name, &state, generation),
                        repeated,
                        native: json!({"allocated": name}),
                    })
                }
            }
            AllocationRequest::Delete { id, generation } => {
                let found = held
                    .machines
                    .iter()
                    .map(|(n, (s, g))| Self::resource(n, s, *g))
                    .find(|r| r.id == id);
                match found {
                    None => Err(absent(Action::DELETE)),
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
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let held = self.held();
        let answer = match request {
            AllocationRequest::Create { name, .. } => {
                let name = name.clone().unwrap_or_default();
                let made = |own: bool| {
                    held.machines.get(&name).map(|(s, g)| {
                        AllocationReceipt {
                            action: Action::CREATE,
                            resource: Self::resource(&name, s, *g),
                            repeated: own,
                            native: json!({"found": name}),
                        }
                        .receipt(&self.instance())
                    })
                };
                let kept = (held.made.get(&name) == Some(&at.key))
                    .then(|| made(true))
                    .flatten();
                self.lookup(held.answer, kept, made(false))
            }
            AllocationRequest::Delete { .. } => self.lookup(held.answer, None, None),
        };
        Box::pin(async move { answer })
    }
}

impl sw_compute::Executor for World {
    fn run<'a>(
        &'a self,
        _: &'a OperationContext,
        request: RunRequest,
    ) -> EffectFuture<'a, Result<RunReply, ProviderError>> {
        let mut held = self.held();
        let line = request.argv.join(" ");
        held.ran.push(format!("{} {}", request.machine, line));
        let answer = match held.machines.get(&request.machine) {
            None => Err(absent(Action::EXEC)),
            Some((state, _)) if state != "running" => Ok(RunReply::NotRunning {
                state: MachineState::from_word(state),
            }),
            Some(_) => {
                let reply = held
                    .script
                    .iter()
                    .find(|(needle, _)| line.contains(needle.as_str()))
                    .map(|(_, r)| r.clone())
                    .unwrap_or(Reply::Ran {
                        status: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    });
                match reply {
                    Reply::Ran {
                        status,
                        stdout,
                        stderr,
                    } => Ok(RunReply::Ran(ExecSession::from(RunOutput {
                        status,
                        stdout: stdout.into_bytes(),
                        stderr: stderr.into_bytes(),
                        truncated: false,
                    }))),
                    Reply::Fails(why) => Err(ProviderError::Failed {
                        reason: sw_compute::reason::SW_PROVIDER_FAILED,
                        message: why,
                    }),
                }
            }
        };
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        _: &'a LookupContext,
        _: &'a RunRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let observation = self.observation();
        Box::pin(async move { Ok(Disposition::Unknown { observation }) })
    }
}

impl Captures for World {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        match request {
            CaptureRequest::Restore { capture, .. } | CaptureRequest::Retire { capture, .. }
                if capture.0 == "unplanned" =>
            {
                Err(ProviderError::refused(
                    sw_compute::reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    Action::RESTORE,
                    "the capture unplanned cannot be planned",
                ))
            }
            CaptureRequest::Capture { .. }
            | CaptureRequest::Retire { .. }
            | CaptureRequest::Restore { .. } => Ok(()),
        }
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        if self.held().unsealable {
            return None;
        }
        capture
            .get("capture")
            .and_then(Value::as_str)
            .map(|c| CaptureId(c.to_owned()))
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let mut held = self.held();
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
                None => Err(absent(Action::CHECKPOINT)),
            },
            CaptureRequest::Restore {
                capture,
                into: RestoreInto::InPlace { resource, .. },
            } => match held.machines.get_mut(resource) {
                Some((state, generation)) if state == "stopped" => {
                    *generation += 1;
                    Ok(CaptureReceipt {
                        action: Action::RESTORE,
                        capture: capture.clone(),
                        resource: Self::resource(resource, state, *generation),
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
            CaptureRequest::Restore {
                capture,
                into: RestoreInto::New { name, .. },
            } => {
                if held.machines.contains_key(name) && held.made.get(name) != Some(&op.key) {
                    Err(ProviderError::refused(
                        sw_compute::reason::SW_PROVIDER_RESOURCE_EXISTS,
                        Action::RESTORE,
                        "the name is held",
                    ))
                } else {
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
            }
        };
        if let Ok(receipt) = &answer {
            held.captures
                .insert(op.attempt.operation.to_string(), receipt.clone());
        }
        Box::pin(async move { answer })
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        let held = self.held();
        let kept = held
            .captures
            .get(&at.attempt.operation.to_string())
            .map(|r| r.receipt(&self.instance()));
        let (action, capture, name) = match request {
            CaptureRequest::Capture { resource, .. } => {
                (Action::CHECKPOINT, "capture-9".to_owned(), resource.clone())
            }
            CaptureRequest::Restore {
                capture,
                into: RestoreInto::InPlace { resource, .. },
            } => (Action::RESTORE, capture.0.clone(), resource.clone()),
            CaptureRequest::Restore {
                capture,
                into: RestoreInto::New { name, .. },
            } => (Action::RESTORE, capture.0.clone(), name.clone()),
            CaptureRequest::Retire { capture, resource } => {
                (Action::RETIRE, capture.0.clone(), resource.clone())
            }
        };
        let now = held.machines.get(&name).map(|(s, g)| {
            CaptureReceipt {
                action,
                capture: CaptureId(capture),
                resource: Self::resource(&name, s, *g),
                repeated: true,
                native: json!({"found": name}),
            }
            .receipt(&self.instance())
        });
        let answer = self.lookup(held.answer, kept, now);
        Box::pin(async move { answer })
    }

    fn export<'a>(
        &'a self,
        _: &'a OperationContext,
        capture: &'a Value,
        into: &'a Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        Box::pin(async move {
            std::fs::write(into, capture.to_string()).map_err(|e| ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: e.to_string(),
            })?;
            Ok(ExportedCapture {
                format: "test-bytes".into(),
            })
        })
    }

    fn import<'a>(
        &'a self,
        _: &'a OperationContext,
        from: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        let named = from
            .parent()
            .and_then(Path::file_name)
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Box::pin(async move {
            Ok(ImportedCapture {
                from: format!("imported-{named}"),
            })
        })
    }
}

impl Ready for World {
    fn steps(&self) -> Vec<String> {
        vec![format!("{}-runtime", self.id), format!("{}-disk", self.id)]
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        let holds = self.held().holding.contains(step);
        Box::pin(async move {
            if step.ends_with("-disk") && !holds {
                return Err(ProviderError::Failed {
                    reason: sw_compute::reason::SW_PROVIDER_FAILED,
                    message: "the disk check could not run".into(),
                });
            }
            Ok(ReadinessReading {
                holds,
                detail: format!("{step} read"),
                fix: (!holds).then(|| format!("fix {step}")),
            })
        })
    }
}

/// The program's stages as `forge host runtime lifecycle` plans them, scripted in memory.
impl Provisioner for World {
    fn plan(&self, request: &LifecycleRequest) -> Result<Vec<Stage>, ProviderError> {
        let provision = [
            Stage::Database,
            Stage::Credentials,
            Stage::Companion,
            Stage::Services,
        ];
        Ok(match request.operation {
            LifecycleKind::Create => std::iter::once(Stage::Machine).chain(provision).collect(),
            LifecycleKind::Provision => provision.to_vec(),
            LifecycleKind::Refresh if request.machine == "base" => vec![Stage::Base],
            LifecycleKind::Refresh => vec![Stage::Repositories],
        })
    }

    fn run_stage<'a>(
        &'a self,
        _: &'a OperationContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageReport, ProviderError>> {
        let mut held = self.held();
        let answer = if held.stage_fails {
            Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!("forge host runtime lifecycle run {stage} exited 3: it broke"),
            })
        } else {
            if stage == Stage::Machine {
                held.machines
                    .insert(request.machine.clone(), ("running".into(), 1));
            }
            held.placed
                .insert((request.machine.clone(), stage.as_str().to_owned()));
            let mut result = Map::new();
            result.insert("machine".into(), json!(request.machine));
            result.insert("branch".into(), json!(request.branch));
            if stage == Stage::Repositories {
                result.insert("repositories".into(), json!(["frontend"]));
            }
            Ok(StageReport {
                stage,
                ran: stage != Stage::Database,
                result,
            })
        };
        Box::pin(async move { answer })
    }

    fn lookup_stage<'a>(
        &'a self,
        _: &'a LookupContext,
        request: &'a LifecycleRequest,
        stage: Stage,
    ) -> EffectFuture<'a, Result<StageLookup, ProviderError>> {
        let held = self.held();
        let placed = held
            .placed
            .contains(&(request.machine.clone(), stage.as_str().to_owned()));
        let answer = match held.answer {
            Answer::Fails => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "the lookup could not run".into(),
            }),
            Answer::Done => Ok(true),
            Answer::Kept => Ok(placed),
            Answer::Absent | Answer::Unknown | Answer::Pending => Ok(false),
        }
        .map(|found| {
            if found {
                let mut result = Map::new();
                result.insert("machine".into(), json!(request.machine));
                result.insert("branch".into(), json!(request.branch));
                StageLookup::InPlace {
                    report: StageReport {
                        stage,
                        ran: true,
                        result,
                    },
                }
            } else {
                StageLookup::Absent {
                    read: format!("no {stage} stage in place on {}", request.machine),
                }
            }
        });
        Box::pin(async move { answer })
    }

    fn delete<'a>(
        &'a self,
        _: &'a OperationContext,
        machine: &'a str,
        force: bool,
    ) -> EffectFuture<'a, Result<Deleted, ProviderError>> {
        let mut held = self.held();
        let answer = match held.machines.get(machine) {
            Some((state, _)) if state == "running" && !force => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: format!("{machine} has work that would be lost"),
            }),
            found => {
                let deleted = found.is_some();
                held.machines.remove(machine);
                Ok(Deleted {
                    machine: machine.to_owned(),
                    deleted,
                    credentials_removed: force,
                    observed: false,
                })
            }
        };
        Box::pin(async move { answer })
    }

    fn absent<'a>(&'a self, machine: &'a str) -> EffectFuture<'a, Result<bool, ProviderError>> {
        let held = self.held();
        let answer = match held.answer {
            Answer::Fails => Err(ProviderError::Failed {
                reason: sw_compute::reason::SW_PROVIDER_FAILED,
                message: "forge host runtime lifecycle absent exited 1: no route".into(),
            }),
            _ => Ok(!held.machines.contains_key(machine)),
        };
        Box::pin(async move { answer })
    }
}

pub(crate) fn factory(kind: &str, class: ProviderClass) -> Factory {
    Factory {
        kind: ProviderKind::new(kind).expect("a kind"),
        schema: SchemaDoc::parse(r#"{"type":"object"}"#).expect("a schema"),
        verbs: BTreeSet::new(),
        class,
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
    }
}

/// The three instances, as their worlds serve them.
pub(crate) struct Worlds {
    pub(crate) local: Arc<World>,
    pub(crate) fc: Arc<World>,
    pub(crate) bare: Arc<World>,
    pub(crate) plain: Arc<World>,
}

impl Worlds {
    pub(crate) fn new() -> Self {
        Self {
            local: World::new(
                "local",
                &[
                    ("int-1", "stopped"),
                    ("int-2", "running"),
                    ("int-3", "broken"),
                    ("fenced", "stopped"),
                    ("int-0001", "stopped"),
                ],
            ),
            fc: World::new(
                "fc",
                &[
                    ("int-7", "stopped"),
                    ("int-8", "running"),
                    ("base", "stopped"),
                    ("int-0001", "stopped"),
                ],
            ),
            bare: World::new("bare", &[]),
            plain: World::new("plain", &[("int-20", "stopped")]),
        }
    }

    /// The family composed over the three instances as forged composes it: the host's name,
    /// an idle timeout, `fc`'s managed guests and lifecycle program.
    pub(crate) fn compose(&self) -> Composition {
        let mut composer = Composer::new();
        self.register_into(&mut composer);
        composer.compose(1).expect("the composition")
    }

    pub(crate) fn register_into(&self, composer: &mut Composer) {
        let local = crate::harness::FakeCloud::new()
            .with_inventory(self.local.clone())
            .with_allocator(self.local.clone())
            .with_lifecycle(self.local.clone())
            .with_captures(self.local.clone())
            .with_executor(self.local.clone())
            .into_instance("local", &factory("test", ProviderClass::EvidenceOnly));
        let chain = sw_kernel::Chain::new(["swd", "firecracker"]).expect("a chain");
        let fc = crate::harness::FakeCloud::new()
            .with_inventory(self.fc.clone())
            .with_lifecycle(self.fc.clone())
            .with_captures(self.fc.clone())
            .with_executor(self.fc.clone())
            .with_ready(self.fc.clone())
            .into_instance(
                "fc",
                &factory("firecracker", ProviderClass::Authoritative { chain }),
            );
        let bare = crate::harness::FakeCloud::new()
            .with_ready(self.bare.clone())
            .into_instance("bare", &factory("bare", ProviderClass::EvidenceOnly));
        let mut channelled = factory("plain", ProviderClass::EvidenceOnly);
        channelled.constraints.channel = true;
        let plain = crate::harness::FakeCloud::new()
            .with_inventory(self.plain.clone())
            .with_allocator(self.plain.clone())
            .with_lifecycle(self.plain.clone())
            .into_instance("plain", &channelled);
        let fc_id = fc.id.clone();
        composer.instance(local);
        composer.instance(fc);
        composer.instance(bare);
        composer.instance(plain);
        let program = Program {
            provisioner: self.fc.clone(),
            ready: Some(Arc::new(ProgramStep)),
        };
        register_with_durability(
            composer,
            &Settings {
                host: "gate".into(),
                idle_timeout: Some(SignedDuration::from_mins(30)),
                managed_guests: [fc_id.clone()].into(),
                idle_probe: BTreeSet::new(),
                programs: [(fc_id, program)].into(),
                profiles: Default::default(),
                channels: Some(Arc::new(Directories)),
                terminals: None,
                forwarder: None,
                resizer: None,
                hostdir: None,
            },
            &ContextOptions::default(),
            &DurabilityOptions {
                designated_reaper: true,
                provider_reap_qualifications: [(
                    InstanceId::new("local").expect("id"),
                    ProviderReapQualification::qualified(),
                )]
                .into(),
                owner_liveness: Some(Arc::new(|_, _| {
                    sw_family_machines::reap::OwnerLiveness::Dead {
                        last_heartbeat: Some(Timestamp::UNIX_EPOCH),
                    }
                })),
                ..DurabilityOptions::default()
            },
        )
        .expect("the family registers");
        composer.fold(crate::harness::claims_view_decl());
    }
}

impl Default for Worlds {
    fn default() -> Self {
        Self::new()
    }
}

/// The broker channel directories: one for each Operation that makes a machine, except a
/// machine named `nochannel`, whose directory cannot be made.
#[derive(Debug)]
pub(crate) struct Directories;

impl sw_family_machines::Channels for Directories {
    fn directory(
        &self,
        instance: &InstanceId,
        machine: &str,
        operation: sw_kernel::OperationId,
    ) -> Result<String, String> {
        if machine == "nochannel" {
            Err("permission denied".into())
        } else {
            Ok(format!("/channels/{instance}/{machine}/{operation}"))
        }
    }
}

/// The lifecycle program's own readiness step.
pub(crate) struct ProgramStep;

impl Ready for ProgramStep {
    fn steps(&self) -> Vec<String> {
        vec!["fc-lifecycle".into()]
    }

    fn check<'a>(
        &'a self,
        step: &'a str,
    ) -> EffectFuture<'a, Result<ReadinessReading, ProviderError>> {
        Box::pin(async move {
            Ok(ReadinessReading {
                holds: true,
                detail: format!("{step}: stages run through forge"),
                fix: None,
            })
        })
    }
}

/// Every capability the family registers, by name.
pub(crate) const CAPABILITIES: [&str; 49] = [
    "build.plan.v1",
    "build.records.observe.v1",
    "build.run.v1",
    "diagnosis.network.v1",
    "facts.observe.v1",
    "inventory.observe.v1",
    "inventory.poll.v1",
    "machine.adopt.v1",
    "machine.checkpoint.export.v1",
    "machine.checkpoint.import.v1",
    "machine.checkpoint.read.v1",
    "machine.checkpoint.retire.v1",
    "machine.checkpoint.v1",
    "machine.create.v1",
    "machine.delete.v1",
    "machine.exec.v1",
    "machine.fork.undo.v1",
    "machine.fork.v1",
    "machine.forward.v1",
    "machine.idle-sweep.v1",
    "machine.provision.v1",
    "machine.reap.v1",
    "machine.refresh.v1",
    "machine.resize.v1",
    "machine.revert.v1",
    "machine.service.ensure.v1",
    "machine.service.inspect.v1",
    "machine.service.ready.v1",
    "machine.service.stop.v1",
    "machine.stage.base.v1",
    "machine.stage.build.v1",
    "machine.stage.companion.v1",
    "machine.stage.credentials.v1",
    "machine.stage.database.v1",
    "machine.stage.identity.v1",
    "machine.stage.machine.v1",
    "machine.stage.repositories.v1",
    "machine.stage.retire.v1",
    "machine.stage.revert.v1",
    "machine.stage.services.v1",
    "machine.stage.stack.v1",
    "machine.start.v1",
    "machine.stop.v1",
    "machine.transfer.plan.v1",
    "machine.transfer.resume.v1",
    "machine.transfer.v1",
    "machine.url.v1",
    "readiness.check.machine.v1",
    "test.run.v1",
];

/// The family's declarations in `composition`, sorted by name: every one that is not the
/// kernel's own.
pub(crate) fn family(composition: &Composition) -> Vec<&CapabilityDecl> {
    let mut decls: Vec<&CapabilityDecl> = composition
        .registry
        .decls()
        .map(|d| &**d)
        .filter(|d| !d.name.as_str().starts_with("kernel."))
        .collect();
    decls.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    decls
}

/// Writes `text` to `tests/<file>` when blessing, else compares it with what is there,
/// delegating to `sw_golden::bless_or_compare` (which refuses blessing in CI).
pub(crate) fn golden_text(file: &str, text: &str, what: &str) {
    let rel = format!("tests/{file}");
    let label = format!("the machines family's {what}");
    sw_golden::bless_or_compare(env!("CARGO_MANIFEST_DIR"), &rel, text, &label);
}

/// Writes `value` pretty-printed to `tests/<file>` when blessing, else compares it with what is there.
pub(crate) fn golden(file: &str, value: &Value, what: &str) {
    let mut text = serde_json::to_string_pretty(value).expect("the snapshot");
    text.push('\n');
    golden_text(file, &text, what);
}

/// Canonical SHA-256 hex digest (`sha256:<64 hex>`) of a JSON value with object keys sorted.
pub(crate) fn canonical_sha256(value: &Value) -> String {
    use sha2::{Digest, Sha256};

    fn canonicalize(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.clone(), canonicalize(val));
                }
                Value::Object(sorted.into_iter().collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
            other => other.clone(),
        }
    }

    let bytes = serde_json::to_vec(&canonicalize(value)).expect("canonical json");
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Serializes a JSON value as a single compact line (with sorted keys).
pub(crate) fn compact_line(value: &Value) -> String {
    serde_json::to_string(value).expect("compact json")
}

/// A child's outcome as a composite's own effect reads it.
pub(crate) fn child(
    key: &str,
    capability: &str,
    state: TerminalKind,
    output: Value,
) -> ChildOutcome {
    ChildOutcome {
        key: IntentKey::new(key).expect("a key"),
        operation: OperationId::from_parts(Timestamp::UNIX_EPOCH, 11),
        capability: CapabilityName::new(capability).expect("a name"),
        state,
        output: output.as_object().cloned().unwrap_or_default(),
        summary: format!("the {key} child's summary"),
        error: None,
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

pub(crate) fn ran(stdout: &str) -> Reply {
    Reply::Ran {
        status: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    }
}
