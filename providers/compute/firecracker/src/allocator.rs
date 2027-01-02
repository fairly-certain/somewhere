//! Verbs 2 and 8, allocate and delete, for Firecracker machines over `sw-machined`'s
//! private socket (`provisioning-on-verbs.md`, decision 3):
//!
//! - **Allocate.** Clones the currently published application base (`GET /v1/application-base`,
//!   then `POST /v1/application-bases/{publication_id}/clones`) under the attempt's
//!   [`request_id`], binds an optional broker channel, and leaves the machine stopped.
//! - **Delete.** Retires a stopped or broken machine (`POST /v1/machines/{id}/destroy`) at
//!   the Generation the caller read.
//! - **Reconcile.** A create looks up the attempt's `request_id` in `/v1/generation-clones`;
//!   a delete checks whether the machine at the requested Generation is gone from inventory.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sw_compute::{
    Action, AllocationPlan, AllocationReceipt, AllocationRequest, Allocator, AttemptKey,
    LookupContext, MachineState, OperationContext, Platform, ProviderError, ProviderRefusal,
    Resource, ResourceGeneration, ResourceId, Standing, Verb, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, Observation as KernelObservation};

use crate::client::RuntimeError;
use crate::instance::{Firecracker, generation, request_id, resource, state};
use crate::wire::{
    CloneStage, DestroyRequest, GenerationCloneExt as _, PublicationCloneRequest, StatusExt as _,
};

const ID_PREFIX: &str = "res_firecracker_";
const DEFAULT_CPUS: u32 = 8;
const DEFAULT_MEMORY_MIB: u32 = 12_288;

fn unread(e: RuntimeError) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: e.to_string(),
    }
}

fn named(key: &AttemptKey) -> String {
    format!("machine-{}", &key.as_str()[..12])
}

fn gone(name: &str, id: &ResourceId, generation: ResourceGeneration) -> Resource {
    Resource {
        id: id.clone(),
        name: name.to_owned(),
        external_id: None,
        generation,
        state: MachineState::Broken {
            native: "deleted".into(),
        },
        platform: Platform {
            os: "linux".into(),
            arch: String::new(),
        },
        memory_mib: None,
        actions: BTreeSet::new(),
        idle_since: None,
        provenance: None,
        channel: None,
        address: None,
        metadata: Default::default(),
    }
}

impl Firecracker {
    fn plan_allocation(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        match &request {
            AllocationRequest::Create { name, spec, .. } => {
                let target = name.as_deref().unwrap_or("");
                if target == "base" {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        "base is the published application base; use machine.refresh.v1 to rebuild it",
                    )
                    .action(Action::CREATE)
                    .resource("base")
                    .constraint("create: a machine name other than base")
                    .into());
                }
                if let Some(source) = &spec.source
                    && source != "base"
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!(
                            "firecracker allocates from the published base only, not {source:?}"
                        ),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("source: base")
                    .into());
                }
                if let Some(arch) = &spec.arch
                    && !crate::constraints().architectures.contains(arch)
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("{} cannot run {arch}", self.id),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("architectures: amd64, arm64")
                    .into());
                }
                if let Some(cpus) = spec.cpus
                    && !(1..=32).contains(&cpus)
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("cpus {cpus} is outside 1..=32"),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("cpus: 1 to 32")
                    .into());
                }
                if let Some(mem) = spec.memory_mib
                    && !(128..=1_048_576).contains(&mem)
                {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        format!("memory_mib {mem} is outside 128..=1048576"),
                    )
                    .action(Action::CREATE)
                    .resource(target)
                    .constraint("memory_mib: 128 to 1048576")
                    .into());
                }
                let detail = json!({
                    "name": name,
                    "cpus": spec.cpus.unwrap_or(DEFAULT_CPUS),
                    "memory_mib": spec.memory_mib.unwrap_or(DEFAULT_MEMORY_MIB),
                });
                Ok(AllocationPlan { request, detail })
            }
            AllocationRequest::Delete { id, generation } => {
                if id.0.strip_prefix(ID_PREFIX).is_none_or(str::is_empty) {
                    return Err(Self::refuse(
                        &Action::DELETE,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        &id.0,
                        format!("{} lists no machine {id}", self.id),
                    ));
                }
                Ok(AllocationPlan {
                    detail: json!({"id": id, "generation": generation}),
                    request,
                })
            }
        }
    }

    async fn apply_allocation(
        &self,
        op: &OperationContext,
        plan: AllocationPlan,
    ) -> Result<AllocationReceipt, ProviderError> {
        let action = plan.request.action();
        let deadline = op.deadline;
        if deadline.is_some_and(|d| self.clock.now() >= d) {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TIMEOUT,
                action,
                "the deadline passed before the runtime was asked",
            ));
        }
        match plan.request {
            AllocationRequest::Create {
                name,
                spec,
                metadata,
                reap_action,
                lease_until,
                ..
            } => {
                let name = name.unwrap_or_else(|| named(&op.key));
                let status = self.runtime.known(deadline).await.map_err(unread)?;
                if spec.channel.is_some() && !status.brokers() {
                    return Err(ProviderRefusal::new(
                        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                        "the runtime lists no broker-channels, so a machine cannot be given a broker channel",
                    )
                    .action(action)
                    .resource(name.as_str())
                    .constraint("channel: a runtime that serves broker-channels")
                    .into());
                }
                let ours = request_id(&op.attempt);
                let observed = self.runtime.observations(deadline).await.map_err(unread)?;
                crate::guest_version::record(&self.guest_versions, &observed.machines, true);
                self.record_exec_ids(&observed.machines);
                let clones = crate::clones_cache::load(
                    &self.cached_clones,
                    &self.runtime,
                    &self.configured,
                    &observed.machines,
                    self.clock.now(),
                    deadline,
                )
                .await
                .map_err(unread)?;
                let earlier = clones
                    .iter()
                    .find(|c| c.request.as_ref().is_some_and(|r| r.request_id == ours))
                    .cloned();
                let (clone, repeated) = match earlier {
                    Some(clone) if clone.machine.spec.name != name => {
                        return Err(Self::refuse(
                            &action,
                            reason::SW_PROVIDER_KEY_CONFLICT,
                            &name,
                            format!(
                                "attempt {} already allocated {}",
                                op.attempt.operation, clone.machine.spec.name
                            ),
                        ));
                    }
                    Some(clone) if clone.clone_stage() == CloneStage::Ready => (clone, true),
                    Some(clone) if clone.clone_stage() == CloneStage::Unknown => {
                        return Err(ProviderError::OutcomeUnknown {
                            action,
                            operation: op.attempt.operation,
                            cause: format!(
                                "clone {} under request {ours} reports unrecognised stage {:?}",
                                clone.id, clone.stage
                            ),
                        });
                    }
                    _ => {
                        let captures = if status.captures().is_ok() {
                            self.runtime
                                .captures(deadline)
                                .await
                                .map_err(unread)?
                                .into_iter()
                                .filter(|c| self.ours(c))
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let found = crate::members::with_copies(
                            &self.configured,
                            observed.machines,
                            &clones,
                            &captures,
                        )
                        .map_err(|e| unread(RuntimeError::Inconsistent(e)))?
                        .into_iter()
                        .find(|m| m.observation.machine.spec.name == name);
                        let standing = found.as_ref().map_or(Standing::Unlisted, |m| {
                            Standing::Listed(state(&m.observation.state))
                        });
                        Verb::Allocate.admit(&name, &standing)?;
                        let head = self
                            .runtime
                            .application_base(deadline)
                            .await
                            .map_err(unread)?;
                        let Some(publication) = head.publication else {
                            return Err(ProviderRefusal::new(
                                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                                "no published application base exists on this host; run sw machine refresh base first",
                            )
                            .action(action)
                            .resource(name.as_str())
                            .constraint("application_base: a published base")
                            .into());
                        };
                        let made = self
                            .runtime
                            .clone_publication(
                                &PublicationCloneRequest {
                                    publication_id: publication.id.clone(),
                                    request_id: ours.clone(),
                                    name: name.clone(),
                                    cpus: spec.cpus.unwrap_or(DEFAULT_CPUS),
                                    memory_mib: spec.memory_mib.unwrap_or(DEFAULT_MEMORY_MIB),
                                },
                                deadline,
                            )
                            .await
                            .map_err(|e| Self::effect(op, &action, &name, e))?;
                        crate::clones_cache::record_clone(&self.cached_clones, &made);
                        (made, false)
                    }
                };
                self.record_exec_id(&name, &clone.machine.id);
                if !repeated {
                    if let Some(channel) = &spec.channel {
                        self.runtime
                            .bind_channel(&clone.machine.id, channel, deadline)
                            .await
                            .map_err(|e| Self::effect(op, &action, &name, e))?;
                    }
                } else {
                    self.bind(op, &action, &name, &spec, deadline).await?;
                }
                let after = self
                    .find_single_with_status(&status, &name, Some(&clone.machine.id), deadline)
                    .await
                    .map_err(|e| ProviderError::OutcomeUnknown {
                        action: action.clone(),
                        operation: op.attempt.operation,
                        cause: format!("the allocation answered and the read after it failed: {e}"),
                    })?
                    .ok_or_else(|| ProviderError::OutcomeUnknown {
                        action: action.clone(),
                        operation: op.attempt.operation,
                        cause: format!("{} does not list {name} after its allocation", self.id),
                    })?;
                self.record_machine_metadata(
                    &name,
                    &after.observation.machine.id,
                    Self::merge_machine_metadata(&metadata, reap_action, lease_until),
                )?;
                Ok(AllocationReceipt {
                    action,
                    resource: self.resource_of(&after),
                    repeated,
                    native: json!({
                        "clone": clone.id,
                        "publication_id": clone.publication_id,
                        "machine_id": clone.machine.id,
                        "request_id": ours,
                    }),
                })
            }
            AllocationRequest::Delete {
                id,
                generation: read,
            } => {
                let Some(name) = id.0.strip_prefix(ID_PREFIX).filter(|n| !n.is_empty()) else {
                    return Err(Self::refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        &id.0,
                        format!("{} lists no machine {id}", self.id),
                    ));
                };
                let status = self.runtime.known(deadline).await.map_err(unread)?;
                let Some(member) = self
                    .find_single_with_status(&status, name, None, deadline)
                    .await
                    .map_err(unread)?
                else {
                    return Err(Self::refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_ABSENT,
                        name,
                        format!("{} lists no machine {name}", self.id),
                    ));
                };
                let current = generation(&member.observation);
                if current != read {
                    return Err(Self::refuse(
                        &action,
                        reason::SW_PROVIDER_TARGET_CHANGED,
                        name,
                        format!(
                            "{name} is at Generation {current}, not the {read} the request read"
                        ),
                    ));
                }
                let res = resource(&member);
                Verb::Delete.admit(name, &Standing::Listed(res.state.clone()))?;
                let ours = request_id(&op.attempt);
                let teardown = self
                    .workspace
                    .begin_teardown(&member.observation.machine.id);
                let receipt = self
                    .runtime
                    .destroy(
                        &member.observation.machine.id,
                        &DestroyRequest {
                            request_id: ours.clone(),
                            force: false,
                        },
                        deadline,
                    )
                    .await
                    .map_err(|e| Self::effect(op, &action, name, e))?;
                drop(teardown);
                self.workspace.evict(&member.observation.machine.id);
                crate::clones_cache::evict_machine(
                    &self.cached_clones,
                    &member.observation.machine.id,
                );
                self.forget_exec_id(name);
                self.forget_machine_metadata(name)?;
                Ok(AllocationReceipt {
                    action,
                    resource: res,
                    repeated: false,
                    native: json!({
                        "machine_id": receipt.retirement.machine.id,
                        "request_id": receipt.retirement.request_id,
                        "force": receipt.force,
                    }),
                })
            }
        }
    }

    async fn reconcile_allocation(
        &self,
        at: &LookupContext,
        request: &AllocationRequest,
    ) -> Result<Disposition, ProviderError> {
        let action = request.action();
        let observation = |native: Value| KernelObservation {
            provider: self.id.to_string(),
            native,
        };
        let status = self.runtime.known(None).await.map_err(unread)?;
        match request {
            AllocationRequest::Create {
                name,
                spec,
                metadata,
                reap_action,
                lease_until,
                ..
            } => {
                let name = name.clone().unwrap_or_else(|| named(&at.key));
                let ours = request_id(&at.attempt);
                let clones = self.runtime.generation_clones(None).await.map_err(unread)?;
                let Some(found) = clones
                    .into_iter()
                    .find(|c| c.request.as_ref().is_some_and(|r| r.request_id == ours))
                else {
                    return Ok(match status.registry_id {
                        Some(registry) => Disposition::absent(
                            observation(json!({
                                "machine": name,
                                "request_id": ours,
                                "registry": registry,
                                "listed": false,
                            })),
                            format!(
                                "runtime registry {registry} holds no clone under request {ours}"
                            ),
                        ),
                        None => Disposition::Unknown {
                            observation: observation(json!({
                                "machine": name,
                                "request_id": ours,
                                "listed": false,
                            })),
                        },
                    });
                };
                let native = json!({
                    "clone": found.id,
                    "stage": found.stage,
                    "machine_id": found.machine.id,
                });
                match found.clone_stage() {
                    CloneStage::Ready => {}
                    CloneStage::Preparing
                    | CloneStage::IdentityPreparing
                    | CloneStage::IdentityReboot
                    | CloneStage::Activating
                    | CloneStage::Stopping => {
                        return Ok(Disposition::absent(
                            observation(native),
                            format!(
                                "clone {} under request {ours} rests unfinished with no request driving it",
                                found.id
                            ),
                        ));
                    }
                    CloneStage::Unknown => {
                        return Ok(Disposition::Unknown {
                            observation: observation(native),
                        });
                    }
                }
                let Some(member) = self.find(&name, None).await.map_err(unread)? else {
                    return Ok(Disposition::Unknown {
                        observation: observation(native),
                    });
                };
                if let Some(early) = self.check_reconciled_clone(
                    &member,
                    &found.id,
                    &found.machine.id,
                    &ours,
                    spec,
                    native.clone(),
                ) {
                    return Ok(early);
                }
                self.record_machine_metadata_if_missing(
                    &name,
                    &found.machine.id,
                    Self::merge_machine_metadata(metadata, *reap_action, *lease_until),
                )?;
                let receipt = AllocationReceipt {
                    action,
                    resource: self.resource_of(&member),
                    repeated: true,
                    native: native.clone(),
                };
                Ok(Disposition::Completed {
                    outcome: receipt.receipt(&self.id),
                    observation: observation(native),
                })
            }
            AllocationRequest::Delete {
                id,
                generation: read,
            } => {
                let Some(name) = id.0.strip_prefix(ID_PREFIX).filter(|n| !n.is_empty()) else {
                    return Ok(Disposition::Unknown {
                        observation: observation(json!({"id": id, "listed": false})),
                    });
                };
                let found = self.find(name, None).await.map_err(unread)?;
                match found {
                    None => {
                        self.forget_machine_metadata(name)?;
                        let native = json!({"machine": name, "deleted": true});
                        let receipt = AllocationReceipt {
                            action,
                            resource: gone(name, id, *read),
                            repeated: true,
                            native: native.clone(),
                        };
                        Ok(Disposition::Completed {
                            outcome: receipt.receipt(&self.id),
                            observation: observation(native),
                        })
                    }
                    Some(member) if generation(&member.observation) != *read => {
                        self.forget_machine_metadata_unless_id(
                            name,
                            &member.observation.machine.id,
                        )?;
                        let native = json!({
                            "machine": name,
                            "generation": generation(&member.observation),
                            "replaced": true,
                        });
                        let receipt = AllocationReceipt {
                            action,
                            resource: gone(name, id, *read),
                            repeated: true,
                            native: native.clone(),
                        };
                        Ok(Disposition::Completed {
                            outcome: receipt.receipt(&self.id),
                            observation: observation(native),
                        })
                    }
                    Some(member) => Ok(Disposition::absent_from_state(
                        observation(json!({
                            "machine": name,
                            "state": member.observation.state,
                            "generation": read,
                        })),
                        format!("{} still lists {name} at Generation {read}", self.id),
                    )),
                }
            }
        }
    }
}

impl Allocator for Firecracker {
    fn plan(&self, request: AllocationRequest) -> Result<AllocationPlan, ProviderError> {
        self.plan_allocation(request)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        plan: AllocationPlan,
    ) -> EffectFuture<'a, Result<AllocationReceipt, ProviderError>> {
        Box::pin(self.apply_allocation(op, plan))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a AllocationRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.reconcile_allocation(at, request))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use sw_compute::{Clock, HttpRequest, HttpResponse, InstanceId, ManualClock, Spec, UnixHttp};
    use sw_kernel_types::{CapabilityName, DaemonId, DaemonIdentity, OperationId, RestartCount};

    use super::*;
    use crate::client::Runtime;
    use crate::guest::GuestChannel;

    #[derive(Debug, Default)]
    struct FakeRuntime {
        requests: Mutex<Vec<(String, String)>>,
        machines: Mutex<BTreeMap<String, Value>>,
        clones: Mutex<Vec<Value>>,
        publication: Mutex<Option<String>>,
    }

    impl FakeRuntime {
        fn with_base(pub_id: &str) -> Arc<Self> {
            Arc::new(Self {
                publication: Mutex::new(Some(pub_id.into())),
                ..Default::default()
            })
        }

        fn reply(&self, req: &HttpRequest) -> HttpResponse {
            self.requests
                .lock()
                .unwrap()
                .push((req.method.clone(), req.path.clone()));
            let ok = |v: Value| HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&v).unwrap(),
            };
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/v1/status") => ok(json!({
                    "protocol": 1,
                    "registry_schema": 72,
                    "registry_id": "reg01",
                    "capabilities": [
                        "machine-observations",
                        "complete-generation-clones",
                        "cold-machine-lifecycle",
                        "paged-launch-history",
                        "machine-captures",
                        "disk-generation-retirement",
                        "broker-channels"
                    ]
                })),
                ("GET", "/v1/observations") => {
                    let machines: Vec<Value> =
                        self.machines.lock().unwrap().values().cloned().collect();
                    ok(json!({
                        "started_at": "2026-11-21T10:00:00Z",
                        "completed_at": "2026-11-21T10:00:00Z",
                        "machines": machines
                    }))
                }
                ("GET", "/v1/generation-clones") => ok(json!(self.clones.lock().unwrap().clone())),
                ("GET", "/v1/captures") => ok(json!([])),
                ("GET", "/v1/application-base") => {
                    let pub_id = self.publication.lock().unwrap().clone();
                    ok(match pub_id {
                        Some(id) => json!({"publication": {"id": id}}),
                        None => json!({}),
                    })
                }
                ("POST", path)
                    if path.starts_with("/v1/application-bases/") && path.ends_with("/clones") =>
                {
                    let body: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                    let name = body["name"].as_str().unwrap().to_owned();
                    let pub_id = body["publication_id"].as_str().unwrap().to_owned();
                    let req_id = body["request_id"].as_str().unwrap().to_owned();
                    let machine_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
                    let cand_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
                    let gen_id = "cccccccccccccccccccccccccccccccc";
                    let machine = json!({
                        "id": machine_id,
                        "created_at": "2026-11-21T10:00:00Z",
                        "architecture": "amd64",
                        "guest_user": "dev",
                        "spec": {
                            "name": name,
                            "memory_mib": body["memory_mib"],
                            "cpus": body["cpus"],
                            "purpose": "generation-clone"
                        }
                    });
                    let clone = json!({
                        "id": "dddddddddddddddddddddddddddddddd",
                        "stage": "ready",
                        "publication_id": pub_id,
                        "candidate_id": cand_id,
                        "source": {
                            "id": gen_id,
                            "machine": {
                                "id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                                "created_at": "2026-11-21T09:00:00Z",
                                "architecture": "amd64",
                                "spec": {"name": "source", "image_sha256": ""}
                            },
                            "layout": {
                                "id": "layout-1",
                                "machine_id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                                "actor_uid": 1000,
                                "request_id": req_id,
                                "storage": {"layout": 2, "machine_id": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "volumes": []},
                                "published_at": "2026-11-21T09:00:00Z"
                            },
                            "actor_uid": 1000,
                            "request_id": req_id,
                            "stage": "ready",
                            "snapshots": [],
                            "created_at": "2026-11-21T09:00:00Z",
                            "updated_at": "2026-11-21T09:00:00Z"
                        },
                        "machine": machine,
                        "request": {"request_id": req_id}
                    });
                    self.clones.lock().unwrap().push(clone.clone());
                    self.machines.lock().unwrap().insert(
                        name,
                        json!({"machine": machine, "state": "stopped", "desired": "stopped"}),
                    );
                    ok(clone)
                }
                ("POST", path) if path.ends_with("/destroy") => {
                    let body: Value = serde_json::from_slice(req.body.as_deref().unwrap()).unwrap();
                    let req_id = body["request_id"].as_str().unwrap().to_owned();
                    let removed = self.machines.lock().unwrap().pop_first().unwrap().1;
                    ok(json!({
                        "retirement": {
                            "machine": removed["machine"],
                            "request_id": req_id
                        },
                        "force": false
                    }))
                }
                _ => HttpResponse {
                    status: 404,
                    headers: Vec::new(),
                    body: serde_json::to_vec(&json!({"code": "not-found", "message": req.path}))
                        .unwrap(),
                },
            }
        }
    }

    impl UnixHttp for FakeRuntime {
        fn request<'a>(
            &'a self,
            request: HttpRequest,
        ) -> EffectFuture<'a, Result<HttpResponse, sw_compute::ProcessError>> {
            let reply = self.reply(&request);
            Box::pin(async move { Ok(reply) })
        }
    }

    fn fc(http: Arc<FakeRuntime>, clock: Arc<ManualClock>) -> Firecracker {
        Firecracker {
            id: InstanceId::new("local").unwrap(),
            runtime: Runtime::new(http, PathBuf::from("/fake.sock"), clock.clone()),
            clock: clock.clone(),
            configured: BTreeSet::new(),
            guest: GuestChannel {
                socket: PathBuf::from("/fake.sock"),
            },
            generation: std::sync::Mutex::new(None),
            runtime_known: std::sync::atomic::AtomicBool::new(false),
            exec_ids: std::sync::Mutex::new(std::collections::HashMap::new()),
            guest_versions: std::sync::Mutex::new(std::collections::HashMap::new()),
            cached_clones: crate::clones_cache::ClonesCache::new(),
            machine_metadata: std::sync::Mutex::new(std::collections::HashMap::new()),
            metadata_path: None,
            metadata_persist: None,
            workspace: Arc::new(crate::pool::MuxPool::new(
                Box::new(crate::pool::RuntimeDial {
                    socket: PathBuf::from("/fake.sock"),
                }),
                clock.clone(),
            )),
        }
    }

    fn op(clock: &ManualClock, seed: u128) -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                OperationId::from_parts(clock.now(), seed),
                RestartCount::ZERO,
                1,
            ),
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.create.v1").unwrap(),
            None,
        )
    }

    fn block<T>(fut: impl std::future::Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(fut);
        match fut
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("unexpected pending future"),
        }
    }

    #[test]
    fn allocate_clones_published_base_reconciles_and_deletes() {
        let clock = Arc::new(ManualClock::new("2026-11-21T10:00:00Z".parse().unwrap()));
        let fake = FakeRuntime::with_base("11111111111111111111111111111111");
        let provider = fc(fake.clone(), clock.clone());

        // Plan refuses reserved base name and out-of-range CPUs.
        assert!(
            provider
                .plan(AllocationRequest::Create {
                    name: Some("base".into()),
                    spec: Spec::default(),
                    purpose: None,
                    metadata: Default::default(),
                    ttl_seconds: None,
                    reap_action: None,
                    lease_until: None,
                })
                .is_err()
        );
        assert!(
            provider
                .plan(AllocationRequest::Create {
                    name: Some("int-1".into()),
                    spec: Spec {
                        cpus: Some(64),
                        ..Spec::default()
                    },
                    purpose: None,
                    metadata: Default::default(),
                    ttl_seconds: None,
                    reap_action: None,
                    lease_until: None,
                })
                .is_err()
        );

        let create_req = AllocationRequest::Create {
            name: Some("int-42".into()),
            spec: Spec {
                cpus: Some(8),
                memory_mib: Some(12288),
                ..Spec::default()
            },
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };
        let plan = provider.plan(create_req.clone()).unwrap();
        let create_op = op(&clock, 1);

        // Before apply, reconcile reports absent from registry.
        let before = block(provider.reconcile(&create_op.lookup(), &create_req)).unwrap();
        assert!(matches!(before, Disposition::Absent { .. }), "{before:?}");

        // Apply allocates stopped clone.
        let receipt = block(provider.apply(&create_op, plan.clone())).unwrap();
        assert_eq!(receipt.resource.name, "int-42");
        assert_eq!(receipt.resource.state, MachineState::Stopped);
        assert!(!receipt.repeated);

        // Same attempt repeats without re-cloning.
        let again = block(provider.apply(&create_op, plan)).unwrap();
        assert!(again.repeated);

        // Reconcile reports Completed.
        let after = block(provider.reconcile(&create_op.lookup(), &create_req)).unwrap();
        assert!(matches!(after, Disposition::Completed { .. }), "{after:?}");

        // Delete retires the stopped machine and reconciles Completed.
        let delete_req = AllocationRequest::Delete {
            id: receipt.resource.id.clone(),
            generation: receipt.resource.generation,
        };
        let del_plan = provider.plan(delete_req.clone()).unwrap();
        let del_op = op(&clock, 2);
        let deleted = block(provider.apply(&del_op, del_plan)).unwrap();
        assert_eq!(deleted.resource.name, "int-42");
        let del_rec = block(provider.reconcile(&del_op.lookup(), &delete_req)).unwrap();
        assert!(
            matches!(del_rec, Disposition::Completed { .. }),
            "{del_rec:?}"
        );
    }

    #[test]
    fn allocate_and_delete_reuse_clones_cache_despite_failed_historical_clones() {
        let clock = Arc::new(ManualClock::new("2026-12-08T12:00:00Z".parse().unwrap()));
        let fake = FakeRuntime::with_base("11111111111111111111111111111111");
        let failed_mid = "ffffffffffffffffffffffffffffffff";
        fake.machines.lock().unwrap().insert(
            failed_mid.into(),
            json!({
                "machine": {
                    "id": failed_mid,
                    "created_at": "2026-12-05T09:06:14Z",
                    "architecture": "amd64",
                    "guest_user": "dev",
                    "spec": {"name": "sa-pool-local-stale", "purpose": "generation-clone"}
                },
                "state": "defined",
                "desired": "stopped"
            }),
        );
        fake.clones.lock().unwrap().push(json!({
            "id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "stage": "identity-preparing",
            "error_code": "generation-clone-incomplete",
            "publication_id": "11111111111111111111111111111111",
            "candidate_id": "22222222222222222222222222222222",
            "source": {
                "id": "33333333333333333333333333333333",
                "seal_id": "44444444444444444444444444444444",
                "machine": {
                    "id": "55555555555555555555555555555555",
                    "created_at": "2026-12-05T09:00:00Z",
                    "architecture": "amd64",
                    "spec": {"name": "source", "image_sha256": "deadbeef"}
                },
                "layout": {
                    "id": "layout-1",
                    "machine_id": "55555555555555555555555555555555",
                    "actor_uid": 1000,
                    "request_id": "req-1",
                    "storage": {"layout": 2, "machine_id": "55555555555555555555555555555555", "volumes": []},
                    "published_at": "2026-12-05T09:00:00Z"
                },
                "actor_uid": 1000,
                "request_id": "req-1",
                "stage": "ready",
                "snapshots": [],
                "created_at": "2026-12-05T09:00:00Z",
                "updated_at": "2026-12-05T09:00:00Z"
            },
            "machine": {
                "id": failed_mid,
                "created_at": "2026-12-05T09:06:14Z",
                "architecture": "amd64",
                "guest_user": "dev",
                "spec": {"name": "sa-pool-local-stale", "purpose": "generation-clone"}
            }
        }));
        let provider = fc(fake.clone(), clock.clone());

        // Warm the cache once via managed(); subsequent create + find + delete must not
        // re-fetch /v1/generation-clones despite the failed historical clone (LC-10).
        let initial = block(provider.managed(None)).unwrap();
        assert!(initial.is_empty());

        let create_req = AllocationRequest::Create {
            name: Some("bench-lc-fast".into()),
            spec: Spec {
                cpus: Some(8),
                memory_mib: Some(12288),
                ..Spec::default()
            },
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };
        let plan = provider.plan(create_req).unwrap();
        let create_op = op(&clock, 10);
        let receipt = block(provider.apply(&create_op, plan)).unwrap();
        assert_eq!(receipt.resource.name, "bench-lc-fast");

        let del_plan = provider
            .plan(AllocationRequest::Delete {
                id: receipt.resource.id.clone(),
                generation: receipt.resource.generation,
            })
            .unwrap();
        let del_op = op(&clock, 11);
        block(provider.apply(&del_op, del_plan)).unwrap();

        let clone_gets = fake
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, p)| m == "GET" && p == "/v1/generation-clones")
            .count();
        assert_eq!(
            clone_gets, 1,
            "expected a single /v1/generation-clones fetch across warm + create + delete"
        );
    }

    #[test]
    fn reconcile_allocation_treats_unrecognised_clone_stage_as_unknown() {
        let clock = Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH));
        let fake = FakeRuntime::with_base("pub01");
        let attempt = sw_kernel_types::faults::attempt(
            OperationId::from_parts(clock.now(), 77),
            RestartCount::ZERO,
            1,
        );
        let ours = request_id(&attempt);
        let mid = "f".repeat(32);
        fake.clones.lock().unwrap().push(json!({
            "id": "cln_future",
            "stage": "future-unknown-stage",
            "publication_id": "pub01",
            "request": {
                "request_id": ours,
                "generation_id": "gen01",
                "name": "unknown-stage-vm",
                "cpus": 4,
                "memory_mib": 4096
            },
            "source": {
                "id": "gen01",
                "seal_id": "44444444444444444444444444444444",
                "machine": {
                    "id": "55555555555555555555555555555555",
                    "created_at": "2026-12-05T09:00:00Z",
                    "architecture": "amd64",
                    "spec": {"name": "source", "image_sha256": "deadbeef"}
                },
                "layout": {
                    "id": "lay01",
                    "machine_id": "55555555555555555555555555555555",
                    "actor_uid": 1000,
                    "request_id": "req-1",
                    "storage": {"layout": 2, "machine_id": "55555555555555555555555555555555", "volumes": []},
                    "published_at": "2026-12-05T09:00:00Z"
                },
                "actor_uid": 1000,
                "request_id": "req-1",
                "stage": "ready",
                "snapshots": [],
                "created_at": "2026-12-05T09:00:00Z",
                "updated_at": "2026-12-05T09:00:00Z"
            },
            "machine": {
                "id": mid,
                "created_at": "2026-12-05T09:06:14Z",
                "architecture": "amd64",
                "guest_user": "dev",
                "spec": {"name": "unknown-stage-vm", "purpose": "generation-clone"}
            }
        }));
        let provider = fc(fake, clock);
        let lookup = sw_compute::LookupContext::new(
            attempt,
            DaemonIdentity::alone(DaemonId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1)),
            CapabilityName::new("machine.create.v1").unwrap(),
        );
        let req = AllocationRequest::Create {
            name: Some("unknown-stage-vm".into()),
            spec: Spec::default(),
            purpose: None,
            metadata: Default::default(),
            ttl_seconds: None,
            reap_action: None,
            lease_until: None,
        };
        let disposition = block(provider.reconcile_allocation(&lookup, &req)).unwrap();
        assert!(
            matches!(disposition, Disposition::Unknown { .. }),
            "unrecognised clone stage must fail closed as Unknown (never Absent/retryable), got {disposition:?}"
        );
    }
}
