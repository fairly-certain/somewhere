//! The Firecracker kind's captures (track D, F56 and F57): verbs 6 and 7 over the runtime's
//! machine captures (`docs/runtime/recovery/machine-captures.md`). A capture is a named,
//! sealed disk generation of one stopped machine; a restore into a new machine is a
//! generation clone of it; a restore in place rolls the machine's volumes back to it; a
//! retire removes it, refused while a machine made from it stands.
//!
//! - **Keyed at the runtime.** Each write carries [`request_id`] of its attempt, which the
//!   runtime keys its record by, written before any effect and never deleted. The lookup
//!   reads that record: one that names the request is the effect, and none, read from the
//!   registry whose identity `/v1/status` reports, proves the request never reached it.
//! - **The instance's own.** A capture is named `forge/<instance>/<machine>`, so an instance
//!   never restores or retires another's: the runtime keys captures by its caller, and every
//!   daemon of the host calls as the same user.
//! - **Only where the runtime serves it.** Every call reads `/v1/status` first and refuses,
//!   before any effect, a runtime that lists no `machine-captures`, naming the feature.

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, Captures, ExportedCapture, ImportedCapture,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, Resource, ResourceGeneration,
    RestoreInto, Spec, Standing, Verb, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, Observation as KernelObservation};

use crate::client::RuntimeError;
use crate::instance::{Firecracker, generation, request_id, state};
use crate::members::Member;
use crate::wire::{
    CaptureRequest as Asked, CloneRequest, CloneStage, MachineCapture, RestoreRequest,
    RetireRequest, Status,
};

/// The constraint a runtime without captures is refused under.
const RUNTIME_CONSTRAINT: &str = "runtime: machine-captures (install the runtime that serves them)";

/// The CPUs a copy is given when its source names none.
const DEFAULT_CPUS: u32 = 2;

fn unread(e: RuntimeError) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: e.to_string(),
    }
}

impl Firecracker {
    /// The name the instance gives a capture of `machine`.
    pub(crate) fn capture_name(&self, machine: &str) -> String {
        format!("forge/{}/{machine}", self.id)
    }

    /// Whether `capture` is this instance's.
    pub(crate) fn ours(&self, capture: &MachineCapture) -> bool {
        capture.name.starts_with(&format!("forge/{}/", self.id))
    }

    /// The status, refused before any effect unless the runtime serves captures, with the
    /// registry identity an absence is read from.
    async fn capture_runtime(
        &self,
        action: &Action,
        deadline: Option<Timestamp>,
    ) -> Result<(Status, String), ProviderError> {
        let status = self.runtime.known(deadline).await.map_err(|e| {
            ProviderError::refused(
                reason::SW_PROVIDER_CONFIGURATION,
                action.clone(),
                e.to_string(),
            )
        })?;
        let registry = match status.captures() {
            Ok(registry) => registry.to_owned(),
            Err(missing) => {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!(
                        "the runtime behind {} lists no {}; install the runtime that serves machine captures",
                        self.id,
                        missing.join(", ")
                    ),
                )
                .action(action.clone())
                .constraint(RUNTIME_CONSTRAINT)
                .into());
            }
        };
        Ok((status, registry))
    }

    /// The instance's capture `id`, as the runtime lists it now.
    async fn our_capture(
        &self,
        id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<MachineCapture>, RuntimeError> {
        Ok(self
            .runtime
            .captures(deadline)
            .await?
            .into_iter()
            .find(|c| c.id == id && self.ours(c)))
    }

    /// The managed machine with the runtime ID `machine`.
    async fn member_by_id(
        &self,
        machine: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<Member>, RuntimeError> {
        Ok(self
            .managed(deadline)
            .await?
            .into_iter()
            .find(|m| m.observation.machine.id == machine))
    }

    fn absent_capture(&self, action: &Action, capture: &CaptureId) -> ProviderError {
        ProviderRefusal::new(
            reason::SW_PROVIDER_TARGET_ABSENT,
            format!("{} holds no capture {capture}", self.id),
        )
        .action(action.clone())
        .into()
    }

    /// A refusal the runtime answered, as the kind names it: a state the request does not
    /// take is unsupported with its constraint, anything else failed. Nothing ran.
    fn runtime_refusal(
        op: &OperationContext,
        action: &Action,
        name: &str,
        error: RuntimeError,
    ) -> ProviderError {
        if let RuntimeError::Refused { code, message, .. } = &error {
            let constraint = match code.as_str() {
                "capture-machine-running" => Some("a stopped machine"),
                "capture-superseded" => Some("restore in place: the machine's newest capture"),
                "capture-layout-changed" => Some("restore in place: the volumes the capture holds"),
                "capture-retained-by-machine" | "capture-retained" => {
                    Some("retire: no machine made from the capture stands")
                }
                _ => None,
            };
            if let Some(constraint) = constraint {
                return ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("{code}: {message}"),
                )
                .action(action.clone())
                .resource(name)
                .constraint(constraint)
                .into();
            }
        }
        Self::effect(op, action, name, error)
    }

    fn native(&self, capture: &MachineCapture, registry: &str) -> Value {
        json!({
            "capture": capture.id,
            "name": capture.name,
            "machine_id": capture.machine_id,
            "generation": capture.generation_id,
            "registry": registry,
        })
    }

    /// The machine `name` as a resource now, or the one a receipt names once it is gone.
    async fn resource_now(
        &self,
        name: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Resource, RuntimeError> {
        Ok(match self.find(name, deadline).await? {
            Some(member) => self.resource_of(&member),
            None => crate::members::absent_resource(name),
        })
    }

    pub(crate) async fn captured(
        &self,
        op: &OperationContext,
        request: CaptureRequest,
    ) -> Result<CaptureReceipt, ProviderError> {
        let action = request.action();
        if op.deadline.is_some_and(|d| self.clock.now() >= d) {
            return Err(ProviderError::refused(
                reason::SW_PROVIDER_TIMEOUT,
                action,
                "the deadline passed before the runtime was asked",
            ));
        }
        let (status, registry) = self.capture_runtime(&action, op.deadline).await?;
        self.read_generation(&status);
        match request {
            CaptureRequest::Capture {
                resource: name,
                generation,
            } => self.take(op, &action, &name, generation, &registry).await,
            CaptureRequest::Restore {
                capture,
                into: into @ RestoreInto::New { .. },
            } => {
                self.copy(op, &action, &capture, &into, &status, &registry)
                    .await
            }
            CaptureRequest::Restore {
                capture,
                into: into @ RestoreInto::InPlace { .. },
            } => self.put_back(op, &action, &capture, &into, &registry).await,
            CaptureRequest::Retire {
                capture,
                resource: name,
            } => {
                self.retire_capture(op, &action, &capture, &name, &registry)
                    .await
            }
        }
    }

    async fn take(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
        read: Option<ResourceGeneration>,
        registry: &str,
    ) -> Result<CaptureReceipt, ProviderError> {
        let deadline = op.deadline;
        let found = self.find(name, deadline).await.map_err(unread)?;
        let standing = found.as_ref().map_or(Standing::Unlisted, |m| {
            Standing::Listed(state(&m.observation.state))
        });
        Verb::Capture.admit(name, &standing)?;
        let Some(member) = found else {
            return Err(self.absent_capture(action, &CaptureId(name.to_owned())));
        };
        let current = generation(&member.observation);
        if let Some(read) = read
            && read != current
        {
            return Err(Self::refuse(
                action,
                reason::SW_PROVIDER_TARGET_CHANGED,
                name,
                format!("{name} is at Generation {current}, not the {read} the request read"),
            ));
        }
        let ours = request_id(&op.attempt);
        let earlier = self
            .runtime
            .captures(deadline)
            .await
            .map_err(unread)?
            .into_iter()
            .find(|c| c.request_id == ours && c.stage != "planned");
        let (capture, repeated) = match earlier {
            Some(capture) => (capture, true),
            None => {
                let label = self.capture_name(name);
                let made = self
                    .runtime
                    .capture(
                        &member.observation.machine.id,
                        &Asked {
                            request_id: &ours,
                            name: &label,
                        },
                        deadline,
                    )
                    .await
                    .map_err(|e| Self::runtime_refusal(op, action, name, e))?;
                (made, false)
            }
        };
        let after =
            self.resource_now(name, deadline)
                .await
                .map_err(|e| ProviderError::OutcomeUnknown {
                    action: action.clone(),
                    operation: op.attempt.operation,
                    cause: format!("the capture was answered and the read after it failed: {e}"),
                })?;
        Ok(CaptureReceipt {
            action: action.clone(),
            capture: CaptureId(capture.id.clone()),
            resource: after,
            repeated,
            native: self.native(&capture, registry),
        })
    }

    async fn copy(
        &self,
        op: &OperationContext,
        action: &Action,
        capture: &CaptureId,
        into: &RestoreInto,
        status: &Status,
        registry: &str,
    ) -> Result<CaptureReceipt, ProviderError> {
        let RestoreInto::New { name, spec, .. } = into else {
            return Err(self.absent_capture(action, capture));
        };
        let deadline = op.deadline;
        let Some(held) = self
            .our_capture(&capture.0, deadline)
            .await
            .map_err(unread)?
        else {
            return Err(self.absent_capture(action, capture));
        };
        let (Some(generation_id), "ready") = (held.generation_id.as_deref(), held.stage.as_str())
        else {
            return Err(self.absent_capture(action, capture));
        };
        if spec.channel.is_some() && !status.brokers() {
            return Err(ProviderRefusal::new(
                reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                "the runtime lists no broker-channels, so a machine cannot be given a broker channel",
            )
            .action(action.clone())
            .resource(name.as_str())
            .constraint("channel: a runtime that serves broker-channels")
            .into());
        }
        let found = self.find(name, deadline).await.map_err(unread)?;
        let standing = found.as_ref().map_or(Standing::Unlisted, |m| {
            Standing::Listed(state(&m.observation.state))
        });
        let ours = request_id(&op.attempt);
        let earlier = self
            .runtime
            .generation_clones(deadline)
            .await
            .map_err(unread)?
            .into_iter()
            .find(|c| c.request.as_ref().is_some_and(|r| r.request_id == ours));
        let repeated = match earlier {
            Some(clone) if clone.stage == CloneStage::Ready => true,
            _ => {
                into.admit(&standing)?;
                let source = self
                    .member_by_id(&held.machine_id, deadline)
                    .await
                    .map_err(unread)?;
                let spec_of = source.as_ref().map(|m| &m.observation.machine.spec);
                let memory_mib = spec
                    .memory_mib
                    .or_else(|| spec_of.and_then(|s| s.memory_mib))
                    .unwrap_or(4096);
                let cpus = spec_of.and_then(|s| s.cpus).unwrap_or(DEFAULT_CPUS);
                self.runtime
                    .clone_generation(
                        &CloneRequest {
                            request_id: &ours,
                            generation_id,
                            name,
                            cpus,
                            memory_mib,
                        },
                        deadline,
                    )
                    .await
                    .map_err(|e| Self::runtime_refusal(op, action, name, e))?;
                crate::clones_cache::invalidate(&self.cached_clones);
                false
            }
        };
        self.bind(op, action, name, spec, deadline).await?;
        let after = self
            .find(name, deadline)
            .await
            .map_err(|e| ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: format!("the restore was answered and the read after it failed: {e}"),
            })?
            .ok_or_else(|| ProviderError::OutcomeUnknown {
                action: action.clone(),
                operation: op.attempt.operation,
                cause: format!("{} does not list {name} after its restore", self.id),
            })?;
        self.record_restore_into(into, &after.observation.machine.id)?;
        Ok(CaptureReceipt {
            action: action.clone(),
            capture: capture.clone(),
            resource: self.resource_of(&after),
            repeated,
            native: self.native(&held, registry),
        })
    }

    /// Gives the machine `name` the broker channel its spec names, if any (F181).
    pub(crate) async fn bind(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
        spec: &Spec,
        deadline: Option<Timestamp>,
    ) -> Result<(), ProviderError> {
        let Some(channel) = &spec.channel else {
            return Ok(());
        };
        let Some(member) = self.find(name, deadline).await.map_err(unread)? else {
            return Ok(());
        };
        if member.observation.broker_channel.as_deref() == Some(channel.as_str()) {
            return Ok(());
        }
        self.runtime
            .bind_channel(&member.observation.machine.id, channel, deadline)
            .await
            .map(|_| ())
            .map_err(|e| Self::effect(op, action, name, e))
    }

    async fn put_back(
        &self,
        op: &OperationContext,
        action: &Action,
        capture: &CaptureId,
        into: &RestoreInto,
        registry: &str,
    ) -> Result<CaptureReceipt, ProviderError> {
        let RestoreInto::InPlace {
            resource: name,
            generation: read,
        } = into
        else {
            return Err(self.absent_capture(action, capture));
        };
        let deadline = op.deadline;
        let Some(held) = self
            .our_capture(&capture.0, deadline)
            .await
            .map_err(unread)?
        else {
            return Err(self.absent_capture(action, capture));
        };
        let ours = request_id(&op.attempt);
        let earlier = self
            .runtime
            .capture_restores(deadline)
            .await
            .map_err(unread)?
            .into_iter()
            .find(|r| r.request_id == ours);
        let repeated = matches!(&earlier, Some(r) if r.stage == "ready");
        if !repeated {
            if held.stage != "ready" {
                return Err(self.absent_capture(action, capture));
            }
            let found = self.find(name, deadline).await.map_err(unread)?;
            let standing = found.as_ref().map_or(Standing::Unlisted, |m| {
                Standing::Listed(state(&m.observation.state))
            });
            into.admit(&standing)?;
            let Some(member) = found else {
                return Err(self.absent_capture(action, capture));
            };
            if member.observation.machine.id != held.machine_id {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("capture {capture} is not of {name}"),
                )
                .action(action.clone())
                .resource(name.as_str())
                .constraint("restore in place: a capture of the same machine")
                .into());
            }
            let current = generation(&member.observation);
            if earlier.is_none() && *read != current {
                return Err(Self::refuse(
                    action,
                    reason::SW_PROVIDER_TARGET_CHANGED,
                    name,
                    format!("{name} is at Generation {current}, not the {read} the request read"),
                ));
            }
            self.runtime
                .restore(
                    &capture.0,
                    &RestoreRequest {
                        request_id: &ours,
                        machine_id: &held.machine_id,
                    },
                    deadline,
                )
                .await
                .map_err(|e| Self::runtime_refusal(op, action, name, e))?;
        }
        let after =
            self.resource_now(name, deadline)
                .await
                .map_err(|e| ProviderError::OutcomeUnknown {
                    action: action.clone(),
                    operation: op.attempt.operation,
                    cause: format!("the restore was answered and the read after it failed: {e}"),
                })?;
        Ok(CaptureReceipt {
            action: action.clone(),
            capture: capture.clone(),
            resource: after,
            repeated,
            native: self.native(&held, registry),
        })
    }

    async fn retire_capture(
        &self,
        op: &OperationContext,
        action: &Action,
        capture: &CaptureId,
        name: &str,
        registry: &str,
    ) -> Result<CaptureReceipt, ProviderError> {
        let deadline = op.deadline;
        let Some(held) = self
            .our_capture(&capture.0, deadline)
            .await
            .map_err(unread)?
        else {
            return Err(self.absent_capture(action, capture));
        };
        let ours = request_id(&op.attempt);
        let (retired, repeated) = match held.stage.as_str() {
            "retired" if held.retire_request_id.as_deref() == Some(ours.as_str()) => (held, true),
            "retired" | "planned" => return Err(self.absent_capture(action, capture)),
            _ => {
                let done = self
                    .runtime
                    .retire(&capture.0, &RetireRequest { request_id: &ours }, deadline)
                    .await
                    .map_err(|e| Self::runtime_refusal(op, action, name, e))?;
                (done, false)
            }
        };
        let after = self.resource_now(name, deadline).await.map_err(unread)?;
        Ok(CaptureReceipt {
            action: action.clone(),
            capture: capture.clone(),
            resource: after,
            repeated,
            native: self.native(&retired, registry),
        })
    }

    pub(crate) async fn capture_reconciled(
        &self,
        at: &LookupContext,
        request: &CaptureRequest,
    ) -> Result<Disposition, ProviderError> {
        let deadline: Option<Timestamp> = None;
        let action = request.action();
        let status = self.runtime.known(deadline).await.map_err(unread)?;
        let ours = request_id(&at.attempt);
        let observation = |native: Value| KernelObservation {
            provider: self.id.to_string(),
            native,
        };
        let Ok(registry) = status.captures() else {
            return Ok(Disposition::Unknown {
                observation: observation(
                    json!({"request_id": ours, "captures": "not served by the runtime"}),
                ),
            });
        };
        let registry = registry.to_owned();
        let never = |what: &str| {
            Disposition::absent(
                observation(json!({"request_id": ours, "registry": registry})),
                format!(
                    "runtime registry {registry} holds no {what} under request {ours}, and keeps every such record for its life"
                ),
            )
        };
        let completed = |receipt: CaptureReceipt, native: Value| Disposition::Completed {
            outcome: receipt.receipt(&self.id),
            observation: observation(native),
        };
        match request {
            CaptureRequest::Capture { resource: name, .. } => {
                let captures = self.runtime.captures(deadline).await.map_err(unread)?;
                let Some(found) = captures.into_iter().find(|c| c.request_id == ours) else {
                    return Ok(never("capture"));
                };
                if found.stage == "planned" {
                    return Ok(Disposition::absent(
                        observation(self.native(&found, &registry)),
                        format!(
                            "capture {} under request {ours} rests planned with no request driving it",
                            found.id
                        ),
                    ));
                }
                let native = self.native(&found, &registry);
                let receipt = CaptureReceipt {
                    action,
                    capture: CaptureId(found.id.clone()),
                    resource: self.resource_now(name, deadline).await.map_err(unread)?,
                    repeated: true,
                    native: native.clone(),
                };
                Ok(completed(receipt, native))
            }
            CaptureRequest::Restore {
                capture,
                into: into @ RestoreInto::New { name, spec, .. },
            } => {
                let clones = self
                    .runtime
                    .generation_clones(deadline)
                    .await
                    .map_err(unread)?;
                let Some(found) = clones
                    .into_iter()
                    .find(|c| c.request.as_ref().is_some_and(|r| r.request_id == ours))
                else {
                    return Ok(never("clone"));
                };
                let native = json!({"clone": found.id, "stage": format!("{:?}", found.stage), "machine_id": found.machine.id});
                if found.stage != CloneStage::Ready {
                    return Ok(Disposition::absent(
                        observation(native),
                        format!(
                            "clone {} under request {ours} rests unfinished with no request driving it",
                            found.id
                        ),
                    ));
                }
                let Some(member) = self.find(name, deadline).await.map_err(unread)? else {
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
                self.record_restore_into_if_missing(into, &found.machine.id)?;
                let receipt = CaptureReceipt {
                    action,
                    capture: capture.clone(),
                    resource: self.resource_of(&member),
                    repeated: true,
                    native: native.clone(),
                };
                Ok(completed(receipt, native))
            }
            CaptureRequest::Restore {
                capture,
                into: RestoreInto::InPlace { resource: name, .. },
            } => {
                let restores = self
                    .runtime
                    .capture_restores(deadline)
                    .await
                    .map_err(unread)?;
                let Some(found) = restores.into_iter().find(|r| r.request_id == ours) else {
                    return Ok(never("restore in place"));
                };
                let native =
                    json!({"restore": found.id, "capture": found.capture_id, "stage": found.stage});
                if found.stage != "ready" {
                    return Ok(Disposition::absent(
                        observation(native),
                        format!(
                            "restore {} under request {ours} rests {} with no request driving it",
                            found.id, found.stage
                        ),
                    ));
                }
                let receipt = CaptureReceipt {
                    action,
                    capture: capture.clone(),
                    resource: self.resource_now(name, deadline).await.map_err(unread)?,
                    repeated: true,
                    native: native.clone(),
                };
                Ok(completed(receipt, native))
            }
            CaptureRequest::Retire {
                capture,
                resource: name,
            } => {
                let Some(found) = self
                    .our_capture(&capture.0, deadline)
                    .await
                    .map_err(unread)?
                else {
                    return Ok(Disposition::Unknown {
                        observation: observation(json!({"capture": capture.0, "listed": false})),
                    });
                };
                let native = self.native(&found, &registry);
                if found.stage != "retired" {
                    return Ok(Disposition::absent(
                        observation(native),
                        format!(
                            "capture {} is {} in runtime registry {registry}",
                            found.id, found.stage
                        ),
                    ));
                }
                let receipt = CaptureReceipt {
                    action,
                    capture: capture.clone(),
                    resource: self.resource_now(name, deadline).await.map_err(unread)?,
                    repeated: true,
                    native: native.clone(),
                };
                Ok(completed(receipt, native))
            }
        }
    }
}

impl Captures for Firecracker {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        if let CaptureRequest::Restore {
            into: RestoreInto::New { spec, name, .. },
            ..
        } = request
        {
            if let Some(arch) = &spec.arch
                && !crate::constraints().architectures.contains(arch)
            {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("{name} cannot run {arch}"),
                )
                .action(Action::RESTORE)
                .resource(name.as_str())
                .constraint("arch: amd64 or arm64")
                .into());
            }
            if spec
                .memory_mib
                .is_some_and(|m| !(128..=1 << 20).contains(&m))
            {
                return Err(ProviderRefusal::new(
                    reason::SW_PROVIDER_ACTION_UNSUPPORTED,
                    format!("{name} asks for memory the runtime does not give"),
                )
                .action(Action::RESTORE)
                .resource(name.as_str())
                .constraint("memory_mib: 128 to 1048576")
                .into());
            }
        }
        Ok(())
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        Box::pin(self.captured(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.capture_reconciled(at, request))
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        let id = capture.get("capture")?.as_str()?;
        let name = capture.get("name")?.as_str()?;
        (crate::runtime_id(id) && name.starts_with(&format!("forge/{}/", self.id)))
            .then(|| CaptureId(id.to_owned()))
    }

    fn export<'a>(
        &'a self,
        _op: &'a OperationContext,
        _capture: &'a Value,
        _into: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        Box::pin(async move { Err(self.no_transfer("export")) })
    }

    fn import<'a>(
        &'a self,
        _op: &'a OperationContext,
        _from: &'a std::path::Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        Box::pin(async move { Err(self.no_transfer("import")) })
    }

    fn retains_capture_while_copied(&self) -> bool {
        true
    }
}

impl Firecracker {
    /// A capture's bytes do not leave this kind yet: the runtime's portable generation export
    /// copies every volume whole into its own state, which the host's disk does not hold.
    fn no_transfer(&self, what: &str) -> ProviderError {
        ProviderRefusal::new(
            reason::SW_PROVIDER_ACTION_UNSUPPORTED,
            format!(
                "{} cannot {what} a capture's bytes; restore it into a new machine on the same host instead",
                self.id
            ),
        )
        .action(Action::named(format!("checkpoint {what}")))
        .constraint("checkpoint export: not served by the Firecracker kind")
        .into()
    }
}
