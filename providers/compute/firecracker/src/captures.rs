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
    Action, CaptureId, CaptureReceipt, CaptureRequest, OperationContext, ProviderError,
    ProviderRefusal, Resource, ResourceGeneration, RestoreInto, Spec, Standing, Verb, reason,
};

use crate::client::RuntimeError;
use crate::instance::{Firecracker, generation, request_id, state};
use crate::members::Member;
use crate::wire::{
    CaptureRequest as Asked, CloneRequest, CloneStage, GenerationCloneExt as _, MachineCapture,
    RestoreRequest, RetireRequest, Status, StatusExt as _,
};

/// The constraint a runtime without captures is refused under.
const RUNTIME_CONSTRAINT: &str = "runtime: machine-captures (install the runtime that serves them)";

/// The CPUs a copy is given when its source names none.
const DEFAULT_CPUS: u32 = 2;

pub(crate) fn unread(e: RuntimeError) -> ProviderError {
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
        let registry = status.captures().map(str::to_owned).map_err(|missing| {
            let msg = format!(
                "the runtime behind {} lists no {}; install the runtime that serves machine captures",
                self.id,
                missing.join(", ")
            );
            ProviderError::from(
                ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, msg)
                    .action(action.clone())
                    .constraint(RUNTIME_CONSTRAINT),
            )
        })?;
        Ok((status, registry))
    }

    /// The instance's capture `id`, as the runtime lists it now.
    pub(crate) async fn our_capture(
        &self,
        id: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<MachineCapture>, RuntimeError> {
        let list = self.runtime.captures(deadline).await?;
        Ok(list.into_iter().find(|c| c.id == id && self.ours(c)))
    }

    /// The managed machine with the runtime ID `machine`.
    async fn member_by_id(
        &self,
        machine: &str,
        deadline: Option<Timestamp>,
    ) -> Result<Option<Member>, RuntimeError> {
        let list = self.managed(deadline).await?;
        Ok(list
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

    pub(crate) fn native(&self, capture: &MachineCapture, registry: &str) -> Value {
        json!({
            "capture": capture.id,
            "name": capture.name,
            "machine_id": capture.machine_id,
            "generation": capture.generation_id,
            "registry": registry,
        })
    }

    /// The machine `name` as a resource now, or the one a receipt names once it is gone.
    pub(crate) async fn resource_now(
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
                            request_id: ours.clone(),
                            name: label,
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
            Some(clone) if clone.clone_stage() == CloneStage::Ready => true,
            Some(clone) if clone.clone_stage() == CloneStage::Unknown => {
                return Err(ProviderError::OutcomeUnknown {
                    action: action.clone(),
                    operation: op.attempt.operation,
                    cause: format!(
                        "clone {} under request {ours} reports unrecognised stage {:?}",
                        clone.id, clone.stage
                    ),
                });
            }
            _ => {
                into.admit(&standing)?;
                let source = self
                    .member_by_id(&held.machine_id, deadline)
                    .await
                    .map_err(unread)?;
                let spec_of = source.as_ref().map(|m| &m.observation.machine.spec);
                let memory_mib = spec
                    .memory_mib
                    .or_else(|| spec_of.map(|s| s.memory_mib).filter(|&m| m > 0))
                    .unwrap_or(4096);
                let cpus = spec_of
                    .map(|s| s.cpus)
                    .filter(|&c| c > 0)
                    .unwrap_or(DEFAULT_CPUS);
                let req = CloneRequest {
                    request_id: ours.clone(),
                    generation_id: generation_id.to_owned(),
                    name: name.to_owned(),
                    cpus,
                    memory_mib,
                };
                self.runtime
                    .clone_generation(&req, deadline)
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
                        request_id: ours.clone(),
                        machine_id: held.machine_id.clone(),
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
                    .retire(
                        &capture.0,
                        &RetireRequest {
                            request_id: ours.clone(),
                        },
                        deadline,
                    )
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
}
