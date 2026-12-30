//! Capture reconciliation and [`Captures`] trait implementation for [`Firecracker`].

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, Captures, ExportedCapture, ImportedCapture,
    LookupContext, OperationContext, ProviderError, ProviderRefusal, RestoreInto, reason,
};
use sw_kernel_types::{Disposition, EffectFuture, Observation as KernelObservation};

use crate::captures::unread;
use crate::instance::{Firecracker, request_id};
use crate::wire::{CloneStage, GenerationCloneExt as _, StatusExt as _};

impl Firecracker {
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
                let native = json!({"clone": found.id, "stage": found.stage, "machine_id": found.machine.id});
                match found.clone_stage() {
                    CloneStage::Ready => {}
                    s if s.is_unfinished() => {
                        return Ok(Disposition::absent(
                            observation(native),
                            format!(
                                "clone {} under request {ours} rests unfinished with no request driving it",
                                found.id
                            ),
                        ));
                    }
                    _ => {
                        return Ok(Disposition::Unknown {
                            observation: observation(native),
                        });
                    }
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

    /// A capture's bytes do not leave this kind yet: the runtime's portable generation export
    /// copies every volume whole into its own state, which the host's disk does not hold.
    fn no_transfer(&self, what: &str) -> ProviderError {
        let msg = format!(
            "{} cannot {what} a capture's bytes; restore it into a new machine on the same host instead",
            self.id
        );
        ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, msg)
            .action(Action::named(format!("checkpoint {what}")))
            .constraint("checkpoint export: not served by the Firecracker kind")
            .into()
    }
}

impl Captures for Firecracker {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        let CaptureRequest::Restore {
            into: RestoreInto::New { spec, name, .. },
            ..
        } = request
        else {
            return Ok(());
        };
        let refuse = |msg: String, constraint: &str| {
            ProviderRefusal::new(reason::SW_PROVIDER_ACTION_UNSUPPORTED, msg)
                .action(Action::RESTORE)
                .resource(name.as_str())
                .constraint(constraint)
                .into()
        };
        if let Some(arch) = &spec.arch
            && !crate::constraints().architectures.contains(arch)
        {
            return Err(refuse(
                format!("{name} cannot run {arch}"),
                "arch: amd64 or arm64",
            ));
        }
        if spec
            .memory_mib
            .is_some_and(|m| !(128..=1 << 20).contains(&m))
        {
            return Err(refuse(
                format!("{name} asks for memory the runtime does not give"),
                "memory_mib: 128 to 1048576",
            ));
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
