//! Inventory observation and lifecycle reconciliation for [`Firecracker`].

use jiff::Timestamp;
use serde_json::{Value, json};
use sw_compute::{
    CoverageScope, Inventory, InventoryPage, InventoryQuery, Lifecycle, LifecycleAction,
    LookupContext, OperationContext, PageCoverage, ProviderError, TransitionReceipt,
    TransitionRequest, reason,
};
use sw_kernel_types::{
    CoverageStatus, Disposition, EffectFuture, Observation as KernelObservation,
};

use crate::client::RuntimeError;
use crate::instance::{
    Firecracker, HistoryAbsence, RequestRetention, RuntimeGeneration, STARTING, request_id,
};
use crate::members::Member;
use crate::wire::{LaunchAttempt, ObservationExt as _};

impl Firecracker {
    async fn reconciled(
        &self,
        at: &LookupContext,
        request: &TransitionRequest,
    ) -> Result<Disposition, ProviderError> {
        let name = request.resource.as_str();
        // A lookup is a new read after the effect, bounded by the client's own read timeout
        // and never by the effect's deadline, which has often passed by then (finding F146).
        let deadline: Option<Timestamp> = None;
        let failed = |e: RuntimeError| ProviderError::Failed {
            reason: reason::SW_PROVIDER_READ_FAILED,
            message: e.to_string(),
        };
        let status = self.runtime.known(deadline).await.map_err(failed)?;
        let generation = RuntimeGeneration::of(&status);
        let before = self.read_generation(&status);
        if request.action == LifecycleAction::Start {
            let ours = request_id(&at.attempt);
            let (launch, through) = self.runtime.launch(&ours, deadline).await.map_err(failed)?;
            let Some(launch) = launch else {
                let observation = self.observation(json!({
                    "request_id": ours, "through": through,
                    "runtime": {"protocol": generation.protocol, "registry_schema": generation.registry_schema},
                }));
                return Ok(
                    match RequestRetention::ASSUMED.absence(&ours, through, before, generation) {
                        HistoryAbsence::Proven(revision) => {
                            Disposition::absent(observation, revision)
                        }
                        HistoryAbsence::GenerationChanged { .. } => {
                            Disposition::Unknown { observation }
                        }
                    },
                );
            };
            let observation = self.observation(launch_native(&launch));
            if STARTING.contains(&launch.stage.as_str()) {
                // The runtime drives a start only while its request is open, and the daemon
                // that made it is gone: the start is not done, and the same request, which
                // the runtime keys the launch by, continues that one launch.
                return Ok(Disposition::absent(
                    observation,
                    format!(
                        "launch {} under request {ours} rests at stage {} with no request driving it",
                        launch.id, launch.stage
                    ),
                ));
            }
            if launch.stage != "running" && !launch.booted() {
                return Ok(Disposition::Unknown { observation });
            }
            return self
                .completed(request, name, true, observation, deadline)
                .await;
        }
        let Some(Member {
            observation: found, ..
        }) = self.find(name, deadline).await.map_err(failed)?
        else {
            return Ok(Disposition::Unknown {
                observation: self.observation(json!({"machine": name, "listed": false})),
            });
        };
        let observation = self.observation(json!({
            "machine": found.machine.id, "state": found.state, "desired": found.desired,
            "attempt_id": found.attempt_id,
        }));
        Ok(match (found.state.as_str(), found.desired.as_str()) {
            ("stopped", _) => {
                return self
                    .completed(request, name, true, observation, deadline)
                    .await;
            }
            // A stop the runtime was asked for and left unfinished when the daemon's
            // request closed: the machine is not stopped, and asking again finishes it.
            (_, "stopped") => Disposition::absent_from_state(
                observation,
                format!(
                    "{name} observed {} with its stop unfinished at {}",
                    found.state,
                    found.changed_at()
                ),
            ),
            // The runtime records a stop as desired stopped before it acts, so a machine
            // that still desires running received no stop. That holds while the runtime
            // observes it `unknown`, its guest's control channel not answering (O6).
            (state, "running") => Disposition::absent_from_state(
                observation,
                format!(
                    "{name} observed {state} and desired running under launch {} at {}",
                    found.attempt_id.as_deref().unwrap_or("none"),
                    found.changed_at()
                ),
            ),
            _ => Disposition::Unknown { observation },
        })
    }

    /// The completed disposition of an attempt whose effect happened, with the machine as
    /// it is now.
    async fn completed(
        &self,
        request: &TransitionRequest,
        name: &str,
        changed: bool,
        observation: KernelObservation,
        deadline: Option<Timestamp>,
    ) -> Result<Disposition, ProviderError> {
        let found = self
            .find(name, deadline)
            .await
            .map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: e.to_string(),
            })?;
        let Some(found) = found else {
            return Ok(Disposition::Unknown { observation });
        };
        let receipt = TransitionReceipt {
            action: request.action,
            resource: self.resource_of(&found),
            changed,
            repeated: true,
            native: observation.native.clone(),
        };
        Ok(Disposition::Completed {
            outcome: receipt.receipt(&self.id),
            observation,
        })
    }
}

pub(crate) fn launch_native(launch: &LaunchAttempt) -> Value {
    json!({
        "launch": launch.id,
        "machine_id": launch.machine_id,
        "request_id": launch.request_id,
        "stage": launch.stage,
        "desired": launch.desired,
        "control_ready": launch.process.control_ready,
        "error_code": launch.error_code,
    })
}

impl Inventory for Firecracker {
    fn observe(
        &self,
        query: InventoryQuery,
    ) -> EffectFuture<'_, Result<InventoryPage, ProviderError>> {
        Box::pin(async move {
            let read = async {
                let status = self.runtime.known(None).await?;
                if query.names.len() == 1 {
                    return Ok(self
                        .find_single_with_status(&status, &query.names[0], None, None)
                        .await?
                        .into_iter()
                        .collect());
                }
                self.managed_with_status(&status, None).await
            };
            let managed = match read.await {
                Ok(observed) => observed,
                Err(e) => {
                    return Ok(InventoryPage {
                        resources: Vec::new(),
                        coverage: vec![PageCoverage {
                            scope: CoverageScope::Inventory,
                            status: CoverageStatus::Unavailable,
                            complete: false,
                            detail: Some(e.to_string()),
                        }],
                        ..InventoryPage::default()
                    });
                }
            };
            let mut resources = Vec::new();
            for member in managed.iter().filter(|m| {
                query.names.is_empty() || query.names.contains(&m.observation.machine.spec.name)
            }) {
                resources.push(self.resource_of(member));
            }
            resources.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(InventoryPage {
                resources,
                coverage: vec![PageCoverage {
                    scope: CoverageScope::Inventory,
                    status: CoverageStatus::Checked,
                    complete: true,
                    detail: None,
                }],
                ..InventoryPage::default()
            })
        })
    }
}

impl Lifecycle for Firecracker {
    fn transition<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransitionRequest,
    ) -> EffectFuture<'a, Result<TransitionReceipt, ProviderError>> {
        Box::pin(self.transit(op, request))
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        request: &'a TransitionRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        Box::pin(self.reconciled(at, request))
    }
}
