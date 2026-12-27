//! Wake and re-sleep steps for sleeping VM sweeps, preserving exact resolved identity,
//! checking VM-only eligibility, persisting durable wake obligations, and routing peer-owned
//! VMs over `Route::Peer`.

use serde_json::{Value, json};

use super::sandbox_discovery::{check_vm_sweep_eligibility, verify_peer_wake_convergence};
use super::wake_obligations::{WakeObligation, stop_is_already_settled};
use super::{LiveConvergenceExecutor, Route};
use crate::convergence::sleeping_sweep::{
    ResolvedSandbox, WakeOutcome, WakeResult, parse_wake_changed, parse_wake_identity,
};
use crate::convergence::{StepContext, TargetOutcome, reason};

/// Derives an instance-qualified Intent key target so two provider instances sharing a
/// machine name (e.g. `fc-a::firecracker/box` vs `fc-b::firecracker/box`) never collide on
/// the same Intent key.
pub(super) fn sandbox_key_target(instance: Option<&str>, machine: &str) -> String {
    match instance.map(str::trim).filter(|i| !i.is_empty()) {
        Some(inst) => format!("{inst}::{machine}"),
        None => machine.to_owned(),
    }
}

/// Returns `true` only when a `machine.start.v1` failure definitely refused before starting
/// the VM. Timeouts, interrupted effects, and ambiguous failures MUST keep the tentative
/// wake obligation persisted so recovery inspects `lookup_start`.
fn is_definite_pre_transition_refusal(r: &str) -> bool {
    matches!(
        r,
        "SW_CONVERGE_TARGET_UNKNOWN"
            | "SW_MACHINE_NOT_FOUND"
            | "SW_CONVERGE_ARGUMENTS"
            | "SW_CAPABILITY_REFUSED"
            | "SW_POLICY_DENIED"
            | "SW_CONTEXT_FORBIDDEN"
    )
}

impl LiveConvergenceExecutor {
    pub(super) async fn wake_sandbox_resolved_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
    ) -> WakeResult {
        let sb = match self.resolve_sandbox(ctx, sandbox, true).await {
            Ok(row) => row,
            Err(refused) => return WakeResult::Failed(refused),
        };
        let providers = self
            .dispatch
            .view_rows("providers", &ctx.context)
            .await
            .unwrap_or_default();
        if let Err(why) = check_vm_sweep_eligibility(&sb.raw_row, &providers, ctx.context.as_str())
        {
            return WakeResult::Failed(TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_TARGET_UNSUPPORTED,
                message: why,
            });
        }
        let route_peer = match &sb.route {
            Route::Peer { daemon } => Some(daemon.clone()),
            Route::Local => None,
        };
        let key_target = sandbox_key_target(sb.instance.as_deref(), &sb.machine);
        let start_op_key = ctx.key("machine", &key_target, "wake");
        let ob = WakeObligation {
            run: ctx.run.clone(),
            sandbox: sandbox.to_owned(),
            machine: sb.machine.clone(),
            instance: sb.instance.clone(),
            owner: sb.owner.clone(),
            route_peer: route_peer.clone(),
            parent_operation: ctx.parent.map(|p| p.to_string()),
            start_op_key,
            confirmed_woke: false,
            woken_generation: None,
            woken_boot_id: None,
            caller: ctx.persisted(),
            recorded_at: self.clock.now(),
        };
        if let Err(e) = self.wake_obligations.record(ob.clone()) {
            return WakeResult::Failed(TargetOutcome::Failed {
                reason: reason::SW_CONVERGE_STATE_UNWRITTEN,
                message: format!(
                    "wake obligation for {} was not persisted durably ({e}); refusing to wake",
                    sb.machine
                ),
            });
        }
        let mut args = json!({"machine": sb.machine});
        if let Some(instance) = &sb.instance {
            args["instance"] = json!(instance);
        }
        let outcome = self
            .carry(
                ctx,
                &sb.route,
                sw_names::MACHINE_START_V1,
                args,
                &key_target,
                "wake",
            )
            .await;
        match outcome {
            TargetOutcome::Succeeded { detail } => {
                let woke_by_sweep = parse_wake_changed(&detail);
                if woke_by_sweep {
                    let (woken_generation, woken_boot_id) = parse_wake_identity(&detail);
                    if let Err(e) =
                        self.wake_obligations
                            .mark_confirmed(&ob, woken_generation, woken_boot_id)
                    {
                        tracing::warn!(%e, machine = %sb.machine, "failed to confirm wake obligation");
                    }
                } else if let Err(e) =
                    self.wake_obligations
                        .remove(&ob.run, ob.instance.as_deref(), &ob.machine)
                {
                    tracing::warn!(%e, machine = %ob.machine, "failed to clear non-wake obligation");
                }
                WakeResult::Succeeded(WakeOutcome {
                    woke_by_sweep,
                    resolved: Some(ResolvedSandbox {
                        machine: sb.machine,
                        instance: sb.instance,
                        owner: sb.owner,
                        peer_daemon: route_peer,
                    }),
                    detail,
                })
            }
            TargetOutcome::Failed { reason, message }
                if is_definite_pre_transition_refusal(reason.as_str()) =>
            {
                let _ = self
                    .wake_obligations
                    .remove(&ob.run, ob.instance.as_deref(), &ob.machine);
                WakeResult::Failed(TargetOutcome::Failed { reason, message })
            }
            other => {
                // Timeouts, interrupted effects, transient errors, unreachable peers, and
                // ambiguous failures keep the tentative obligation persisted with
                // `confirmed_woke: false` so recovery checks `lookup_start`.
                WakeResult::Failed(other)
            }
        }
    }

    pub(super) async fn sleep_sandbox_resolved_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        resolved: Option<&ResolvedSandbox>,
    ) -> TargetOutcome {
        let (machine, instance, route) = match resolved {
            Some(r) => {
                let route = match &r.peer_daemon {
                    Some(daemon) => Route::Peer {
                        daemon: daemon.clone(),
                    },
                    None => Route::Local,
                };
                (r.machine.clone(), r.instance.clone(), route)
            }
            None => match self.resolve_sandbox(ctx, sandbox, true).await {
                Ok(sb) => (sb.machine, sb.instance, sb.route),
                Err(refused) => return refused,
            },
        };
        let mut args = json!({"machine": machine});
        if let Some(inst) = &instance {
            args["instance"] = json!(inst);
        }
        let key_target = sandbox_key_target(instance.as_deref(), &machine);
        let outcome = self
            .carry(
                ctx,
                &route,
                sw_names::MACHINE_STOP_V1,
                args,
                &key_target,
                "sleep",
            )
            .await;
        let clear = match &outcome {
            TargetOutcome::Succeeded { .. } => true,
            TargetOutcome::Failed { reason, message }
                if stop_is_already_settled(reason.as_str(), message) =>
            {
                true
            }
            _ => false,
        };
        if clear
            && let Err(e) = self
                .wake_obligations
                .remove(&ctx.run, instance.as_deref(), &machine)
        {
            tracing::warn!(%e, %machine, "failed to clear wake obligation after sleep");
        }
        outcome
    }

    pub(super) async fn upgrade_sandbox_resolved_step(
        &self,
        ctx: &StepContext,
        sandbox: &str,
        resolved: Option<&ResolvedSandbox>,
        version: &str,
        pinned: Option<&str>,
        wake_detail: Option<&Value>,
    ) -> TargetOutcome {
        if let Some(r) = resolved
            && r.peer_daemon.is_some()
        {
            return verify_peer_wake_convergence(&r.machine, version, pinned, wake_detail);
        }
        if let Some(r) = resolved {
            return self
                .upgrade_sandbox_with_instance(
                    ctx,
                    &r.machine,
                    r.instance.as_deref(),
                    version,
                    pinned,
                )
                .await;
        }
        self.upgrade_sandbox_step(ctx, sandbox, version, pinned)
            .await
    }
}

impl super::wake_obligations::WakeOperationLookup for super::DaemonDispatch {
    fn lookup_start<'a>(
        &'a self,
        ctx: &'a StepContext,
        route: &'a Route,
        start_op_key: &'a str,
    ) -> sw_kernel::EffectFuture<'a, super::wake_obligations::StartOpOutcome> {
        use super::wake_obligations::StartOpOutcome;
        Box::pin(async move {
            let Some(daemon) = self.daemon_slot().get() else {
                return StartOpOutcome::Unknown("daemon slot not bound".into());
            };
            let Ok(key) = sw_kernel::IntentKey::new(start_op_key.to_owned()) else {
                return StartOpOutcome::Unknown(format!("invalid start_op_key {start_op_key}"));
            };
            let Ok(capability) =
                sw_kernel::CapabilityName::new(sw_names::MACHINE_START_V1.to_owned())
            else {
                return StartOpOutcome::Unknown("invalid machine.start capability name".into());
            };
            let intent = sw_kernel::Intent {
                principal: ctx.principal.clone(),
                delegation: ctx.delegation.clone(),
                parent: ctx.parent,
                key: key.clone(),
                capability,
                arguments: Value::Null,
                expires: None,
                preconditions: Vec::new(),
                context: ctx.context.clone(),
            };
            match route {
                Route::Local => {
                    let scope = sw_kernel::Scope::of(&intent);
                    match daemon.by_key(scope, key).await {
                        Ok(None) => StartOpOutcome::DidNotChange,
                        Ok(Some(op_id)) => match daemon.operation(op_id).await {
                            Ok(Some(read)) => match super::wire::settled(&read) {
                                Some(super::Dispatched::Succeeded { output }) => {
                                    if parse_wake_changed(&output) {
                                        let (woken_generation, woken_boot_id) =
                                            parse_wake_identity(&output);
                                        StartOpOutcome::Changed {
                                            woken_generation,
                                            woken_boot_id,
                                        }
                                    } else {
                                        StartOpOutcome::DidNotChange
                                    }
                                }
                                Some(super::Dispatched::Failed { reason, .. }) => {
                                    if is_definite_pre_transition_refusal(&reason) {
                                        StartOpOutcome::DidNotChange
                                    } else {
                                        StartOpOutcome::Unknown(format!(
                                            "start operation failed ambiguously ({reason})"
                                        ))
                                    }
                                }
                                Some(super::Dispatched::AwaitingDecision { .. }) | None => {
                                    StartOpOutcome::Unknown(
                                        "start operation has not settled yet".into(),
                                    )
                                }
                                Some(other) => StartOpOutcome::Unknown(format!(
                                    "start operation unsettled: {other:?}"
                                )),
                            },
                            Ok(None) => StartOpOutcome::DidNotChange,
                            Err(e) => StartOpOutcome::Unknown(e.to_string()),
                        },
                        Err(e) => StartOpOutcome::Unknown(e.to_string()),
                    }
                }
                Route::Peer { daemon: owner } => {
                    match daemon.carried_at_owner(owner, &intent).await {
                        Ok(None) => StartOpOutcome::DidNotChange,
                        Ok(Some(op_val)) => match super::wire::settled_wire(&op_val) {
                            Some(super::Dispatched::Succeeded { output }) => {
                                if parse_wake_changed(&output) {
                                    let (woken_generation, woken_boot_id) =
                                        parse_wake_identity(&output);
                                    StartOpOutcome::Changed {
                                        woken_generation,
                                        woken_boot_id,
                                    }
                                } else {
                                    StartOpOutcome::DidNotChange
                                }
                            }
                            Some(super::Dispatched::Failed { reason, .. }) => {
                                if is_definite_pre_transition_refusal(&reason) {
                                    StartOpOutcome::DidNotChange
                                } else {
                                    StartOpOutcome::Unknown(format!(
                                        "peer start operation failed ambiguously ({reason})"
                                    ))
                                }
                            }
                            Some(super::Dispatched::AwaitingDecision { .. }) | None => {
                                StartOpOutcome::Unknown(
                                    "peer start operation has not settled yet".into(),
                                )
                            }
                            Some(other) => StartOpOutcome::Unknown(format!(
                                "peer start operation unsettled: {other:?}"
                            )),
                        },
                        Err(e) => StartOpOutcome::Unknown(e.to_string()),
                    }
                }
            }
        })
    }
}
