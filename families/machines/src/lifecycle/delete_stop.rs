//! Stop-before-delete helpers for `machine.delete.v1`, including capability-gated force-stop
//! escalation when a graceful stop cannot snapshot a broken guest disk.

use sw_compute::{
    Action, Clock, LifecycleAction, MachineState, OperationContext, ProviderError, ProviderRefusal,
    Resource, TransitionRequest, reason,
};
use sw_kernel_types::EffectError;

use super::delete::retry_rate_limited;
use crate::provisioning::{Removal, Verbs};

/// Outcome of stopping a running machine before its allocation is deleted.
pub(super) enum StopBeforeDelete {
    /// The machine is ready for allocation delete (stopped, broken, or moving/archiving).
    Ready(Box<Resource>),
    /// The machine disappeared while stopping; nothing remains to delete.
    AlreadyGone,
}

fn is_escalatable_stop_error(err: &ProviderError) -> bool {
    match err {
        ProviderError::Refused(r) => {
            r.reason == reason::SW_PROVIDER_TIMEOUT
                || r.reason == reason::SW_PROVIDER_FAILED
                || r.reason == reason::SW_PROVIDER_ACTION_UNSUPPORTED
        }
        ProviderError::Failed { reason: code, .. } => {
            *code == reason::SW_PROVIDER_TIMEOUT || *code == reason::SW_PROVIDER_FAILED
        }
        _ => false,
    }
}

fn force_stop_failure_refusal(machine: &str, err: &ProviderError) -> ProviderError {
    match err {
        ProviderError::Refused(r) => {
            let mut rebuilt = r.as_ref().clone();
            rebuilt.message = format!("stopping machine {machine} failed even with --force: {err}");
            if rebuilt.action.is_none() {
                rebuilt.action = Some(Action::STOP);
            }
            if rebuilt.resource.is_none() {
                rebuilt.resource = Some(machine.to_owned());
            }
            ProviderError::Refused(Box::new(rebuilt))
        }
        ProviderError::Failed { reason: code, .. } => ProviderError::from(
            ProviderRefusal::new(
                code.clone(),
                format!("stopping machine {machine} failed even with --force: {err}"),
            )
            .action(Action::STOP)
            .resource(machine),
        ),
        _ => ProviderError::from(
            ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                format!("stopping machine {machine} failed even with --force: {err}"),
            )
            .action(Action::STOP)
            .resource(machine),
        ),
    }
}

async fn observe_post_stop(
    clock: &dyn Clock,
    verbs: &Verbs,
    op: &OperationContext,
    machine: &str,
    receipt_resource: Resource,
) -> Result<Option<Resource>, EffectError> {
    if matches!(
        receipt_resource.state,
        MachineState::Stopped | MachineState::Broken { .. }
    ) {
        return Ok(Some(receipt_resource));
    }
    let listed = retry_rate_limited(clock, op.deadline, || verbs.listed(machine)).await?;
    Ok(listed)
}

/// Stops a running (or stuck moving) machine before deletion, escalating once to `force: true`
/// when `force` was requested and the provider advertises `supports_force_stop()`. When
/// `start_with_force` is true (a machine already wedged in a moving state such as `archiving`),
/// graceful stop is skipped and `force: true` is sent directly.
pub(super) async fn stop_before_delete(
    clock: &dyn Clock,
    verbs: &Verbs,
    op: &OperationContext,
    machine: &str,
    force: bool,
    start_with_force: bool,
) -> Result<StopBeforeDelete, EffectError> {
    let can_force_stop = force && verbs.lifecycle.supports_force_stop();
    let mut need_force_stop = start_with_force && can_force_stop;
    let graceful_candidate = if need_force_stop {
        None
    } else {
        let stop = TransitionRequest {
            resource: machine.to_owned(),
            action: LifecycleAction::Stop,
            generation: None,
            force: false,
        };
        let stop_res = retry_rate_limited(clock, op.deadline, || {
            verbs.lifecycle.transition(op, stop.clone())
        })
        .await;
        match stop_res {
            Ok(stopped_receipt) => {
                let Some(obs) =
                    observe_post_stop(clock, verbs, op, machine, stopped_receipt.resource).await?
                else {
                    return Ok(StopBeforeDelete::AlreadyGone);
                };
                if can_force_stop
                    && matches!(
                        obs.state,
                        MachineState::Running | MachineState::Moving { .. }
                    )
                {
                    need_force_stop = true;
                }
                Some(obs)
            }
            Err(err) if can_force_stop && is_escalatable_stop_error(&err) => {
                need_force_stop = true;
                None
            }
            Err(err) if force && is_escalatable_stop_error(&err) => {
                return Err(force_stop_failure_refusal(machine, &err).into());
            }
            Err(err) => return Err(err.into()),
        }
    };

    let candidate = if need_force_stop {
        let force_stop = TransitionRequest {
            resource: machine.to_owned(),
            action: LifecycleAction::Stop,
            generation: None,
            force: true,
        };
        let force_res = retry_rate_limited(clock, op.deadline, || {
            verbs.lifecycle.transition(op, force_stop.clone())
        })
        .await;
        match force_res {
            Ok(stopped_receipt) => {
                let Some(obs) =
                    observe_post_stop(clock, verbs, op, machine, stopped_receipt.resource).await?
                else {
                    return Ok(StopBeforeDelete::AlreadyGone);
                };
                obs
            }
            Err(err) if is_escalatable_stop_error(&err) => {
                return Err(force_stop_failure_refusal(machine, &err).into());
            }
            Err(err) => return Err(err.into()),
        }
    } else {
        graceful_candidate.expect("graceful candidate is always Some when not escalating")
    };

    if !need_force_stop && matches!(candidate.state, MachineState::Moving { .. }) {
        // The stop ran out of its own wait while the machine still saves its disk, which on boat
        // has taken over 30 s. The kind knows what its moving states lead to, so its delete waits
        // for that or refuses.
        return Ok(StopBeforeDelete::Ready(Box::new(candidate)));
    }
    if force
        && matches!(
            candidate.state,
            MachineState::Running | MachineState::Moving { .. }
        )
    {
        return Err(ProviderError::from(
            ProviderRefusal::new(
                reason::SW_PROVIDER_FAILED,
                format!(
                    "stopping machine {machine} failed even with --force; it is still {}",
                    candidate.state.word()
                ),
            )
            .action(Action::STOP)
            .resource(machine),
        )
        .into());
    }
    match Removal::of(machine, Some(candidate), false, false).map_err(ProviderError::from)? {
        Removal::Delete(resource)
        | Removal::StopFirst(resource)
        | Removal::ForceStopFirst(resource) => Ok(StopBeforeDelete::Ready(Box::new(resource))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn force_stop_failure_refusal_preserves_constraint_and_fields() {
        let orig = ProviderError::from(
            ProviderRefusal::new(reason::SW_PROVIDER_TIMEOUT, "snapshot timed out")
                .action(Action::STOP)
                .resource("m-ro")
                .constraint("stop: snapshot timeout"),
        );
        let rebuilt = force_stop_failure_refusal("m-ro", &orig);
        match rebuilt {
            ProviderError::Refused(r) => {
                assert_eq!(r.reason, reason::SW_PROVIDER_TIMEOUT);
                assert_eq!(r.action, Some(Action::STOP));
                assert_eq!(r.resource.as_deref(), Some("m-ro"));
                assert_eq!(r.constraint.as_deref(), Some("stop: snapshot timeout"));
                assert!(r.message.contains("even with --force"), "{}", r.message);
            }
            other => panic!("expected Refused, got {other:?}"),
        }
    }
}
