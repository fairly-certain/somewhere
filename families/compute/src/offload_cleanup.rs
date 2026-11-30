//! Cancellation cleanup, compensation, and `offload.cleanup.v1` planning for `offload.run.v1`.

use serde_json::{Map, Value, json};
use sw_kernel_types::{
    CLEANUP_KEY, Cancelled, ChildOutcome, ChildSpec, Cleanup, Dispatched, IntentKey, Planned,
    Reverse, TerminalKind, Undone,
};

use crate::offload::{OffloadCleanupArguments, OffloadRunArguments};
use crate::offload_plan::{
    KEY_ADVISE, KEY_CLEANUP, KEY_PLAN, KEY_RESERVE, cap, create_keys, delete_specs,
    find_dispatched, is_cleanup_machine_key, key, release_arguments_from,
    reserve_instance_and_owner, target_machines,
};

fn outcome_of<'a>(children: &'a [ChildOutcome], k: &str) -> Option<&'a ChildOutcome> {
    children.iter().find(|c| c.key.as_str() == k)
}

/// Deterministic `Composite` child planner for internal `offload.cleanup.v1`:
/// dispatches all ephemeral `machine.delete.v1` calls as owned (`background: false`) children,
/// waits on them via kernel `Planned::wait_for` (`WaitSubject::OperationSettled`) at 0% CPU,
/// and then dispatches `placement.release.v1` so placement release ALWAYS executes even if a
/// machine deletion fails.
pub(crate) fn plan_offload_cleanup(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    let Ok(td) = serde_json::from_value::<OffloadCleanupArguments>(arguments.clone()) else {
        return Planned::default();
    };
    let mut children = Vec::new();
    let mut wait_for: Vec<IntentKey> = Vec::new();
    let del = delete_specs(&td.machines, &td.instance);
    if !del.is_empty() {
        let del_keys: Vec<IntentKey> = del.iter().filter_map(|s| s.key.clone()).collect();
        children.extend(del);
        wait_for.extend(del_keys.iter().cloned());
        let all_dels_settled = del_keys.iter().all(|dk| {
            find_dispatched(dispatched, dk.as_str()).is_some_and(|d| d.settled.is_some())
        });
        if !all_dels_settled {
            return Planned {
                children,
                stages: None,
                wait_for,
            };
        }
    }
    if let Some(rel_cap) = cap(crate::RELEASE) {
        let rel_key = key(KEY_CLEANUP);
        if let Some(rk) = rel_key.clone() {
            wait_for.push(rk);
        }
        children.push(ChildSpec {
            key: rel_key,
            capability: rel_cap,
            arguments: release_arguments_from(td.owner.as_deref(), &td.instance, &td.placement),
            background: false,
            after: Vec::new(),
            authority: None,
        });
    }
    Planned {
        children,
        stages: None,
        wait_for,
    }
}

fn ephemeral_machines_from_outcomes(
    args: &OffloadRunArguments,
    children: &[ChildOutcome],
    instance: &str,
    reserve_op: &str,
) -> Vec<String> {
    let mut machines = Vec::new();
    if args.machine.is_none() {
        let shards = args.shards.unwrap_or(1).max(1);
        let ckeys = create_keys(shards);
        let expected = target_machines(args, instance, Some(reserve_op));
        for (ck, m) in ckeys.iter().zip(expected) {
            if outcome_of(children, ck).is_some() {
                machines.push(m);
            }
        }
    }
    for c in children {
        if let Some(m) = c.output.get("ephemeral_machine").and_then(Value::as_str)
            && !machines.iter().any(|x| x == m)
        {
            machines.push(m.to_owned());
        }
    }
    machines
}

/// Cancellation cleanup plan for `offload.run.v1`: whenever a `reserve` (`placement.apply.v1`)
/// child succeeded and `!keep`, always deletes any dispatched ephemeral sandbox(es) and dispatches
/// `placement.release.v1` under [`CLEANUP_KEY`] so cancelled runs leave zero leaked spend,
/// capacity reservations, or cloud sandboxes.
pub(crate) fn cleanup_offload(cancelled: &Cancelled<'_>) -> Cleanup {
    let Ok(args) = serde_json::from_value::<OffloadRunArguments>(cancelled.arguments.clone())
    else {
        return Cleanup::Nothing;
    };
    if args.keep {
        return Cleanup::Nothing;
    }
    let Some(reserve) =
        outcome_of(cancelled.children, KEY_RESERVE).filter(|c| c.state == TerminalKind::Succeeded)
    else {
        return Cleanup::Nothing;
    };
    let plan = outcome_of(cancelled.children, KEY_PLAN);
    let advise = outcome_of(cancelled.children, KEY_ADVISE);
    let Some((instance, owner)) = reserve_instance_and_owner(
        &reserve.output,
        plan.map(|c| &c.output),
        advise.map(|c| &c.output),
        args.instance.as_deref(),
    ) else {
        return Cleanup::Nothing;
    };
    let reserve_op = reserve.operation.to_string();
    let Some(done) = outcome_of(cancelled.children, CLEANUP_KEY) else {
        // If normal-path placement release (`KEY_CLEANUP`) already succeeded before cancellation,
        // the placement is already released; otherwise (including when normal-path `KEY_CLEANUP`
        // failed or was cancelled) dispatch teardown under `CLEANUP_KEY`.
        if let Some(normal_rel) = outcome_of(cancelled.children, KEY_CLEANUP)
            .filter(|c| c.state == TerminalKind::Succeeded)
        {
            let mut output = Map::new();
            output.insert("decision".into(), json!("cancelled"));
            output.insert("instance".into(), json!(instance));
            output.insert("placement".into(), json!(reserve_op));
            output.insert("released".into(), json!(true));
            output.insert(
                "cleanup_operation".into(),
                json!(normal_rel.operation.to_string()),
            );
            return Cleanup::Done {
                output,
                summary: format!(
                    "Cancelled offload run; placement {reserve_op} on {instance} was already released."
                ),
            };
        }
        let all_dels_succeeded = cancelled
            .children
            .iter()
            .any(|c| is_cleanup_machine_key(c.key.as_str()))
            && cancelled
                .children
                .iter()
                .filter(|c| is_cleanup_machine_key(c.key.as_str()))
                .all(|c| c.state == TerminalKind::Succeeded);
        let eph_machines = if all_dels_succeeded {
            Vec::new()
        } else {
            ephemeral_machines_from_outcomes(&args, cancelled.children, &instance, &reserve_op)
        };
        if !eph_machines.is_empty()
            && let Some(cleanup_cap) = cap(crate::OFFLOAD_CLEANUP)
        {
            return Cleanup::Child(ChildSpec {
                key: None,
                capability: cleanup_cap,
                arguments: json!(OffloadCleanupArguments {
                    instance,
                    owner,
                    placement: reserve_op,
                    machines: eph_machines,
                }),
                background: false,
                after: Vec::new(),
                authority: None,
            });
        }
        let Some(rel_cap) = cap(crate::RELEASE) else {
            return Cleanup::Nothing;
        };
        return Cleanup::Child(ChildSpec {
            key: None,
            capability: rel_cap,
            arguments: release_arguments_from(owner.as_deref(), &instance, &reserve_op),
            background: false,
            after: Vec::new(),
            authority: None,
        });
    };

    let (released, delete_failed) = if done.capability.as_str() == crate::OFFLOAD_CLEANUP {
        let rel = done
            .output
            .get("released")
            .and_then(Value::as_bool)
            .or_else(|| {
                done.error.as_deref().and_then(|err| {
                    if err.contains("placement release succeeded=true") {
                        Some(true)
                    } else if err.contains("placement release succeeded=false") {
                        Some(false)
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(done.state == TerminalKind::Succeeded);
        (rel, done.state != TerminalKind::Succeeded && rel)
    } else {
        (done.state == TerminalKind::Succeeded, false)
    };
    let summary = if released && delete_failed {
        format!(
            "Cancelled offload run; released placement {reserve_op} on {instance}, but ephemeral machine deletion {} ended {}.",
            done.operation,
            done.state.as_str()
        )
    } else if released {
        format!("Cancelled offload run; released placement {reserve_op} on {instance}.")
    } else {
        format!(
            "Cancelled offload run; placement release {} ended {}.",
            done.operation,
            done.state.as_str()
        )
    };
    let mut output = Map::new();
    output.insert("decision".into(), json!("cancelled"));
    output.insert("instance".into(), json!(instance));
    output.insert("placement".into(), json!(reserve_op));
    output.insert("released".into(), json!(released));
    output.insert(
        "cleanup_operation".into(),
        json!(done.operation.to_string()),
    );
    Cleanup::Done { output, summary }
}

/// Compensation for `offload.run.v1`: releases the admitted placement reservation if `reserve`
/// succeeded and `cleanup` did not already release it. Falls back to the parent's settled output
/// (`placement`, `instance`, `owner`, `released`) and arguments so settled-record cache shedding
/// never turns compensation into `NoEffect`.
pub(crate) fn reverse_offload(undone: &Undone<'_>) -> Result<Reverse, String> {
    let args = serde_json::from_value::<OffloadRunArguments>(undone.arguments.clone())
        .map_err(|e| e.to_string())?;
    if outcome_of(undone.children, KEY_CLEANUP).is_some_and(|c| c.state == TerminalKind::Succeeded)
        || outcome_of(undone.children, CLEANUP_KEY)
            .is_some_and(|c| c.state == TerminalKind::Succeeded)
        || undone.output.get("released").and_then(Value::as_bool) == Some(true)
    {
        return Ok(Reverse::NoEffect(
            "the offload run already released its placement reservation".into(),
        ));
    }

    let reserve_child =
        outcome_of(undone.children, KEY_RESERVE).filter(|c| c.state == TerminalKind::Succeeded);
    let placement = reserve_child.map(|c| c.operation.to_string()).or_else(|| {
        undone
            .output
            .get("placement")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    });
    let Some(placement) = placement else {
        return Ok(Reverse::NoEffect(
            "the offload run admitted no placement reservation".into(),
        ));
    };

    let plan = outcome_of(undone.children, KEY_PLAN);
    let advise = outcome_of(undone.children, KEY_ADVISE);
    let empty_map = Map::new();
    let fallback_instance = undone
        .output
        .get("instance")
        .and_then(Value::as_str)
        .or(args.instance.as_deref());
    let (instance, owner) = match reserve_instance_and_owner(
        reserve_child.map_or(&empty_map, |c| &c.output),
        plan.map(|c| &c.output),
        advise.map(|c| &c.output),
        fallback_instance,
    ) {
        Some((inst, own)) => (
            inst,
            own.or_else(|| {
                undone
                    .output
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            }),
        ),
        None => {
            return Ok(Reverse::NoEffect(
                "the offload run's placement instance could not be determined".into(),
            ));
        }
    };
    Ok(Reverse::With(release_arguments_from(
        owner.as_deref(),
        &instance,
        &placement,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::Timestamp;
    use sw_kernel_types::{CapabilityName, OperationId};

    fn op_id(seed: u128) -> OperationId {
        OperationId::from_parts(Timestamp::UNIX_EPOCH, seed)
    }

    fn outcome(
        key_str: &str,
        cap_str: &str,
        id: OperationId,
        state: TerminalKind,
        output: Map<String, Value>,
        error: Option<&str>,
    ) -> ChildOutcome {
        ChildOutcome {
            key: IntentKey::new(key_str).expect("key"),
            capability: CapabilityName::new(cap_str).expect("cap"),
            operation: id,
            state,
            summary: String::new(),
            output,
            error: error.map(str::to_owned),
        }
    }

    #[test]
    fn failed_normal_release_still_dispatches_placement_release_under_cleanup_key() {
        let mut reserve_out = Map::new();
        reserve_out.insert("ledger".into(), json!({"instance": "boat-1"}));
        let children = vec![
            outcome(
                KEY_RESERVE,
                crate::APPLY,
                op_id(10),
                TerminalKind::Succeeded,
                reserve_out,
                None,
            ),
            outcome(
                KEY_CLEANUP,
                crate::RELEASE,
                op_id(11),
                TerminalKind::Failed,
                Map::new(),
                Some("transient release error"),
            ),
        ];
        let args =
            json!({"instance": "boat-1", "machine": "boat-1/bound", "command": ["echo", "hi"]});
        let cancelled = Cancelled {
            operation: op_id(1),
            arguments: &args,
            children: &children,
        };
        match cleanup_offload(&cancelled) {
            Cleanup::Child(spec) => {
                assert_eq!(spec.capability.as_str(), crate::RELEASE);
                assert_eq!(spec.arguments["instance"], json!("boat-1"));
                assert_eq!(spec.arguments["placement"], json!(op_id(10).to_string()));
            }
            other => panic!("expected Cleanup::Child(placement.release.v1), got {other:?}"),
        }
    }

    #[test]
    fn cleanup_summary_distinguishes_failed_delete_from_failed_release() {
        let mut reserve_out = Map::new();
        reserve_out.insert("ledger".into(), json!({"instance": "boat-1"}));
        let args = json!({"instance": "boat-1", "command": ["echo", "hi"]});

        // Case 1: offload.cleanup.v1 failed because delete failed, while placement release succeeded.
        let delete_failed_children = vec![
            outcome(
                KEY_RESERVE,
                crate::APPLY,
                op_id(20),
                TerminalKind::Succeeded,
                reserve_out.clone(),
                None,
            ),
            outcome(
                CLEANUP_KEY,
                crate::OFFLOAD_CLEANUP,
                op_id(21),
                TerminalKind::Failed,
                Map::new(),
                Some(
                    "offload cleanup cleanup-machine child op_x ended failed: delete refused (placement release succeeded=true)",
                ),
            ),
        ];
        match cleanup_offload(&Cancelled {
            operation: op_id(2),
            arguments: &args,
            children: &delete_failed_children,
        }) {
            Cleanup::Done { output, summary } => {
                assert_eq!(output["released"], json!(true));
                assert!(
                    summary.contains("released placement")
                        && summary.contains("ephemeral machine deletion"),
                    "unexpected summary: {summary}"
                );
            }
            other => panic!("expected Cleanup::Done, got {other:?}"),
        }

        // Case 2: offload.cleanup.v1 failed because placement release itself failed.
        let release_failed_children = vec![
            outcome(
                KEY_RESERVE,
                crate::APPLY,
                op_id(30),
                TerminalKind::Succeeded,
                reserve_out,
                None,
            ),
            outcome(
                CLEANUP_KEY,
                crate::OFFLOAD_CLEANUP,
                op_id(31),
                TerminalKind::Failed,
                Map::new(),
                Some(
                    "offload cleanup release child op_y ended failed: release failed (placement release succeeded=false)",
                ),
            ),
        ];
        match cleanup_offload(&Cancelled {
            operation: op_id(3),
            arguments: &args,
            children: &release_failed_children,
        }) {
            Cleanup::Done { output, summary } => {
                assert_eq!(output["released"], json!(false));
                assert!(
                    summary.contains("placement release") && summary.contains("ended failed"),
                    "unexpected summary: {summary}"
                );
            }
            other => panic!("expected Cleanup::Done, got {other:?}"),
        }
    }
}
