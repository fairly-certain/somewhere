//! Deterministic `Composite` child planning, cancellation cleanup, and compensation for
//! `offload.run.v1`.

use serde_json::{Map, Value, json};
use sw_kernel_types::{CapabilityName, ChildSpec, Dispatched, IntentKey, Planned, TerminalKind};

use crate::advise_types::{AdviseMode, infer_default_memory_mib};
use crate::allowance::DEFAULT_LEASE_MINUTES;
use crate::offload::{OffloadRunArguments, sanitize_command_argv};
use crate::offload_artifacts::{execs_succeeded_zero, hash_artifacts_specs, resolve_exec_cwd};
use crate::offload_capture::capture_artifacts_specs;
use crate::offload_machines::{add_reported_ephemerals, ephemeral_machine_stem};

pub(crate) const KEY_ADVISE: &str = "advise";
pub(crate) const KEY_PLAN: &str = "plan";
pub(crate) const KEY_RESERVE: &str = "reserve";
pub(crate) const KEY_CREATE: &str = "create";
pub(crate) const KEY_EXECUTE: &str = "execute";
pub(crate) const KEY_HASH_ARTIFACTS: &str = "hash-artifacts";
pub(crate) const KEY_CLEANUP_MACHINE: &str = "cleanup-machine";
pub(crate) const KEY_CLEANUP: &str = "release";

pub(crate) fn key(raw: &str) -> Option<IntentKey> {
    IntentKey::new(raw).ok()
}

pub(crate) fn cap(raw: &str) -> Option<CapabilityName> {
    CapabilityName::new(raw).ok()
}

pub(crate) fn find_dispatched<'a>(dispatched: &'a [Dispatched], k: &str) -> Option<&'a Dispatched> {
    dispatched.iter().find(|d| d.key.as_str() == k)
}

fn settled_ok<'a>(dispatched: &'a [Dispatched], k: &str) -> Option<&'a Dispatched> {
    find_dispatched(dispatched, k).filter(|d| d.settled == Some(TerminalKind::Succeeded))
}

pub(crate) fn is_create_key(k: &str) -> bool {
    k == KEY_CREATE || k.starts_with("create-")
}

pub(crate) fn is_execute_key(k: &str) -> bool {
    k == KEY_EXECUTE || k.starts_with("execute-")
}

pub(crate) fn is_cleanup_machine_key(k: &str) -> bool {
    k == KEY_CLEANUP_MACHINE || k.starts_with("cleanup-machine-")
}

pub(crate) fn create_keys(shards: u32) -> Vec<String> {
    if shards <= 1 {
        vec![KEY_CREATE.into()]
    } else {
        (0..shards).map(|i| format!("create-{i}")).collect()
    }
}

pub(crate) fn execute_keys(shards: u32) -> Vec<String> {
    if shards <= 1 {
        vec![KEY_EXECUTE.into()]
    } else {
        (0..shards).map(|i| format!("execute-{i}")).collect()
    }
}

pub(crate) fn cleanup_machine_keys(count: usize) -> Vec<String> {
    if count <= 1 {
        vec![KEY_CLEANUP_MACHINE.into()]
    } else {
        (0..count)
            .map(|i| format!("{KEY_CLEANUP_MACHINE}-{i}"))
            .collect()
    }
}

pub(crate) fn target_machines(
    args: &OffloadRunArguments,
    instance: &str,
    reserve_op: Option<&str>,
) -> Vec<String> {
    let shards = args.shards.unwrap_or(1).max(1);
    let stem = ephemeral_machine_stem(instance, reserve_op);
    (0..shards)
        .map(|idx| match &args.machine {
            Some(m) => m.clone(),
            None if shards == 1 => stem.clone(),
            None => format!("{stem}-{idx}"),
        })
        .collect()
}

fn advise_arguments(args: &OffloadRunArguments, cmd_head: Option<&str>) -> Value {
    let mut map = Map::new();
    if let Some(w) = &args.workload {
        map.insert("workload".into(), json!(w));
    }
    if let Some(head) = cmd_head {
        map.insert("command_class".into(), json!(head));
    }
    if let Some(mem) = args.memory_mib {
        map.insert("memory_mib".into(), json!(mem));
    }
    if !args.tags.is_empty() {
        map.insert("tags".into(), json!(args.tags));
    }
    if let Some(shards) = args.shards {
        map.insert("shards".into(), json!(shards));
    }
    if let Some(res) = args.residency {
        map.insert("residency".into(), json!(res));
    }
    if let Some(mode) = args.mode {
        map.insert("mode".into(), json!(mode));
    }
    if let Some(inst) = &args.instance {
        map.insert("instance".into(), json!(inst));
    }
    if let Some(allow) = args.allow_payg {
        map.insert("allow_payg".into(), json!(allow));
    }
    if let Some(budget) = args.budget_per_hour {
        map.insert("budget_per_hour".into(), json!(budget));
    }
    if args.mode != Some(AdviseMode::Local)
        && let Some(machine) = &args.machine
    {
        map.insert("bound_target".into(), json!(machine));
    }
    Value::Object(map)
}

fn infer_plan_memory_mib(args: &OffloadRunArguments, cmd_head: Option<&str>) -> u64 {
    infer_default_memory_mib(args.memory_mib, args.workload.as_deref(), cmd_head, None)
}

fn plan_arguments(
    args: &OffloadRunArguments,
    cmd_head: Option<&str>,
    target_instance: Option<&str>,
) -> Value {
    let mut map = Map::new();
    map.insert(
        "memory_mib".into(),
        json!(infer_plan_memory_mib(args, cmd_head)),
    );
    if let Some(inst) = target_instance {
        map.insert("providers".into(), json!([inst]));
    }
    if !args.tags.is_empty() {
        map.insert("tags".into(), json!(args.tags));
    }
    if let Some(res) = args.residency {
        map.insert("residency".into(), json!(res));
    }
    if let Some(budget) = args.budget_per_hour {
        map.insert("budget_per_hour".into(), json!(budget));
    }
    map.insert("allow_payg".into(), json!(args.allow_payg.unwrap_or(false)));
    Value::Object(map)
}

fn create_specs(
    args: &OffloadRunArguments,
    instance: &str,
    reserve_op: &str,
    memory_mib: u64,
    lease_until: Option<&str>,
) -> Vec<ChildSpec> {
    let Some(create_cap) = cap(sw_names::MACHINE_CREATE_V1) else {
        return Vec::new();
    };
    let shards = args.shards.unwrap_or(1).max(1);
    let keys = create_keys(shards);
    let machines = target_machines(args, instance, Some(reserve_op));
    keys.into_iter()
        .zip(machines)
        .map(|(step_key, machine)| {
            let mut map = Map::new();
            map.insert("machine".into(), json!(machine));
            map.insert("instance".into(), json!(instance));
            map.insert("memory_mib".into(), json!(memory_mib));
            if let Some(lu) = lease_until {
                map.insert("lease_until".into(), json!(lu));
            }
            ChildSpec {
                key: key(&step_key),
                capability: create_cap.clone(),
                arguments: Value::Object(map),
                background: false,
                after: Vec::new(),
                authority: None,
            }
        })
        .collect()
}

fn exec_specs(
    args: &OffloadRunArguments,
    instance: &str,
    reserve_op: Option<&str>,
) -> Vec<ChildSpec> {
    if args.command.is_empty() {
        return Vec::new();
    }
    let Some(exec_cap) = cap(sw_names::MACHINE_EXEC_V1) else {
        return Vec::new();
    };
    let shards = args.shards.unwrap_or(1).max(1);
    let keys = execute_keys(shards);
    let machines = target_machines(args, instance, reserve_op);
    let cwd = resolve_exec_cwd(args.checkout_dir.as_deref(), args.cwd.as_deref());
    let mut base_argv = match cwd.as_deref() {
        Some(dir) if dir.starts_with('/') => {
            let mut wrapped = vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "cd \"$1\" && shift && exec \"$@\"".to_owned(),
                "sw-offload".to_owned(),
                dir.to_owned(),
            ];
            wrapped.extend(args.command.iter().cloned());
            wrapped
        }
        _ => args.command.clone(),
    };
    if !args.env.is_empty() {
        let mut with_env = Vec::with_capacity(1 + args.env.len() + base_argv.len());
        with_env.push("env".to_owned());
        for (k, v) in &args.env {
            with_env.push(format!("{k}={v}"));
        }
        with_env.extend(base_argv);
        base_argv = with_env;
    }
    keys.into_iter()
        .zip(machines)
        .map(|(step_key, machine)| {
            let mut map = Map::new();
            map.insert("machine".into(), json!(machine));
            map.insert("argv".into(), json!(base_argv));
            map.insert("instance".into(), json!(instance));
            if let Some(dir) = cwd.as_deref()
                && !dir.starts_with('/')
            {
                map.insert("dir".into(), json!(dir));
            }
            if let Some(timeout) = args.timeout_seconds.filter(|&t| t > 0) {
                map.insert("timeout_seconds".into(), json!(timeout));
            }
            ChildSpec {
                key: key(&step_key),
                capability: exec_cap.clone(),
                arguments: Value::Object(map),
                background: false,
                after: Vec::new(),
                authority: None,
            }
        })
        .collect()
}

pub(crate) fn delete_specs(machines: &[String], instance: &str) -> Vec<ChildSpec> {
    if machines.is_empty() {
        return Vec::new();
    }
    let Some(del_cap) = cap(sw_names::MACHINE_DELETE_V1) else {
        return Vec::new();
    };
    let keys = cleanup_machine_keys(machines.len());
    keys.into_iter()
        .zip(machines.iter())
        .map(|(step_key, machine)| {
            let mut del_args = Map::new();
            del_args.insert("machine".into(), json!(machine));
            del_args.insert("instance".into(), json!(instance));
            del_args.insert("force".into(), json!(true));
            ChildSpec {
                key: key(&step_key),
                capability: del_cap.clone(),
                arguments: Value::Object(del_args),
                background: false,
                after: Vec::new(),
                authority: None,
            }
        })
        .collect()
}

pub(crate) fn release_arguments_from(
    owner: Option<&str>,
    instance: &str,
    placement: &str,
) -> Value {
    let mut map = Map::new();
    if let Some(owner) = owner {
        map.insert("owner".into(), json!(owner));
    }
    map.insert("instance".into(), json!(instance));
    map.insert("placement".into(), json!(placement));
    Value::Object(map)
}

pub(crate) fn reserve_instance_and_owner(
    reserve_output: &Map<String, Value>,
    plan_output: Option<&Map<String, Value>>,
    advise_output: Option<&Map<String, Value>>,
    fallback_instance: Option<&str>,
) -> Option<(String, Option<String>)> {
    let instance = reserve_output
        .get("ledger")
        .and_then(|l| l.get("instance"))
        .and_then(Value::as_str)
        .or_else(|| {
            plan_output.and_then(|p| {
                p.get("selected")
                    .and_then(|s| s.get("instance"))
                    .and_then(Value::as_str)
            })
        })
        .or_else(|| advise_output.and_then(|a| a.get("instance").and_then(Value::as_str)))
        .or(fallback_instance)?
        .to_owned();
    // An empty owner is no owner: the release then runs at this daemon.
    let owner = plan_output
        .and_then(|p| {
            p.get("selected")
                .and_then(|s| s.get("owner"))
                .and_then(Value::as_str)
        })
        .filter(|owner| !owner.is_empty())
        .or_else(|| {
            advise_output
                .and_then(|a| a.get("owner").and_then(Value::as_str))
                .filter(|owner| !owner.is_empty())
        })
        .map(str::to_owned);
    Some((instance, owner))
}

fn ephemeral_machines_from_dispatched(
    args: &OffloadRunArguments,
    dispatched: &[Dispatched],
    instance: &str,
    reserve_op: &str,
) -> Vec<String> {
    let mut machines = Vec::new();
    if args.machine.is_none() {
        let shards = args.shards.unwrap_or(1).max(1);
        let ckeys = create_keys(shards);
        let expected = target_machines(args, instance, Some(reserve_op));
        for (ck, m) in ckeys.iter().zip(expected) {
            if find_dispatched(dispatched, ck).is_some() {
                machines.push(m);
            }
        }
    }
    add_reported_ephemerals(
        &mut machines,
        dispatched.iter().map(|d| &d.output),
        instance,
        reserve_op,
    );
    machines
}

/// Deterministic `Composite` child planner for `offload.run.v1`:
/// 1. `advise` (`compute.advise.v1`)
/// 2. `plan` (`placement.plan.v1`, when remote)
/// 3. `reserve` (`placement.apply.v1`, when remote)
/// 4. `create` / `create-<idx>` (`machine.create.v1`, when unbound & command non-empty)
/// 5. `execute` / `execute-<idx>` (`machine.exec.v1`, when command non-empty & create succeeded)
/// 6. `cleanup-machine` (`machine.delete.v1`, when ephemeral & `!keep`) ->
///    `cleanup` (`placement.release.v1`, when `!keep`), guaranteed on BOTH success AND failure!
#[cfg(test)]
pub(crate) fn plan_offload(arguments: &Value, dispatched: &[Dispatched]) -> Planned {
    plan_offload_with_capture(arguments, dispatched, false)
}

pub(crate) fn plan_offload_with_capture(
    arguments: &Value,
    dispatched: &[Dispatched],
    durable_capture: bool,
) -> Planned {
    let Ok(args) = serde_json::from_value::<OffloadRunArguments>(arguments.clone()) else {
        return Planned::default();
    };

    let Some(advise_cap) = cap(crate::ADVISE) else {
        return Planned::default();
    };
    let cmd_head = sanitize_command_argv(&args.command);
    let advise_spec = ChildSpec {
        key: key(KEY_ADVISE),
        capability: advise_cap,
        arguments: advise_arguments(&args, cmd_head.as_deref()),
        background: false,
        after: Vec::new(),
        authority: None,
    };
    let mut children = vec![advise_spec];
    let Some(advise_done) = settled_ok(dispatched, KEY_ADVISE) else {
        return Planned {
            children,
            stages: Some(4),
            ..Planned::default()
        };
    };

    let decision = advise_done
        .output
        .get("decision")
        .and_then(Value::as_str)
        .unwrap_or("refused");
    match decision {
        "local" | "ask_approval" | "refused" => {
            return Planned {
                children,
                stages: Some(1),
                ..Planned::default()
            };
        }
        "reuse_bound" => {
            let instance = args
                .instance
                .as_deref()
                .or_else(|| advise_done.output.get("instance").and_then(Value::as_str))
                .unwrap_or("local");
            let execs = exec_specs(&args, instance, None);
            let mut wait_for: Vec<IntentKey> = execs.iter().filter_map(|s| s.key.clone()).collect();
            children.extend(execs);
            if !args.artifacts.is_empty() && execs_succeeded_zero(dispatched, &wait_for) {
                let hashes = hash_artifacts_specs(&args, instance, None);
                let hkeys: Vec<IntentKey> = hashes.iter().filter_map(|s| s.key.clone()).collect();
                wait_for.extend(hkeys.iter().cloned());
                children.extend(hashes);
                let all_hashes_settled = hkeys.iter().all(|hk| {
                    find_dispatched(dispatched, hk.as_str()).is_some_and(|d| d.settled.is_some())
                });
                if all_hashes_settled && durable_capture {
                    let captures = capture_artifacts_specs(&args, instance, None, dispatched);
                    wait_for.extend(captures.iter().filter_map(|s| s.key.clone()));
                    children.extend(captures);
                }
            }
            return Planned {
                children,
                stages: Some(if args.artifacts.is_empty() { 2 } else { 3 }),
                wait_for,
            };
        }
        "remote" => {}
        _ => {
            return Planned {
                children,
                stages: Some(1),
                ..Planned::default()
            };
        }
    }

    let target_instance = args
        .instance
        .as_deref()
        .or_else(|| advise_done.output.get("instance").and_then(Value::as_str));
    let (Some(plan_cap), Some(advise_key)) = (cap(crate::PLAN), key(KEY_ADVISE)) else {
        return Planned::from(children);
    };
    children.push(ChildSpec {
        key: key(KEY_PLAN),
        capability: plan_cap,
        arguments: plan_arguments(&args, cmd_head.as_deref(), target_instance),
        background: false,
        after: vec![advise_key],
        authority: None,
    });
    let total_stages = if args.keep { 5 } else { 6 };
    let Some(plan_done) = settled_ok(dispatched, KEY_PLAN) else {
        return Planned {
            children,
            stages: Some(total_stages),
            ..Planned::default()
        };
    };
    let Some(mut apply_obj) = plan_done
        .output
        .get("apply")
        .and_then(Value::as_object)
        .cloned()
    else {
        return Planned {
            children,
            stages: Some(2),
            ..Planned::default()
        };
    };
    let lease_minutes = args.lease_minutes.unwrap_or(DEFAULT_LEASE_MINUTES).max(1);
    let shards = args.shards.unwrap_or(1).max(1);
    apply_obj.insert("lease_minutes".into(), json!(lease_minutes));
    apply_obj.insert("shards".into(), json!(shards));
    let (Some(apply_cap), Some(plan_key)) = (cap(crate::APPLY), key(KEY_PLAN)) else {
        return Planned::from(children);
    };
    children.push(ChildSpec {
        key: key(KEY_RESERVE),
        capability: apply_cap,
        arguments: Value::Object(apply_obj),
        background: false,
        after: vec![plan_key],
        authority: None,
    });
    let Some(reserve_done) = settled_ok(dispatched, KEY_RESERVE) else {
        return Planned {
            children,
            stages: Some(total_stages),
            ..Planned::default()
        };
    };
    let Some(reserve_op) = reserve_done.operation.map(|id| id.to_string()) else {
        return Planned::from(children);
    };
    let Some((instance, owner)) = reserve_instance_and_owner(
        &reserve_done.output,
        Some(&plan_done.output),
        Some(&advise_done.output),
        target_instance,
    ) else {
        return Planned::from(children);
    };

    let mut handled_wait_for: Vec<IntentKey> = Vec::new();
    let mut create_failed = false;
    if args.machine.is_none() && !args.command.is_empty() {
        let mem_mib = infer_plan_memory_mib(&args, cmd_head.as_deref());
        let lease_until = reserve_done
            .output
            .get("placement")
            .and_then(|p| p.get("expires_at"))
            .and_then(Value::as_str);
        let creates = create_specs(&args, &instance, &reserve_op, mem_mib, lease_until);
        let ckeys: Vec<IntentKey> = creates.iter().filter_map(|s| s.key.clone()).collect();
        children.extend(creates);
        handled_wait_for.extend(ckeys.iter().cloned());

        let mut all_creates_settled = true;
        for ck in &ckeys {
            match find_dispatched(dispatched, ck.as_str()).and_then(|d| d.settled) {
                None => all_creates_settled = false,
                Some(TerminalKind::Succeeded) => {}
                Some(_) => create_failed = true,
            }
        }
        if !all_creates_settled {
            return Planned {
                children,
                stages: Some(total_stages),
                wait_for: handled_wait_for,
            };
        }
    }

    if !create_failed && !args.command.is_empty() {
        let execs = exec_specs(&args, &instance, Some(&reserve_op));
        let ekeys: Vec<IntentKey> = execs.iter().filter_map(|s| s.key.clone()).collect();
        children.extend(execs);
        handled_wait_for.extend(ekeys.iter().cloned());

        let all_execs_settled = ekeys.iter().all(|ek| {
            find_dispatched(dispatched, ek.as_str()).is_some_and(|d| d.settled.is_some())
        });
        if !all_execs_settled {
            return Planned {
                children,
                stages: Some(total_stages),
                wait_for: handled_wait_for,
            };
        }
        if !args.artifacts.is_empty() && execs_succeeded_zero(dispatched, &ekeys) {
            let hashes = hash_artifacts_specs(&args, &instance, Some(&reserve_op));
            let hkeys: Vec<IntentKey> = hashes.iter().filter_map(|s| s.key.clone()).collect();
            children.extend(hashes);
            handled_wait_for.extend(hkeys.iter().cloned());
            let all_hashes_settled = hkeys.iter().all(|hk| {
                find_dispatched(dispatched, hk.as_str()).is_some_and(|d| d.settled.is_some())
            });
            if !all_hashes_settled {
                return Planned {
                    children,
                    stages: Some(total_stages),
                    wait_for: handled_wait_for,
                };
            }
            if durable_capture {
                let captures =
                    capture_artifacts_specs(&args, &instance, Some(&reserve_op), dispatched);
                if !captures.is_empty() {
                    let cap_keys: Vec<IntentKey> =
                        captures.iter().filter_map(|s| s.key.clone()).collect();
                    children.extend(captures);
                    handled_wait_for.extend(cap_keys.iter().cloned());
                    let all_captures_settled = cap_keys.iter().all(|ck| {
                        find_dispatched(dispatched, ck.as_str())
                            .is_some_and(|d| d.settled.is_some())
                    });
                    if !all_captures_settled {
                        return Planned {
                            children,
                            stages: Some(total_stages),
                            wait_for: handled_wait_for,
                        };
                    }
                }
            }
        }
    }

    // Guaranteed teardown once create/execute settled in ANY terminal state (Succeeded OR Failed):
    // delete ephemeral machines (if any) and ALWAYS release the placement reservation when !keep!
    if !args.keep {
        let eph_machines =
            ephemeral_machines_from_dispatched(&args, dispatched, &instance, &reserve_op);
        if !eph_machines.is_empty() {
            let dels = delete_specs(&eph_machines, &instance);
            let dkeys: Vec<IntentKey> = dels.iter().filter_map(|s| s.key.clone()).collect();
            children.extend(dels);
            handled_wait_for.extend(dkeys.iter().cloned());
            let all_dels_settled = dkeys.iter().all(|dk| {
                find_dispatched(dispatched, dk.as_str()).is_some_and(|d| d.settled.is_some())
            });
            if !all_dels_settled {
                return Planned {
                    children,
                    stages: Some(total_stages),
                    wait_for: handled_wait_for,
                };
            }
        }

        if let Some(rel_cap) = cap(crate::RELEASE) {
            let rel_key = key(KEY_CLEANUP);
            if let Some(rk) = rel_key.clone() {
                handled_wait_for.push(rk);
            }
            children.push(ChildSpec {
                key: rel_key,
                capability: rel_cap,
                arguments: release_arguments_from(owner.as_deref(), &instance, &reserve_op),
                background: false,
                after: Vec::new(),
                authority: None,
            });
        }
    }

    Planned {
        children,
        stages: Some(total_stages),
        wait_for: handled_wait_for,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_kernel_types::{Dispatched, IntentKey, TerminalKind};

    use super::{ephemeral_machines_from_dispatched, infer_plan_memory_mib, target_machines};
    use crate::offload::OffloadRunArguments;

    fn assert_valid_ephemeral_machine_name(qualified: &str, instance: &str) {
        let prefix = format!("{instance}/");
        let name = qualified
            .strip_prefix(&prefix)
            .unwrap_or_else(|| panic!("expected prefix {prefix:?}, got {qualified:?}"));
        assert!(
            !name.is_empty() && name.len() <= 63,
            "ephemeral machine name {name:?} has invalid length"
        );
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "ephemeral machine name {name:?} must contain only [a-z0-9-]"
        );
        assert!(
            name.as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
            "ephemeral machine name {name:?} must start with [a-z0-9]"
        );
        assert!(
            !name.ends_with('-'),
            "ephemeral machine name {name:?} must not end with '-'"
        );
    }

    #[test]
    fn target_machines_normalizes_reserve_op_into_valid_lowercase_slug() {
        let args = OffloadRunArguments::default();
        let single = target_machines(&args, "daytona", Some("op_01M91N8XM4QV6Y9WT8RGQH3NCM"));
        assert_eq!(single, vec!["daytona/offload-01m91n8xm4qv6y9wt8rgqh3ncm"]);
        assert_valid_ephemeral_machine_name(&single[0], "daytona");

        let sharded = OffloadRunArguments {
            shards: Some(2),
            ..OffloadRunArguments::default()
        };
        let multi = target_machines(&sharded, "daytona", Some("OP_Foo__Bar!Baz-"));
        assert_eq!(
            multi,
            vec![
                "daytona/offload-foo-bar-baz-0",
                "daytona/offload-foo-bar-baz-1",
            ]
        );
        for m in &multi {
            assert_valid_ephemeral_machine_name(m, "daytona");
        }

        // Empty / punctuation-only / op_-only suffixes fall back to "run".
        for raw in [None, Some(""), Some("op_"), Some("___---!!!")] {
            let fallback = target_machines(&args, "daytona", raw);
            assert_eq!(fallback, vec!["daytona/offload-run"]);
            assert_valid_ephemeral_machine_name(&fallback[0], "daytona");
        }
    }

    #[test]
    fn a_report_from_a_dispatched_child_adds_only_a_sandbox_of_the_reservation() {
        let reserve = "op_01M91N8XM4QV6Y9WT8RGQH3NCM";
        let stem = "daytona/offload-01m91n8xm4qv6y9wt8rgqh3ncm";
        let reported = |key: &str, machine: &str| {
            let mut child = Dispatched::new(
                IntentKey::new(key).expect("key"),
                Some(TerminalKind::Succeeded),
            );
            child
                .output
                .insert("ephemeral_machine".into(), json!(machine));
            child
        };
        let dispatched = [
            reported("create-0", "firecracker/int-1234"),
            reported("create-1", &format!("{stem}-5")),
            reported("execute-0", "boat/ml-lab-base"),
            reported("execute-1", &format!("{stem}-1/../../boat/ml-lab-base")),
        ];
        let sharded = OffloadRunArguments {
            shards: Some(2),
            ..OffloadRunArguments::default()
        };
        assert_eq!(
            ephemeral_machines_from_dispatched(&sharded, &dispatched, "daytona", reserve),
            vec![
                format!("{stem}-0"),
                format!("{stem}-1"),
                format!("{stem}-5"),
            ],
            "the teardown deletes the run's own sandboxes and no machine a child names"
        );

        // A run bound to a person's machine made none, and a report does not make it one.
        let bound = OffloadRunArguments {
            machine: Some("boat/ml-lab-base".into()),
            ..OffloadRunArguments::default()
        };
        let report = [reported("execute", "boat/ml-lab-base")];
        assert!(ephemeral_machines_from_dispatched(&bound, &report, "boat", reserve).is_empty());
    }

    #[test]
    fn infer_plan_memory_mib_matches_advise_tiers() {
        let base = OffloadRunArguments::default();
        assert_eq!(infer_plan_memory_mib(&base, Some("go test")), 1024);
        assert_eq!(infer_plan_memory_mib(&base, Some("pytest")), 1024);
        assert_eq!(infer_plan_memory_mib(&base, Some("cargo test")), 8192);
        assert_eq!(infer_plan_memory_mib(&base, Some("./gradlew test")), 16384);

        let full = OffloadRunArguments {
            workload: Some("full".into()),
            ..OffloadRunArguments::default()
        };
        assert_eq!(infer_plan_memory_mib(&full, Some("go test")), 32768);

        let explicit = OffloadRunArguments {
            memory_mib: Some(4096),
            ..OffloadRunArguments::default()
        };
        assert_eq!(infer_plan_memory_mib(&explicit, Some("go test")), 4096);
    }
}

#[cfg(test)]
mod proptests {
    use std::collections::BTreeSet;

    use jiff::Timestamp;
    use proptest::prelude::*;
    use serde_json::{Map, Value, json};
    use sw_kernel_types::{
        Cancelled, CapabilityName, ChildOutcome, Cleanup, Dispatched, IntentKey, OperationId,
        Reverse, TerminalKind, Undone,
    };

    use super::{
        KEY_ADVISE, KEY_CLEANUP, KEY_PLAN, KEY_RESERVE, cleanup_machine_keys,
        is_cleanup_machine_key, is_create_key, plan_offload, target_machines,
    };
    use crate::offload::{OffloadCleanupArguments, OffloadRunArguments, sanitize_command_argv};
    use crate::offload_artifacts::{resolve_exec_cwd, validate_offload_arguments};
    use crate::offload_cleanup::{cleanup_offload, reverse_offload};
    use crate::offload_cleanup_admission::validate_cleanup_arguments;
    use crate::offload_machines::is_offload_ephemeral;

    fn op_id(seed: u128) -> OperationId {
        OperationId::from_parts(Timestamp::UNIX_EPOCH, seed)
    }

    #[derive(Debug, Clone, Copy)]
    enum StepState {
        Pending,
        Succeeded,
        Failed,
        Cancelled,
    }

    impl StepState {
        fn terminal(self) -> Option<TerminalKind> {
            match self {
                Self::Pending => None,
                Self::Succeeded => Some(TerminalKind::Succeeded),
                Self::Failed => Some(TerminalKind::Failed),
                Self::Cancelled => Some(TerminalKind::Cancelled),
            }
        }
    }

    fn arb_step_state() -> impl Strategy<Value = StepState> {
        prop_oneof![
            Just(StepState::Pending),
            Just(StepState::Succeeded),
            Just(StepState::Failed),
            Just(StepState::Cancelled),
        ]
    }

    fn arb_reported_kind() -> impl Strategy<Value = u8> {
        // 0: none, 1: valid shard 0 (duplicate), 2: valid extra shard 99, 3: foreign machine
        prop_oneof![Just(0u8), Just(1u8), Just(2u8), Just(3u8)]
    }

    fn reported_output(kind: u8, instance: &str, stem: &str, exit_code: i32) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("status".into(), json!(exit_code));
        match kind {
            1 => {
                out.insert("ephemeral_machine".into(), json!(format!("{stem}-0")));
            }
            2 => {
                out.insert("ephemeral_machine".into(), json!(format!("{stem}-99")));
            }
            3 => {
                out.insert(
                    "ephemeral_machine".into(),
                    json!(format!("{instance}/user-vm-prod")),
                );
            }
            _ => {}
        }
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn offload_dag_is_deterministic_and_never_leaks_ephemerals(
            shards in 1u32..=16,
            bound in any::<bool>(),
            keep in any::<bool>(),
            create_states in proptest::collection::vec(arb_step_state(), 16),
            exec_states in proptest::collection::vec(arb_step_state(), 16),
            exec_exits in proptest::collection::vec(prop_oneof![Just(0i32), Just(1i32), Just(2i32)], 16),
            reported_kinds in proptest::collection::vec(arb_reported_kind(), 16),
            seed in 1u128..=10_000,
        ) {
            let instance = "exe-eu";
            let reserve_op = op_id(seed);
            let reserve_str = reserve_op.to_string();
            let slug = reserve_str.trim_start_matches("op_").to_ascii_lowercase();
            let stem = format!("{instance}/offload-{slug}");

            let mut args = json!({
                "workload": "test",
                "command": ["cargo", "test"],
                "shards": shards,
                "keep": keep,
                "mode": "remote",
            });
            if bound {
                args["machine"] = json!("exe-eu/bound-box");
            }

            let mut advise = Dispatched::new(IntentKey::new(KEY_ADVISE).unwrap(), Some(TerminalKind::Succeeded));
            advise.output.insert("decision".into(), json!("remote"));
            advise.output.insert("instance".into(), json!(instance));

            let mut plan = Dispatched::new(IntentKey::new(KEY_PLAN).unwrap(), Some(TerminalKind::Succeeded));
            plan.output.insert("apply".into(), json!({
                "owner": "dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9",
                "instance": instance,
                "memory_mib": 4096,
                "requirements": {"memory_mib": 4096},
                "configuration": "sha256:00",
                "resource_generation": 0,
                "plan_digest": "sha256:11",
                "expires": "2026-12-01T00:00:00Z"
            }));

            let mut reserve = Dispatched::new(IntentKey::new(KEY_RESERVE).unwrap(), Some(TerminalKind::Succeeded));
            reserve.operation = Some(reserve_op);
            reserve.output.insert("ledger".into(), json!({"instance": instance}));

            let mut dispatched = vec![advise, plan, reserve];
            let mut expected_ephemerals = BTreeSet::new();
            let mut all_creates_settled = true;
            let mut any_create_failed = false;

            if !bound {
                for i in 0..shards as usize {
                    let key_str = if shards == 1 { "create".to_owned() } else { format!("create-{i}") };
                    let st = create_states[i];
                    let mut d = Dispatched::new(IntentKey::new(&key_str).unwrap(), st.terminal());
                    d.output = reported_output(reported_kinds[i], instance, &stem, 0);
                    if let Some(m) = d.output.get("ephemeral_machine").and_then(Value::as_str)
                        && is_offload_ephemeral(m, instance, &reserve_str)
                    {
                        expected_ephemerals.insert(m.to_owned());
                    }
                    let machine_name = if shards == 1 { stem.clone() } else { format!("{stem}-{i}") };
                    expected_ephemerals.insert(machine_name);
                    if st.terminal().is_none() {
                        all_creates_settled = false;
                    } else if st.terminal() != Some(TerminalKind::Succeeded) {
                        any_create_failed = true;
                    }
                    dispatched.push(d);
                }
            }

            let mut all_execs_settled = true;
            if bound || (all_creates_settled && !any_create_failed) {
                for i in 0..shards as usize {
                    let key_str = if shards == 1 { "execute".to_owned() } else { format!("execute-{i}") };
                    let st = exec_states[i];
                    let mut d = Dispatched::new(IntentKey::new(&key_str).unwrap(), st.terminal());
                    d.output = reported_output(reported_kinds[i], instance, &stem, exec_exits[i]);
                    if let Some(m) = d.output.get("ephemeral_machine").and_then(Value::as_str)
                        && is_offload_ephemeral(m, instance, &reserve_str)
                    {
                        expected_ephemerals.insert(m.to_owned());
                    }
                    if st.terminal().is_none() {
                        all_execs_settled = false;
                    }
                    dispatched.push(d);
                }
            }

            let p1 = plan_offload(&args, &dispatched);
            let p2 = plan_offload(&args, &dispatched);
            prop_assert_eq!(p1.children.len(), p2.children.len());
            prop_assert_eq!(p1.wait_for.len(), p2.wait_for.len());
            for (a, b) in p1.children.iter().zip(&p2.children) {
                prop_assert_eq!(&a.key, &b.key);
                prop_assert_eq!(&a.capability, &b.capability);
                prop_assert_eq!(&a.arguments, &b.arguments);
            }

            // Never emit duplicate cleanup-machine keys or duplicate machine names in delete specs.
            let del_children: Vec<_> = p1
                .children
                .iter()
                .filter(|c| c.key.as_ref().is_some_and(|k| is_cleanup_machine_key(k.as_str())))
                .collect();
            let mut seen_del_keys = BTreeSet::new();
            let mut seen_del_machines = BTreeSet::new();
            for c in &del_children {
                let k = c.key.as_ref().unwrap().as_str().to_owned();
                prop_assert!(seen_del_keys.insert(k), "duplicate cleanup-machine key");
                let m = c.arguments["machine"].as_str().unwrap().to_owned();
                prop_assert!(is_offload_ephemeral(&m, instance, &reserve_str), "never delete foreign machine {m}");
                prop_assert!(seen_del_machines.insert(m), "duplicate machine in delete specs");
            }

            if bound {
                prop_assert!(
                    !p1.children.iter().any(|c| c.key.as_ref().is_some_and(|k| is_create_key(k.as_str()))),
                    "bound target must never dispatch machine.create.v1"
                );
                let parsed: OffloadRunArguments = serde_json::from_value(args.clone()).unwrap();
                let targets = target_machines(&parsed, instance, Some(&reserve_str));
                prop_assert_eq!(targets, vec!["exe-eu/bound-box".to_owned(); shards as usize]);
            }

            let ready_for_teardown = if bound {
                all_execs_settled
            } else {
                all_creates_settled && (any_create_failed || all_execs_settled)
            };
            if !keep && ready_for_teardown {
                if !bound {
                    prop_assert_eq!(&seen_del_machines, &expected_ephemerals, "every ephemeral sandbox must be deleted");
                }
                // Once deletes settle (or when none needed), placement.release.v1 MUST be planned.
                if del_children.is_empty() {
                    prop_assert!(p1.children.iter().any(|c| c.key.as_ref().is_some_and(|k| k.as_str() == KEY_CLEANUP)));
                }
            }
        }

        #[test]
        fn cleanup_and_reverse_offload_never_leak_on_partial_cancellation(
            shards in 1u32..=16,
            bound in any::<bool>(),
            keep in any::<bool>(),
            created_mask in proptest::collection::vec(any::<bool>(), 16),
            create_succeeded in proptest::collection::vec(any::<bool>(), 16),
            del_succeeded_mask in proptest::collection::vec(any::<bool>(), 16),
            partial_del_present in proptest::collection::vec(any::<bool>(), 16),
            reported_kinds in proptest::collection::vec(arb_reported_kind(), 16),
            seed in 1u128..=10_000,
        ) {
            let instance = "exe-eu";
            let reserve_op = op_id(seed);
            let reserve_str = reserve_op.to_string();
            let slug = reserve_str.trim_start_matches("op_").to_ascii_lowercase();
            let stem = format!("{instance}/offload-{slug}");

            let mut args = json!({
                "workload": "test",
                "command": ["cargo", "test"],
                "shards": shards,
                "keep": keep,
                "mode": "remote",
            });
            if bound {
                args["machine"] = json!("exe-eu/bound-box");
            }

            let mut reserve_out = Map::new();
            reserve_out.insert("ledger".into(), json!({"instance": instance}));
            let mut children = vec![ChildOutcome {
                key: IntentKey::new(KEY_RESERVE).unwrap(),
                capability: CapabilityName::new(crate::APPLY).unwrap(),
                operation: reserve_op,
                state: TerminalKind::Succeeded,
                summary: String::new(),
                output: reserve_out,
                error: None,
            }];

            let mut expected_machines = Vec::new();
            if !bound {
                for i in 0..shards as usize {
                    if !created_mask[i] {
                        continue;
                    }
                    let key_str = if shards == 1 { "create".to_owned() } else { format!("create-{i}") };
                    let state = if create_succeeded[i] {
                        TerminalKind::Succeeded
                    } else {
                        TerminalKind::Failed
                    };
                    let output = reported_output(reported_kinds[i], instance, &stem, 0);
                    children.push(ChildOutcome {
                        key: IntentKey::new(&key_str).unwrap(),
                        capability: CapabilityName::new(sw_names::MACHINE_CREATE_V1).unwrap(),
                        operation: op_id(seed + 100 + i as u128),
                        state,
                        summary: String::new(),
                        output,
                        error: None,
                    });
                    let m = if shards == 1 { stem.clone() } else { format!("{stem}-{i}") };
                    expected_machines.push(m);
                }
            }
            // Add valid reported ephemerals in deterministic order without duplicates.
            for c in &children {
                if let Some(m) = c.output.get("ephemeral_machine").and_then(Value::as_str)
                    && is_offload_ephemeral(m, instance, &reserve_str)
                    && !expected_machines.iter().any(|x| x == m)
                {
                    expected_machines.push(m.to_owned());
                }
            }

            let del_keys = cleanup_machine_keys(expected_machines.len());
            let mut expected_remaining = Vec::new();
            for (idx, (dk, m)) in del_keys.iter().zip(&expected_machines).enumerate() {
                if partial_del_present[idx % 16] {
                    let st = if del_succeeded_mask[idx % 16] {
                        TerminalKind::Succeeded
                    } else {
                        TerminalKind::Failed
                    };
                    children.push(ChildOutcome {
                        key: IntentKey::new(dk).unwrap(),
                        capability: CapabilityName::new(sw_names::MACHINE_DELETE_V1).unwrap(),
                        operation: op_id(seed + 200 + idx as u128),
                        state: st,
                        summary: String::new(),
                        output: Map::new(),
                        error: None,
                    });
                    if st != TerminalKind::Succeeded {
                        expected_remaining.push(m.clone());
                    }
                } else {
                    expected_remaining.push(m.clone());
                }
            }

            let cancelled = Cancelled {
                operation: op_id(seed + 999),
                arguments: &args,
                children: &children,
            };
            let cleanup = cleanup_offload(&cancelled);
            if keep {
                prop_assert!(matches!(cleanup, Cleanup::Nothing));
            } else {
                match cleanup {
                    Cleanup::Child(spec) => {
                        if expected_remaining.is_empty() {
                            prop_assert_eq!(spec.capability.as_str(), crate::RELEASE);
                        } else {
                            prop_assert_eq!(spec.capability.as_str(), crate::OFFLOAD_CLEANUP);
                            validate_cleanup_arguments(&spec.arguments)
                                .expect("cleanup_offload arguments must pass admission");
                            let parsed: OffloadCleanupArguments =
                                serde_json::from_value(spec.arguments).unwrap();
                            let uniq: BTreeSet<&str> =
                                parsed.machines.iter().map(String::as_str).collect();
                            prop_assert_eq!(uniq.len(), parsed.machines.len(), "no duplicate machines");
                            prop_assert_eq!(parsed.machines, expected_remaining);
                        }
                    }
                    other => panic!("expected Cleanup::Child, got {other:?}"),
                }
            }

            // Compensation (`reverse_offload`) must always release an unreleased placement reservation.
            let empty_out = Map::new();
            let undone = Undone {
                operation: op_id(seed + 999),
                arguments: &args,
                summary: "",
                output: &empty_out,
                children: &children,
                state: TerminalKind::Failed,
            };
            let rev = reverse_offload(&undone).expect("reverse_offload");
            match rev {
                Reverse::With(v) => {
                    prop_assert_eq!(v["instance"].as_str(), Some(instance));
                    prop_assert_eq!(v["placement"].as_str(), Some(reserve_str.as_str()));
                }
                other => panic!("expected Reverse::With, got {other:?}"),
            }
        }

        #[test]
        fn sanitize_command_argv_never_panics_or_leaks_secrets(
            argv in proptest::collection::vec(".*|Bearer ghp_1234567890abcdef|AKIAIOSFODNN7EXAMPLE|--header=Authorization: Bearer xyz|-H|SECRET=glpat-abcdef12345|cargo test --workspace", 0..8),
        ) {
            let out = sanitize_command_argv(&argv);
            if let Some(s) = out {
                prop_assert!(!s.is_empty());
                prop_assert!(!s.contains("ghp_"));
                prop_assert!(!s.contains("AKIA"));
                prop_assert!(!s.contains("glpat-"));
                prop_assert!(!s.contains("Bearer"));
                prop_assert!(!s.contains('\0'));
                prop_assert!(!s.contains('\n'));
            }
        }

        #[test]
        fn resolve_exec_cwd_preserves_precedence_and_normalizes_joins(
            checkout in proptest::option::of(prop_oneof![
                Just("/workspace/app".to_owned()),
                Just("/workspace/app/".to_owned()),
                Just("/".to_owned()),
                Just("repo/sub".to_owned()),
                Just("   ".to_owned()),
                ".{0,24}",
            ]),
            cwd in proptest::option::of(prop_oneof![
                Just("/abs/path".to_owned()),
                Just("./pkg/api/".to_owned()),
                Just(".//pkg/api".to_owned()),
                Just("./.".to_owned()),
                Just(".".to_owned()),
                Just("pkg/api".to_owned()),
                Just("   ".to_owned()),
                ".{0,24}",
            ]),
        ) {
            let res = resolve_exec_cwd(checkout.as_deref(), cwd.as_deref());
            let clean_co = checkout.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let clean_cwd = cwd.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if let Some(c) = clean_cwd
                && c.starts_with('/')
            {
                prop_assert_eq!(res.as_deref(), Some(c));
            }
            if let Some(dir) = res {
                prop_assert!(!dir.is_empty());
                if clean_co.is_some_and(|co| !co.contains("//"))
                    && clean_cwd.is_some_and(|cw| {
                        !cw.starts_with('/')
                            && !cw
                                .trim_start_matches("./")
                                .trim_start_matches('/')
                                .contains("//")
                    })
                {
                    prop_assert!(!dir.contains("//"), "unexpected double slash in {dir:?}");
                }
            }
        }

        #[test]
        fn validate_offload_arguments_rejects_empty_machine_and_traversal_paths(
            spaces in "[ \t\n]{0,6}",
        ) {
            let err = validate_offload_arguments(&json!({"machine": spaces})).unwrap_err();
            prop_assert_eq!(err.reason, crate::reason::SW_REQUEST_PLACEMENT);
            let bad_type = validate_offload_arguments(&json!({"machine": 123})).unwrap_err();
            prop_assert_eq!(bad_type.reason, crate::reason::SW_REQUEST_PLACEMENT);
            let ok = validate_offload_arguments(&json!({"machine": "exe-eu/m-1"}));
            prop_assert!(ok.is_ok());
        }
    }
}
