//! Parent-operation binding verification for `offload.capture-artifacts.v1`.
//!
//! Enforces before any provider call that the capture child belongs to an `offload.run.v1`
//! parent in the same `ContextId`, targets only that parent's authorised instance and machine,
//! uses the exact canonical checkout root reported by the settled `hash-artifacts*` step, and
//! requests only declared `{path, sha256}` entries matching that settled hash output.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use sw_kernel_types::{EffectCall, OperationId, OperationState, Scope, Terminal};

use crate::Family;
use crate::failure::ComputeFailure;
use crate::offload::OffloadRunArguments;
use crate::offload_artifacts::{
    normalize_declared_artifacts, valid_sha256_digest, validate_artifact_path,
};
use crate::offload_artifacts_hash::parse_hash_stdout;
use crate::offload_capture::OffloadCaptureArtifactsArguments;
use crate::offload_plan::{
    KEY_ADVISE, KEY_HASH_ARTIFACTS, KEY_PLAN, KEY_RESERVE, key, reserve_instance_and_owner,
    target_machines,
};

async fn child_summary(
    daemon: &sw_compose::FamilyDaemon,
    parent_id: OperationId,
    step: &str,
) -> Option<(OperationId, sw_compose::OperationSummary)> {
    let k = key(step)?;
    let id = daemon
        .by_key(Scope::Child(parent_id), k)
        .await
        .ok()
        .flatten()?;
    let summary = daemon.operation(id).await.ok().flatten()?;
    Some((id, summary))
}

pub(crate) async fn verify_parent_binding(
    family: &Family,
    args: &OffloadCaptureArtifactsArguments,
    call: &EffectCall<'_>,
) -> Result<OperationId, ComputeFailure> {
    let daemon = family.daemon()?;
    let self_op = daemon
        .operation(call.attempt.operation)
        .await
        .map_err(|e| ComputeFailure::Effect(format!("lookup capture operation: {e}")))?
        .ok_or_else(|| {
            ComputeFailure::Effect("capture operation missing from daemon store".into())
        })?;
    let parent_id = self_op.parent.ok_or_else(|| {
        ComputeFailure::Effect(
            "offload.capture-artifacts.v1 requires a parent offload.run.v1 operation".into(),
        )
    })?;
    let parent_op = daemon
        .operation(parent_id)
        .await
        .map_err(|e| ComputeFailure::Effect(format!("lookup parent offload: {e}")))?
        .ok_or_else(|| {
            ComputeFailure::Effect("parent offload.run.v1 missing from daemon store".into())
        })?;
    if parent_op.capability.as_str() != crate::OFFLOAD_RUN || parent_op.context != *call.context {
        return Err(ComputeFailure::Effect(
            "offload.capture-artifacts.v1 parent is not an offload.run.v1 in the same Context"
                .into(),
        ));
    }
    let parent_args: OffloadRunArguments = serde_json::from_value(parent_op.arguments)
        .map_err(|e| ComputeFailure::Effect(format!("decode parent offload arguments: {e}")))?;
    let declared = normalize_declared_artifacts(&parent_args.artifacts)
        .map_err(|msg| ComputeFailure::Effect(format!("parent artifacts invalid: {msg}")))?;
    let allowed: BTreeSet<&str> = declared.iter().map(String::as_str).collect();

    let advise_out = child_summary(daemon, parent_id, KEY_ADVISE)
        .await
        .and_then(|(_, s)| s.result_output);
    let advise_decision = advise_out
        .as_ref()
        .and_then(|v| v.get("decision"))
        .and_then(Value::as_str);

    let (authorized_instance, reserve_op_str) = if advise_decision == Some("reuse_bound") {
        let inst = parent_args
            .instance
            .as_deref()
            .or_else(|| {
                advise_out
                    .as_ref()
                    .and_then(|v| v.get("instance"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("local")
            .to_owned();
        (inst, None)
    } else {
        let (reserve_id, reserve_summary) = child_summary(daemon, parent_id, KEY_RESERVE)
            .await
            .ok_or_else(|| {
                ComputeFailure::Effect("parent offload has no settled placement reservation".into())
            })?;
        let reserve_out = reserve_summary.result_output.unwrap_or_default();
        let plan_out = child_summary(daemon, parent_id, KEY_PLAN)
            .await
            .and_then(|(_, s)| s.result_output);
        let (inst, _) = reserve_instance_and_owner(
            &reserve_out,
            plan_out.as_ref(),
            advise_out.as_ref(),
            parent_args.instance.as_deref(),
        )
        .ok_or_else(|| {
            ComputeFailure::Effect("cannot determine parent offload authorised instance".into())
        })?;
        (inst, Some(reserve_id.to_string()))
    };

    if args.instance != authorized_instance {
        return Err(ComputeFailure::Effect(format!(
            "capture instance {:?} does not match parent offload instance {:?}",
            args.instance, authorized_instance
        )));
    }

    let mut distinct_machines = Vec::new();
    for machine in target_machines(
        &parent_args,
        &authorized_instance,
        reserve_op_str.as_deref(),
    ) {
        if !distinct_machines.contains(&machine) {
            distinct_machines.push(machine);
        }
    }
    let Some(machine_idx) = distinct_machines.iter().position(|m| m == &args.machine) else {
        return Err(ComputeFailure::Effect(format!(
            "capture machine {:?} is not an authorised machine of parent offload",
            args.machine
        )));
    };
    let hash_key = if distinct_machines.len() > 1 {
        format!("{KEY_HASH_ARTIFACTS}-{machine_idx}")
    } else {
        KEY_HASH_ARTIFACTS.to_owned()
    };
    let (_, hash_summary) = child_summary(daemon, parent_id, &hash_key)
        .await
        .ok_or_else(|| {
            ComputeFailure::Effect(format!(
                "parent offload missing settled {hash_key} step for {}",
                args.machine
            ))
        })?;
    if hash_summary.state != OperationState::Settled(Terminal::Succeeded) {
        return Err(ComputeFailure::Effect(format!(
            "parent offload {hash_key} did not succeed"
        )));
    }
    let hash_out = hash_summary.result_output.unwrap_or_default();
    let exit_status = hash_out
        .get("status")
        .or_else(|| hash_out.get("exit_code"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    if exit_status != 0 {
        return Err(ComputeFailure::Effect(format!(
            "parent offload {hash_key} exited with status {exit_status}"
        )));
    }
    let stdout = sw_verb::text::exec_stream(&hash_out, "stdout").map_err(|why| {
        ComputeFailure::Effect(format!(
            "parent offload {hash_key} returned output that cannot be verified: {why}"
        ))
    })?;
    let parsed = parse_hash_stdout(stdout, &allowed, "")?;
    // Finding D: require one canonical absolute root emitted by the settled hash step; never
    // fall back to uncanonicalized argument paths.
    let Some(expected_root) = parsed
        .resolved_root
        .as_deref()
        .map(str::trim)
        .filter(|s| s.starts_with('/'))
    else {
        return Err(ComputeFailure::Effect(format!(
            "parent offload {hash_key} did not report a canonical absolute checkout root"
        )));
    };
    let requested_root = args
        .checkout_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if requested_root != Some(expected_root) {
        return Err(ComputeFailure::Effect(format!(
            "capture checkout_dir {:?} does not match parent offload root {:?}",
            requested_root,
            Some(expected_root)
        )));
    }
    let mut expected_digests: BTreeMap<String, String> = BTreeMap::new();
    for (path, digest, _) in parsed.entries {
        expected_digests.insert(path, digest);
    }
    for item in &args.artifacts {
        let norm = validate_artifact_path(&item.path)
            .map_err(|msg| ComputeFailure::Effect(format!("invalid artifact path: {msg}")))?;
        let want_digest = valid_sha256_digest(&item.sha256).ok_or_else(|| {
            ComputeFailure::Effect(format!("invalid expected digest for {norm:?}"))
        })?;
        let Some(hashed_digest) = expected_digests.get(&norm) else {
            return Err(ComputeFailure::Effect(format!(
                "capture artifact {norm:?} was not declared or hashed on {}",
                args.machine
            )));
        };
        if hashed_digest != &want_digest {
            return Err(ComputeFailure::Effect(format!(
                "capture artifact {norm:?} digest {want_digest} differs from settled hash {hashed_digest}"
            )));
        }
    }
    Ok(parent_id)
}
