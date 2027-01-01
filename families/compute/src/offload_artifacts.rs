//! Declared remote artifact validation, hashing `machine.exec.v1` spec construction, and
//! fail-closed SHA-256 verification for `offload.run.v1`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_kernel_types::{
    ChildOutcome, ChildSpec, Dispatched, IntentKey, SourceRefused, TerminalKind,
};
use sw_verb::schemars::JsonSchema;

use crate::failure::ComputeFailure;
use crate::offload::OffloadRunArguments;
use crate::offload_artifacts_hash::{
    DIGEST_ONLY_HASH_SCRIPT_BODY, DIGEST_ONLY_MULTI_SHARD_HASH_SCRIPT_BODY, HASH_SCRIPT_BODY,
    MULTI_SHARD_HASH_SCRIPT_BODY, build_deduplicated_manifest, parse_hash_stdout,
};
use crate::offload_plan::{KEY_HASH_ARTIFACTS, cap, find_dispatched, key, target_machines};
use crate::reason;

pub(crate) fn execs_succeeded_zero(dispatched: &[Dispatched], ekeys: &[IntentKey]) -> bool {
    !ekeys.is_empty()
        && ekeys.iter().all(|ek| {
            find_dispatched(dispatched, ek.as_str()).is_some_and(|d| {
                d.settled == Some(TerminalKind::Succeeded)
                    && d.output
                        .get("status")
                        .or_else(|| d.output.get("exit_code"))
                        .and_then(Value::as_i64)
                        .unwrap_or(0)
                        == 0
            })
        })
}

/// Maximum total decoded bytes of remote artifact content inlined via `content_base64`.
pub(crate) const MAX_INLINE_ARTIFACT_BYTES: usize = 256 * 1024;

/// One declared output artifact verified with its SHA-256 digest before sandbox teardown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct OffloadArtifact {
    pub(crate) path: String,
    pub(crate) sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) artifact_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) content_base64: Option<String>,
}

/// Validates and normalizes a single relative artifact path (rejecting empty, control chars,
/// absolute paths, `~`, drive prefixes, and `..` traversal segments).
pub(crate) fn validate_artifact_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with('~')
        || (bytes.len() >= 2 && bytes[1] == b':')
    {
        return Err(format!("invalid relative artifact path {raw:?}"));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("artifact path {raw:?} must not contain '..'"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("invalid relative artifact path {raw:?}"));
    }
    Ok(parts.join("/"))
}

/// Validates and deduplicates declared artifact paths in deterministic declaration order.
pub(crate) fn normalize_declared_artifacts(paths: &[String]) -> Result<Vec<String>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        let norm = validate_artifact_path(raw)?;
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

/// Validates an optional `checkout_dir` path (rejecting empty/whitespace-only, control chars,
/// `~`, Windows drive prefixes, and `..` traversal segments).
pub(crate) fn validate_checkout_dir(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.starts_with('~')
        || trimmed.contains('\\')
        || (bytes.len() >= 2 && bytes[1] == b':')
    {
        return Err(format!("invalid checkout_dir {raw:?}"));
    }
    if trimmed.split('/').any(|seg| seg == "..") {
        return Err(format!("checkout_dir {raw:?} must not contain '..'"));
    }
    Ok(trimmed.to_owned())
}

/// Resolves the effective command execution working directory from optional `checkout_dir` and
/// `cwd`. Explicit absolute `cwd` takes precedence; otherwise relative `cwd` is resolved under
/// `checkout_dir` when provided.
pub(crate) fn resolve_exec_cwd(checkout_dir: Option<&str>, cwd: Option<&str>) -> Option<String> {
    let checkout = checkout_dir.map(str::trim).filter(|s| !s.is_empty());
    let work = cwd.map(str::trim).filter(|s| !s.is_empty());
    match (checkout, work) {
        (_, Some(dir)) if dir.starts_with('/') => Some(dir.to_owned()),
        (Some(root), Some(rel)) => {
            let clean_rel = rel
                .trim_start_matches("./")
                .trim_start_matches('/')
                .trim_end_matches('/');
            if clean_rel.is_empty() || clean_rel == "." {
                Some(root.to_owned())
            } else {
                let clean_root = root.trim_end_matches('/');
                if clean_root.is_empty() {
                    Some(format!("/{clean_rel}"))
                } else {
                    Some(format!("{clean_root}/{clean_rel}"))
                }
            }
        }
        (Some(root), None) => Some(root.to_owned()),
        (None, Some(rel)) => Some(rel.to_owned()),
        (None, None) => None,
    }
}

/// Admission check for `offload.run.v1`: rejects invalid or traversal `artifacts` paths and
/// invalid `checkout_dir` values before accepting an Operation.
pub(crate) fn validate_offload_arguments(arguments: &Value) -> Result<(), SourceRefused> {
    if let Some(val) = arguments.get("machine")
        && !val.is_null()
    {
        let Some(raw) = val.as_str() else {
            return Err(SourceRefused::new(
                reason::SW_REQUEST_PLACEMENT,
                "offload machine must be a string",
            ));
        };
        if raw.trim().is_empty() {
            return Err(SourceRefused::new(
                reason::SW_REQUEST_PLACEMENT,
                "offload machine must not be empty",
            ));
        }
    }
    if let Some(val) = arguments.get("checkout_dir")
        && !val.is_null()
    {
        let Some(raw) = val.as_str() else {
            return Err(SourceRefused::new(
                reason::SW_REQUEST_PLACEMENT,
                "offload checkout_dir must be a string",
            ));
        };
        validate_checkout_dir(raw)
            .map_err(|msg| SourceRefused::new(reason::SW_REQUEST_PLACEMENT, msg))?;
    }
    if let Some(items) = arguments.get("artifacts").and_then(Value::as_array) {
        for item in items {
            let Some(raw) = item.as_str() else {
                return Err(SourceRefused::new(
                    reason::SW_REQUEST_PLACEMENT,
                    "offload artifacts entries must be strings",
                ));
            };
            validate_artifact_path(raw)
                .map_err(|msg| SourceRefused::new(reason::SW_REQUEST_PLACEMENT, msg))?;
        }
    }
    Ok(())
}

pub(crate) fn is_hash_artifacts_key(k: &str) -> bool {
    k == KEY_HASH_ARTIFACTS || k.starts_with("hash-artifacts-")
}

/// Resolves the canonical `/workspace/<slug>` checkout root from an absolute `cwd`.
///
/// Declared `artifacts` are ALWAYS relative to the workspace/checkout root, never `args.cwd`.
/// When `args.cwd` points inside `/workspace/<slug>` (e.g. `"/workspace/app"` or
/// `"/workspace/app/packages/api"`), returns `Some("/workspace/<slug>")`; otherwise returns
/// `None` so `hash_artifacts_specs` falls back to explicit `checkout_dir`, relative-`cwd`
/// `git rev-parse --show-toplevel` probing, or the machine's default checkout root.
pub(crate) fn artifact_base_dir(cwd: Option<&str>) -> Option<String> {
    let trimmed = cwd?.trim();
    let rest = trimmed.strip_prefix("/workspace/")?;
    let slug = rest.split('/').find(|seg| !seg.is_empty())?;
    if slug == "." || slug == ".." || slug.chars().any(char::is_control) {
        return None;
    }
    Some(format!("/workspace/{slug}"))
}

/// Builds deterministic `hash-artifacts` (`hash-artifacts-<idx>` when multiple distinct machines)
/// `machine.exec.v1` steps run across every distinct target machine before teardown.
///
/// Checkout root precedence:
/// 1. Explicit `args.checkout_dir` (absolute via `cd`, or relative under `$HOME` via `dir`).
/// 2. `/workspace/<slug>` root extracted from absolute `args.cwd`.
/// 3. Relative `args.cwd`: probes `git -C "$1" rev-parse --show-toplevel` from `$HOME` before
///    falling back to `$HOME`.
/// 4. Default checkout root (`$HOME`).
pub(crate) fn hash_artifacts_specs(
    args: &OffloadRunArguments,
    instance: &str,
    reserve_op: Option<&str>,
    durable_capture: bool,
) -> Vec<ChildSpec> {
    let Ok(declared) = normalize_declared_artifacts(&args.artifacts) else {
        return Vec::new();
    };
    if declared.is_empty() {
        return Vec::new();
    }
    let Some(exec_cap) = cap(sw_names::MACHINE_EXEC_V1) else {
        return Vec::new();
    };
    let mut distinct_machines = Vec::new();
    for machine in target_machines(args, instance, reserve_op) {
        if !distinct_machines.contains(&machine) {
            distinct_machines.push(machine);
        }
    }
    if distinct_machines.is_empty() {
        return Vec::new();
    }
    let multi = distinct_machines.len() > 1;
    let script_body = match (durable_capture, multi) {
        (true, true) => DIGEST_ONLY_MULTI_SHARD_HASH_SCRIPT_BODY,
        (true, false) => DIGEST_ONLY_HASH_SCRIPT_BODY,
        (false, true) => MULTI_SHARD_HASH_SCRIPT_BODY,
        (false, false) => HASH_SCRIPT_BODY,
    };
    let explicit_checkout = args
        .checkout_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rel_cwd = args
        .cwd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('/'));

    let mut argv = vec!["sh".to_owned(), "-c".to_owned()];
    let mut exec_dir: Option<String> = None;
    if let Some(root) = explicit_checkout {
        if root.starts_with('/') {
            argv.push(format!("set -e; cd \"$1\"; shift; {script_body}"));
            argv.push("sw-offload-hash".to_owned());
            argv.push(root.to_owned());
        } else {
            argv.push(format!("set -e; {script_body}"));
            argv.push("sw-offload-hash".to_owned());
            exec_dir = Some(root.to_owned());
        }
    } else if let Some(ws_root) = artifact_base_dir(args.cwd.as_deref()) {
        argv.push(format!("set -e; cd \"$1\"; shift; {script_body}"));
        argv.push("sw-offload-hash".to_owned());
        argv.push(ws_root);
    } else if let Some(rel) = rel_cwd {
        argv.push(format!(
            "set -e; cd \"${{HOME:-.}}\"; top=$(git -C \"$1\" rev-parse --show-toplevel 2>/dev/null || true); if [ -n \"$top\" ]; then cd \"$top\"; fi; shift; {script_body}"
        ));
        argv.push("sw-offload-hash".to_owned());
        argv.push(rel.to_owned());
    } else {
        argv.push(format!("set -e; {script_body}"));
        argv.push("sw-offload-hash".to_owned());
    }
    argv.extend(declared);

    distinct_machines
        .into_iter()
        .enumerate()
        .map(|(idx, machine)| {
            let step_key = if multi {
                format!("{KEY_HASH_ARTIFACTS}-{idx}")
            } else {
                KEY_HASH_ARTIFACTS.to_owned()
            };
            let mut map = Map::new();
            map.insert("machine".into(), json!(machine));
            map.insert("argv".into(), json!(argv));
            map.insert("instance".into(), json!(instance));
            if let Some(dir) = &exec_dir {
                map.insert("dir".into(), json!(dir));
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

pub(crate) fn valid_sha256_digest(raw: &str) -> Option<String> {
    let hex = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("sha256:{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

pub(crate) fn decoded_base64_len(raw: &str) -> Option<usize> {
    let s = raw.trim();
    if s.is_empty() {
        return Some(0);
    }
    if !s.len().is_multiple_of(4) {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return None;
    }
    let padding = s.bytes().rev().take_while(|&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    Some((s.len() / 4) * 3 - padding)
}

/// Verifies all settled `hash-artifacts*` children against `declared_raw`, aggregating across
/// shards and failing closed if any shard failed, any two shards returned conflicting digests for
/// the same path, any undeclared/malformed artifact was reported, or any declared artifact is
/// missing across all shards.
pub(crate) fn collect_verified_artifacts(
    declared_raw: &[String],
    hash_children: &[&ChildOutcome],
    released: bool,
) -> Result<Vec<OffloadArtifact>, ComputeFailure> {
    let declared = normalize_declared_artifacts(declared_raw)
        .map_err(|msg| ComputeFailure::Effect(format!("invalid offload artifacts: {msg}")))?;
    if declared.is_empty() {
        return Ok(Vec::new());
    }
    let released_note = if released {
        " (teardown completed and placement reservation released)"
    } else {
        ""
    };
    if hash_children.is_empty() {
        return Err(ComputeFailure::Effect(format!(
            "offload declared artifacts were not hashed before teardown{released_note}"
        )));
    }

    let allowed: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
    let mut shard_entries = Vec::with_capacity(hash_children.len());
    for child in hash_children {
        if child.state != TerminalKind::Succeeded {
            let detail = child
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("artifact hashing step failed");
            return Err(ComputeFailure::Effect(format!(
                "offload artifact hashing {} ended {}: {detail}{released_note}",
                child.key,
                child.state.as_str()
            )));
        }
        let status = child
            .output
            .get("status")
            .or_else(|| child.output.get("exit_code"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if status != 0 {
            let stderr = sw_verb::text::exec_diagnostic(&child.output, "stderr")
                .unwrap_or_else(|| "missing or unreadable remote artifact".to_owned());
            return Err(ComputeFailure::Effect(format!(
                "offload artifact verification failed on {} (exit {status}): {stderr}{released_note}",
                child.key
            )));
        }

        let stdout = sw_verb::text::exec_stream(&child.output, "stdout").map_err(|why| {
            ComputeFailure::Effect(format!(
                "offload artifact hashing {} returned output that cannot be verified: {why}{released_note}",
                child.key
            ))
        })?;
        let parsed = parse_hash_stdout(stdout, &allowed, released_note)?;
        shard_entries.push(parsed.entries);
    }

    let mut by_path = build_deduplicated_manifest(&shard_entries, released_note)?;
    let mut out = Vec::with_capacity(declared.len());
    for path in declared {
        let Some(entry) = by_path.remove(&path) else {
            return Err(ComputeFailure::Effect(format!(
                "declared remote artifact {path:?} missing from hash output{released_note}"
            )));
        };
        out.push(OffloadArtifact {
            path,
            sha256: entry.sha256,
            size_bytes: None,
            artifact_id: None,
            content_base64: entry.content_base64,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sw_kernel_types::{CapabilityName, IntentKey, OperationId};

    use super::*;

    fn hash_child(status: i64, stdout: Value, stderr: Option<Value>) -> ChildOutcome {
        let mut output = Map::new();
        output.insert("status".into(), json!(status));
        output.insert("stdout".into(), stdout);
        if let Some(stderr) = stderr {
            output.insert("stderr".into(), stderr);
        }
        ChildOutcome {
            key: IntentKey::new("hash-artifacts").expect("key"),
            operation: OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 1),
            capability: CapabilityName::new(sw_names::MACHINE_EXEC_V1).expect("cap"),
            state: TerminalKind::Succeeded,
            output,
            summary: String::new(),
            error: None,
        }
    }

    fn stub(selector: &str, artifact: &str, omitted: u64, tail: &str) -> Value {
        json!({
            "artifact": artifact,
            "omitted_bytes": omitted,
            "selector": selector,
            "tail": tail,
        })
    }

    #[test]
    fn spilled_stdout_stub_is_named_instead_of_parsed_as_an_empty_manifest() {
        let child = hash_child(
            0,
            stub("/stdout", "ev_01abc", 4_096, "sha256:aa\tdist/a.bin\n"),
            None,
        );
        let err = collect_verified_artifacts(&["dist/a.bin".into()], &[&child], false)
            .expect_err("an unhydrated stdout stub must not verify as an empty manifest");
        let message = err.to_string();
        assert!(message.contains("ev_01abc"), "{message}");
        assert!(message.contains("could not hydrate"), "{message}");
    }

    #[test]
    fn spilled_stderr_stub_keeps_its_tail_in_the_failure_diagnostic() {
        let child = hash_child(
            1,
            json!(""),
            Some(stub(
                "/stderr",
                "ev_01def",
                9_000,
                "missing or non-regular artifact: dist/a.bin",
            )),
        );
        let err = collect_verified_artifacts(&["dist/a.bin".into()], &[&child], false)
            .expect_err("a failed shard must fail verification");
        let message = err.to_string();
        assert!(
            message.contains("missing or non-regular artifact: dist/a.bin"),
            "{message}"
        );
        assert!(message.contains("ev_01def"), "{message}");
    }
}
