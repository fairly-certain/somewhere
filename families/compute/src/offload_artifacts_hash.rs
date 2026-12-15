//! Hash-script definitions, stdout parsing, and post-exec artifact planning for `offload.run.v1`.

use std::collections::BTreeSet;

use sw_kernel_types::{ChildSpec, Dispatched, IntentKey, Planned};

use crate::failure::ComputeFailure;
use crate::offload::OffloadRunArguments;
use crate::offload_artifacts::{
    execs_succeeded_zero, hash_artifacts_specs, valid_sha256_digest, validate_artifact_path,
    validate_checkout_dir,
};
use crate::offload_capture::capture_artifacts_specs;
use crate::offload_plan::find_dispatched;

/// Sentinel tag emitted on the first line of `hash-artifacts*` stdout carrying the resolved
/// canonical checkout root directory (`__sw_root__\t<pwd -P>`).
pub(crate) const HASH_ROOT_TAG: &str = "__sw_root__";

pub(crate) const DIGEST_ONLY_HASH_SCRIPT_BODY: &str = concat!(
    "printf '__sw_root__\\t%s\\n' \"$(pwd -P)\"; ",
    "for p in \"$@\"; do ",
    "if [ ! -f \"$p\" ] || [ -L \"$p\" ] || [ ! -r \"$p\" ]; then ",
    "printf 'missing or non-regular artifact: %s\\n' \"$p\" >&2; exit 1; ",
    "fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then ",
    "h=$(sha256sum -- \"$p\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then ",
    "h=$(shasum -a 256 -- \"$p\" | awk '{print $1}'); ",
    "else ",
    "h=$(openssl dgst -sha256 \"$p\" | awk '{print $NF}'); ",
    "fi; ",
    "printf 'sha256:%s\\t%s\\n' \"$h\" \"$p\"; ",
    "done"
);

pub(crate) const DIGEST_ONLY_MULTI_SHARD_HASH_SCRIPT_BODY: &str = concat!(
    "printf '__sw_root__\\t%s\\n' \"$(pwd -P)\"; ",
    "for p in \"$@\"; do ",
    "if [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; then continue; fi; ",
    "if [ ! -f \"$p\" ] || [ -L \"$p\" ] || [ ! -r \"$p\" ]; then ",
    "printf 'non-regular or unreadable artifact: %s\\n' \"$p\" >&2; exit 1; ",
    "fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then ",
    "h=$(sha256sum -- \"$p\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then ",
    "h=$(shasum -a 256 -- \"$p\" | awk '{print $1}'); ",
    "else ",
    "h=$(openssl dgst -sha256 \"$p\" | awk '{print $NF}'); ",
    "fi; ",
    "printf 'sha256:%s\\t%s\\n' \"$h\" \"$p\"; ",
    "done"
);

pub(crate) const HASH_SCRIPT_BODY: &str = concat!(
    "printf '__sw_root__\\t%s\\n' \"$(pwd -P)\"; ",
    "rem=262144; ",
    "for p in \"$@\"; do ",
    "if [ ! -f \"$p\" ] || [ -L \"$p\" ] || [ ! -r \"$p\" ]; then ",
    "printf 'missing or non-regular artifact: %s\\n' \"$p\" >&2; exit 1; ",
    "fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then ",
    "h=$(sha256sum -- \"$p\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then ",
    "h=$(shasum -a 256 -- \"$p\" | awk '{print $1}'); ",
    "else ",
    "h=$(openssl dgst -sha256 \"$p\" | awk '{print $NF}'); ",
    "fi; ",
    "sz=$(wc -c < \"$p\" | tr -d '[:space:]'); ",
    "if [ \"$sz\" -le \"$rem\" ] && command -v base64 >/dev/null 2>&1; then ",
    "b64=$(base64 < \"$p\" | tr -d '\\r\\n'); ",
    "rem=$((rem - sz)); ",
    "printf 'sha256:%s\\t%s\\t%s\\n' \"$h\" \"$p\" \"$b64\"; ",
    "else ",
    "printf 'sha256:%s\\t%s\\n' \"$h\" \"$p\"; ",
    "fi; ",
    "done"
);

pub(crate) const MULTI_SHARD_HASH_SCRIPT_BODY: &str = concat!(
    "printf '__sw_root__\\t%s\\n' \"$(pwd -P)\"; ",
    "rem=262144; ",
    "for p in \"$@\"; do ",
    "if [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; then continue; fi; ",
    "if [ ! -f \"$p\" ] || [ -L \"$p\" ] || [ ! -r \"$p\" ]; then ",
    "printf 'non-regular or unreadable artifact: %s\\n' \"$p\" >&2; exit 1; ",
    "fi; ",
    "if command -v sha256sum >/dev/null 2>&1; then ",
    "h=$(sha256sum -- \"$p\" | awk '{print $1}'); ",
    "elif command -v shasum >/dev/null 2>&1; then ",
    "h=$(shasum -a 256 -- \"$p\" | awk '{print $1}'); ",
    "else ",
    "h=$(openssl dgst -sha256 \"$p\" | awk '{print $NF}'); ",
    "fi; ",
    "sz=$(wc -c < \"$p\" | tr -d '[:space:]'); ",
    "if [ \"$sz\" -le \"$rem\" ] && command -v base64 >/dev/null 2>&1; then ",
    "b64=$(base64 < \"$p\" | tr -d '\\r\\n'); ",
    "rem=$((rem - sz)); ",
    "printf 'sha256:%s\\t%s\\t%s\\n' \"$h\" \"$p\" \"$b64\"; ",
    "else ",
    "printf 'sha256:%s\\t%s\\n' \"$h\" \"$p\"; ",
    "fi; ",
    "done"
);

/// Parsed output of one `hash-artifacts*` child: optional canonical checkout root plus each
/// `(path, sha256, optional_base64)` row.
pub(crate) struct ParsedHashOutput {
    pub(crate) resolved_root: Option<String>,
    pub(crate) entries: Vec<(String, String, Option<String>)>,
}

/// Parses and validates stdout from a settled `hash-artifacts*` step.
pub(crate) fn parse_hash_stdout(
    stdout: &str,
    allowed: &BTreeSet<&str>,
    released_note: &str,
) -> Result<ParsedHashOutput, ComputeFailure> {
    let mut resolved_root: Option<String> = None;
    let mut entries = Vec::new();
    for line in stdout
        .lines()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .filter(|l| !l.trim().is_empty())
    {
        let mut cols = line.split('\t');
        let Some(first) = cols.next() else {
            continue;
        };
        if first == HASH_ROOT_TAG {
            let Some(root_raw) = cols.next() else {
                return Err(ComputeFailure::Effect(format!(
                    "malformed artifact checkout root line {line:?}{released_note}"
                )));
            };
            if cols.next().is_some() {
                return Err(ComputeFailure::Effect(format!(
                    "malformed artifact checkout root line {line:?}{released_note}"
                )));
            }
            let valid_root = validate_checkout_dir(root_raw).map_err(|msg| {
                ComputeFailure::Effect(format!(
                    "unsafe checkout root returned by remote sandbox: {msg}{released_note}"
                ))
            })?;
            resolved_root = Some(valid_root);
            continue;
        }
        let Some(path_raw) = cols.next() else {
            return Err(ComputeFailure::Effect(format!(
                "malformed artifact hash output line {line:?}{released_note}"
            )));
        };
        let b64_raw = cols.next().map(str::to_owned);
        if cols.next().is_some() {
            return Err(ComputeFailure::Effect(format!(
                "malformed artifact hash output line {line:?}{released_note}"
            )));
        }
        let norm = validate_artifact_path(path_raw).map_err(|msg| {
            ComputeFailure::Effect(format!(
                "unsafe artifact path returned by remote sandbox: {msg}{released_note}"
            ))
        })?;
        if !allowed.contains(norm.as_str()) {
            return Err(ComputeFailure::Effect(format!(
                "remote sandbox returned undeclared artifact {norm:?}{released_note}"
            )));
        }
        let digest = valid_sha256_digest(first).ok_or_else(|| {
            ComputeFailure::Effect(format!(
                "remote artifact {norm:?} returned invalid SHA-256 digest {first:?}{released_note}"
            ))
        })?;
        entries.push((norm, digest, b64_raw));
    }
    Ok(ParsedHashOutput {
        resolved_root,
        entries,
    })
}

/// Plans post-execution `hash-artifacts*` and (when `durable_capture` is enabled)
/// `capture-artifacts*` children before ephemeral teardown. Returns `Some(Planned)` while any
/// hashing or capture step is still settling.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_post_exec_artifacts(
    args: &OffloadRunArguments,
    instance: &str,
    reserve_op: Option<&str>,
    dispatched: &[Dispatched],
    ekeys: &[IntentKey],
    durable_capture: bool,
    total_stages: u32,
    children: &mut Vec<ChildSpec>,
    handled_wait_for: &mut Vec<IntentKey>,
) -> Option<Planned> {
    if args.artifacts.is_empty() || !execs_succeeded_zero(dispatched, ekeys) {
        return None;
    }
    let hashes = hash_artifacts_specs(args, instance, reserve_op, durable_capture);
    let hkeys: Vec<IntentKey> = hashes.iter().filter_map(|s| s.key.clone()).collect();
    children.extend(hashes);
    handled_wait_for.extend(hkeys.iter().cloned());
    let all_hashes_settled = hkeys
        .iter()
        .all(|hk| find_dispatched(dispatched, hk.as_str()).is_some_and(|d| d.settled.is_some()));
    if !all_hashes_settled {
        return Some(Planned {
            children: std::mem::take(children),
            stages: Some(total_stages),
            wait_for: std::mem::take(handled_wait_for),
        });
    }
    if durable_capture {
        let captures = capture_artifacts_specs(args, instance, reserve_op, dispatched);
        if !captures.is_empty() {
            let cap_keys: Vec<IntentKey> = captures.iter().filter_map(|s| s.key.clone()).collect();
            children.extend(captures);
            handled_wait_for.extend(cap_keys.iter().cloned());
            let all_captures_settled = cap_keys.iter().all(|ck| {
                find_dispatched(dispatched, ck.as_str()).is_some_and(|d| d.settled.is_some())
            });
            if !all_captures_settled {
                return Some(Planned {
                    children: std::mem::take(children),
                    stages: Some(total_stages),
                    wait_for: std::mem::take(handled_wait_for),
                });
            }
        }
    }
    None
}
