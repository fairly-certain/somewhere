//! Hash-script definitions, stdout parsing, and post-exec artifact planning for `offload.run.v1`.

use std::collections::{BTreeMap, BTreeSet};

use sw_kernel_types::{ChildSpec, Dispatched, IntentKey, Planned};

use crate::failure::ComputeFailure;
use crate::offload::OffloadRunArguments;
use crate::offload_artifacts::{
    MAX_INLINE_ARTIFACT_BYTES, decoded_base64_len, execs_succeeded_zero, hash_artifacts_specs,
    valid_sha256_digest, validate_artifact_path, validate_checkout_dir,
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
            if resolved_root.is_some() {
                return Err(ComputeFailure::Effect(format!(
                    "duplicate artifact checkout root line {line:?}{released_note}"
                )));
            }
            let valid_root = validate_checkout_dir(root_raw).map_err(|msg| {
                ComputeFailure::Effect(format!(
                    "unsafe checkout root returned by remote sandbox: {msg}{released_note}"
                ))
            })?;
            if !valid_root.starts_with('/') {
                return Err(ComputeFailure::Effect(format!(
                    "non-absolute checkout root returned by remote sandbox: {root_raw:?}{released_note}"
                )));
            }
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

/// One deduplicated artefact decision shared identically by durable capture planning and
/// final offload receipt collection (Finding I).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeduplicatedArtifact {
    pub(crate) sha256: String,
    pub(crate) content_base64: Option<String>,
    /// Index of the first shard that observed this path.
    pub(crate) source_shard: usize,
}

/// Builds one deterministic deduplicated manifest across all shards so capture planning and
/// summary collection apply identical inline-budget accounting even when multiple shards
/// report the same declared path.
pub(crate) fn build_deduplicated_manifest(
    shard_entries: &[Vec<(String, String, Option<String>)>],
    released_note: &str,
) -> Result<BTreeMap<String, DeduplicatedArtifact>, ComputeFailure> {
    let mut by_path: BTreeMap<String, DeduplicatedArtifact> = BTreeMap::new();
    let mut inline_bytes_used: usize = 0;
    for (shard_idx, entries) in shard_entries.iter().enumerate() {
        for (norm, digest, b64_raw) in entries {
            let candidate_b64 = b64_raw.as_deref().map(str::trim).and_then(|s| {
                let len = decoded_base64_len(s)?;
                if inline_bytes_used.saturating_add(len) <= MAX_INLINE_ARTIFACT_BYTES {
                    Some((s.to_owned(), len))
                } else {
                    None
                }
            });
            if let Some(prev) = by_path.get_mut(norm) {
                if prev.sha256 != *digest {
                    return Err(ComputeFailure::Effect(format!(
                        "conflicting SHA-256 digests across offload shards for artifact {norm:?} ({} vs {digest}){released_note}",
                        prev.sha256
                    )));
                }
                if prev.content_base64.is_none()
                    && let Some((b64, len)) = candidate_b64
                {
                    inline_bytes_used += len;
                    prev.content_base64 = Some(b64);
                }
            } else {
                let content_base64 = match candidate_b64 {
                    Some((b64, len)) => {
                        inline_bytes_used += len;
                        Some(b64)
                    }
                    None => None,
                };
                by_path.insert(
                    norm.clone(),
                    DeduplicatedArtifact {
                        sha256: digest.clone(),
                        content_base64,
                        source_shard: shard_idx,
                    },
                );
            }
        }
    }
    Ok(by_path)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_and_non_absolute_checkout_roots() {
        let allowed: BTreeSet<&str> = ["dist/a.bin"].into_iter().collect();
        let digest = format!("sha256:{}", "a".repeat(64));

        let dup =
            format!("__sw_root__\t/home/dev/repo\n__sw_root__\t/tmp/other\n{digest}\tdist/a.bin\n");
        assert!(
            parse_hash_stdout(&dup, &allowed, "").is_err(),
            "duplicate __sw_root__ lines must be rejected"
        );

        let rel = format!("__sw_root__\trepo/sub\n{digest}\tdist/a.bin\n");
        assert!(
            parse_hash_stdout(&rel, &allowed, "").is_err(),
            "non-absolute __sw_root__ must be rejected"
        );
    }

    #[test]
    fn deduplicated_manifest_does_not_double_count_duplicate_inline_rows() {
        // Two shards both report the exact same 100 KiB inline file plus a second 100 KiB file:
        // total unique inline payload is 200 KiB (<= 256 KiB), NOT 300 KiB!
        let b64_100k = "A".repeat((100 * 1024 / 3 + 1) * 4);
        let d1 = format!("sha256:{}", "1".repeat(64));
        let d2 = format!("sha256:{}", "2".repeat(64));
        let shard0 = vec![("dist/a.bin".into(), d1.clone(), Some(b64_100k.clone()))];
        let shard1 = vec![
            ("dist/a.bin".into(), d1, Some(b64_100k.clone())),
            ("dist/b.bin".into(), d2, Some(b64_100k)),
        ];
        let manifest =
            build_deduplicated_manifest(&[shard0, shard1], "").expect("deduplicated manifest");
        assert!(manifest["dist/a.bin"].content_base64.is_some());
        assert!(
            manifest["dist/b.bin"].content_base64.is_some(),
            "second 100 KiB file must fit within 256 KiB once duplicate dist/a.bin is counted once"
        );
    }
}
