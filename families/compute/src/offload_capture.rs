//! `offload.capture_artifacts.v1`: child verb dispatched by `offload.run.v1` BEFORE ephemeral
//! sandbox deletion whenever one or more declared offload artefacts exceed the 256 KiB inline
//! threshold.
//!
//! Streams each large artefact directly from the running sandbox via
//! [`sw_compute::Instance::file_transfer`] (native adapter when present, universal
//! [`sw_compute::ExecutorTransferFallback`] otherwise) into the daemon's private disk-backed
//! [`sw_compute::OffloadArtifactStore`] in bounded chunks, verifying the exact SHA-256 digest
//! recorded by `hash-artifacts` before returning durable `artifact_id` receipts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sw_compute::{
    DEFAULT_EXEC_CHUNK_BYTES, FileTransferReply, OperationContext, download_file_streaming,
};
use sw_kernel_types::{
    ChildOutcome, ChildSpec, Dispatched, EffectCall, SourceRefused, TerminalKind,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb};

use crate::Family;
use crate::failure::ComputeFailure;
use crate::offload::OffloadRunArguments;
use crate::offload_artifacts::{
    OffloadArtifact, artifact_base_dir, decoded_base64_len, normalize_declared_artifacts,
    valid_sha256_digest, validate_artifact_path, validate_checkout_dir,
};
use crate::offload_plan::{KEY_HASH_ARTIFACTS, cap, find_dispatched, key, target_machines};
use crate::reason;

pub(crate) const KEY_CAPTURE_ARTIFACTS: &str = "capture-artifacts";

pub(crate) fn is_capture_artifacts_key(k: &str) -> bool {
    k == KEY_CAPTURE_ARTIFACTS || k.starts_with("capture-artifacts-")
}

/// One large artefact to capture durably before sandbox teardown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct CaptureArtifactTarget {
    pub(crate) path: String,
    pub(crate) sha256: String,
}

/// Input arguments for internal `offload.capture_artifacts.v1`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct OffloadCaptureArtifactsArguments {
    pub(crate) instance: String,
    pub(crate) machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) checkout_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub(crate) cwd: Option<String>,
    #[schemars(length(min = 1))]
    pub(crate) artifacts: Vec<CaptureArtifactTarget>,
}

/// One durably stored offload artefact returned by `offload.capture_artifacts.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
pub(crate) struct CapturedArtifactRecord {
    pub(crate) path: String,
    pub(crate) sha256: String,
    pub(crate) size_bytes: u64,
    pub(crate) artifact_id: String,
}

/// Settled output of `offload.capture_artifacts.v1`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub(crate) struct OffloadCaptureArtifactsOutput {
    pub(crate) instance: String,
    pub(crate) machine: String,
    pub(crate) captured: Vec<CapturedArtifactRecord>,
}

/// Admission check for `offload.capture_artifacts.v1`.
pub(crate) fn validate_capture_arguments(arguments: &Value) -> Result<(), SourceRefused> {
    let args: OffloadCaptureArtifactsArguments = serde_json::from_value(arguments.clone())
        .map_err(|e| SourceRefused::new(reason::SW_REQUEST_PLACEMENT, e.to_string()))?;
    if args.instance.trim().is_empty() || args.machine.trim().is_empty() {
        return Err(SourceRefused::new(
            reason::SW_REQUEST_PLACEMENT,
            "capture_artifacts requires non-empty instance and machine",
        ));
    }
    if let Some(dir) = args.checkout_dir.as_deref() {
        validate_checkout_dir(dir)
            .map_err(|msg| SourceRefused::new(reason::SW_REQUEST_PLACEMENT, msg))?;
    }
    if args.artifacts.is_empty() {
        return Err(SourceRefused::new(
            reason::SW_REQUEST_PLACEMENT,
            "capture_artifacts requires at least one artifact",
        ));
    }
    for item in &args.artifacts {
        validate_artifact_path(&item.path)
            .map_err(|msg| SourceRefused::new(reason::SW_REQUEST_PLACEMENT, msg))?;
        let hex = item
            .sha256
            .trim()
            .strip_prefix("sha256:")
            .unwrap_or(item.sha256.trim());
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SourceRefused::new(
                reason::SW_REQUEST_PLACEMENT,
                format!("invalid expected sha256 for artifact {:?}", item.path),
            ));
        }
    }
    Ok(())
}

/// Strips the `<instance>/` prefix when `machine` is qualified.
fn bare_machine_name<'a>(instance: &str, machine: &'a str) -> &'a str {
    machine
        .strip_prefix(instance)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(machine)
}

/// Resolves a declared relative artifact path against `checkout_dir` or `/workspace/<slug>` from
/// `cwd`, matching `hash_artifacts_specs`.
fn resolve_remote_artifact_path(
    checkout_dir: Option<&str>,
    cwd: Option<&str>,
    rel_artifact: &str,
) -> String {
    let explicit_checkout = checkout_dir.map(str::trim).filter(|s| !s.is_empty());
    let base = explicit_checkout
        .map(str::to_owned)
        .or_else(|| artifact_base_dir(cwd));
    match base {
        Some(root) => {
            let trimmed = root.trim_end_matches('/');
            if trimmed.is_empty() {
                format!("/{rel_artifact}")
            } else {
                format!("{trimmed}/{rel_artifact}")
            }
        }
        None => rel_artifact.to_owned(),
    }
}

/// `offload.capture_artifacts.v1`.
#[derive(Debug)]
pub(crate) struct OffloadCaptureArtifacts {
    pub(crate) family: Arc<Family>,
}

impl Verb for OffloadCaptureArtifacts {
    const NAME: &'static str = "offload.capture_artifacts.v1";
    type Input = OffloadCaptureArtifactsArguments;
    type Output = OffloadCaptureArtifactsOutput;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Durably capture verified offload artefacts larger than the inline limit into private daemon storage before ephemeral sandbox teardown.",
            "Never directly: offload.run.v1 dispatches it before deleting ephemeral sandboxes.",
        )
        .prerequisite(
            "parent offload.run.v1",
            Some("Only offload.run.v1 may dispatch offload.capture_artifacts.v1."),
        )
        .example(json!({
            "instance": "docker",
            "machine": "docker/offload-01jbqb3c4d5e6f7g8h9j0k1m2n",
            "artifacts": [{
                "path": "dist/output.bin",
                "sha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            }]
        }))
        .arguments(&[
            ("instance", "Provider instance ID hosting the sandbox."),
            ("machine", "Target machine name."),
            ("checkout_dir", "Optional workspace checkout root directory."),
            ("cwd", "Optional execution working directory."),
            ("artifacts", "Declared relative artefacts and expected SHA-256 digests to capture."),
        ])
    }

    async fn run(
        &self,
        args: OffloadCaptureArtifactsArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<OffloadCaptureArtifactsOutput>, ComputeFailure> {
        let Some(store) = self.family.artifact_store.clone() else {
            return Err(ComputeFailure::Effect(
                "durable offload artifact store is not configured on this daemon".into(),
            ));
        };
        let Some(instance) = self.family.instance(&args.instance) else {
            return Err(ComputeFailure::Effect(format!(
                "provider instance {:?} is not configured on this daemon for artifact capture",
                args.instance
            )));
        };
        let Some(transfer) = instance.file_transfer() else {
            return Err(ComputeFailure::Effect(format!(
                "provider instance {:?} provides neither FileTransfer nor Executor for artifact capture",
                args.instance
            )));
        };

        let bare_machine = bare_machine_name(&args.instance, &args.machine);
        let op = OperationContext::new(
            *call.attempt,
            call.daemon.clone(),
            call.capability.clone(),
            None,
        );
        let context_id = call.context.as_str();
        let mut captured = Vec::with_capacity(args.artifacts.len());

        for item in &args.artifacts {
            let norm = validate_artifact_path(&item.path)
                .map_err(|msg| ComputeFailure::Effect(format!("invalid artifact path: {msg}")))?;
            let remote_path = resolve_remote_artifact_path(
                args.checkout_dir.as_deref(),
                args.cwd.as_deref(),
                &norm,
            );
            let mut writer = store.begin_write(context_id, &norm).map_err(|e| {
                ComputeFailure::Effect(format!("stage offload artifact {norm:?}: {e}"))
            })?;

            let reply = download_file_streaming(
                transfer.as_ref(),
                &op,
                bare_machine,
                &remote_path,
                DEFAULT_EXEC_CHUNK_BYTES,
                |chunk| {
                    writer
                        .write_chunk(chunk)
                        .map_err(|e| sw_compute::ProviderError::Failed {
                            reason: sw_compute::reason::SW_PROVIDER_FAILED,
                            message: e,
                        })
                },
            )
            .await
            .map_err(|e| {
                ComputeFailure::Effect(format!(
                    "failed downloading remote offload artifact {norm:?} from {}: {e}",
                    args.machine
                ))
            })?;

            match reply {
                FileTransferReply::NotRunning(state) => {
                    return Err(ComputeFailure::Effect(format!(
                        "sandbox {} entered {state} before artifact {norm:?} could be captured",
                        args.machine
                    )));
                }
                FileTransferReply::Ok(dl) => {
                    let stored = writer.commit(Some(&item.sha256)).map_err(|e| {
                        ComputeFailure::Effect(format!(
                            "failed committing offload artifact {norm:?}: {e}"
                        ))
                    })?;
                    if stored.size_bytes != dl.size || stored.sha256 != dl.sha256 {
                        return Err(ComputeFailure::Effect(format!(
                            "offload artifact {norm:?} verification mismatch after commit"
                        )));
                    }
                    captured.push(CapturedArtifactRecord {
                        path: norm,
                        sha256: format!("sha256:{}", stored.sha256),
                        size_bytes: stored.size_bytes,
                        artifact_id: stored.artifact_id,
                    });
                }
            }
        }

        let count = captured.len();
        let output = OffloadCaptureArtifactsOutput {
            instance: args.instance.clone(),
            machine: args.machine.clone(),
            captured,
        };
        let native = serde_json::to_value(&output).unwrap_or_else(|_| json!({}));
        let summary = format!(
            "Captured {count} durable offload artefact(s) from {}",
            args.machine
        );
        Ok(Ran::new(output, native, summary))
    }
}

/// Builds deterministic `capture-artifacts` (`capture-artifacts-<idx>` when multiple machines
/// produced non-inlined artefacts) child specs for every declared artefact reported by
/// `hash-artifacts*` without inline `content_base64` (for example files exceeding 256 KiB).
pub(crate) fn capture_artifacts_specs(
    args: &OffloadRunArguments,
    instance: &str,
    reserve_op: Option<&str>,
    dispatched: &[Dispatched],
) -> Vec<ChildSpec> {
    let Ok(declared) = normalize_declared_artifacts(&args.artifacts) else {
        return Vec::new();
    };
    if declared.is_empty() {
        return Vec::new();
    }
    let Some(capture_cap) = cap(crate::OFFLOAD_CAPTURE_ARTIFACTS) else {
        return Vec::new();
    };
    let allowed: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
    let mut distinct_machines = Vec::new();
    for machine in target_machines(args, instance, reserve_op) {
        if !distinct_machines.contains(&machine) {
            distinct_machines.push(machine);
        }
    }
    let multi = distinct_machines.len() > 1;
    let mut seen_paths = BTreeSet::new();
    let mut per_machine: Vec<(String, Vec<CaptureArtifactTarget>)> = Vec::new();

    for (idx, machine) in distinct_machines.into_iter().enumerate() {
        let hash_key = if multi {
            format!("{KEY_HASH_ARTIFACTS}-{idx}")
        } else {
            KEY_HASH_ARTIFACTS.to_owned()
        };
        let Some(hash_child) = find_dispatched(dispatched, &hash_key) else {
            continue;
        };
        if hash_child.settled != Some(TerminalKind::Succeeded) {
            continue;
        }
        let status = hash_child
            .output
            .get("status")
            .or_else(|| hash_child.output.get("exit_code"))
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if status != 0 {
            continue;
        }
        let stdout = hash_child
            .output
            .get("stdout")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mut targets = Vec::new();
        for line in stdout
            .lines()
            .map(|l| l.trim_end_matches(['\r', '\n']))
            .filter(|l| !l.trim().is_empty())
        {
            let mut cols = line.split('\t');
            let Some(digest_raw) = cols.next() else {
                continue;
            };
            let Some(path_raw) = cols.next() else {
                continue;
            };
            let b64_raw = cols.next();
            if cols.next().is_some() {
                continue;
            }
            if b64_raw.is_some_and(|s| decoded_base64_len(s).is_some()) {
                continue;
            }
            let Ok(norm) = validate_artifact_path(path_raw) else {
                continue;
            };
            if !allowed.contains(norm.as_str()) {
                continue;
            }
            let Some(digest) = valid_sha256_digest(digest_raw) else {
                continue;
            };
            if seen_paths.insert(norm.clone()) {
                targets.push(CaptureArtifactTarget {
                    path: norm,
                    sha256: digest,
                });
            }
        }
        if !targets.is_empty() {
            per_machine.push((machine, targets));
        }
    }

    let multi_cap = per_machine.len() > 1;
    per_machine
        .into_iter()
        .enumerate()
        .map(|(idx, (machine, targets))| {
            let step_key = if multi_cap {
                format!("{KEY_CAPTURE_ARTIFACTS}-{idx}")
            } else {
                KEY_CAPTURE_ARTIFACTS.to_owned()
            };
            let mut map = Map::new();
            map.insert("instance".into(), json!(instance));
            map.insert("machine".into(), json!(machine));
            if let Some(dir) = &args.checkout_dir {
                map.insert("checkout_dir".into(), json!(dir));
            }
            if let Some(cwd) = &args.cwd {
                map.insert("cwd".into(), json!(cwd));
            }
            map.insert("artifacts".into(), json!(targets));
            ChildSpec {
                key: key(&step_key),
                capability: capture_cap.clone(),
                arguments: Value::Object(map),
                background: false,
                after: Vec::new(),
                authority: None,
            }
        })
        .collect()
}

/// Merges durably captured artefact receipts from `capture-artifacts*` children into
/// `artifacts`, failing closed if any capture child failed, returned an invalid or conflicting
/// record, or omitted a large non-inlined artefact.
pub(crate) fn merge_captured_artifacts(
    artifacts: &mut [OffloadArtifact],
    capture_children: &[&ChildOutcome],
    released: bool,
) -> Result<(), ComputeFailure> {
    if capture_children.is_empty() {
        return Ok(());
    }
    let released_note = if released {
        " (teardown completed and placement reservation released)"
    } else {
        ""
    };
    let mut by_path: BTreeMap<String, CapturedArtifactRecord> = BTreeMap::new();
    for child in capture_children {
        if child.state != TerminalKind::Succeeded {
            let detail = child
                .error
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("durable artifact capture failed");
            return Err(ComputeFailure::Effect(format!(
                "offload artifact capture {} ended {}: {detail}{released_note}",
                child.key,
                child.state.as_str()
            )));
        }
        let Some(raw) = child.output.get("captured") else {
            return Err(ComputeFailure::Effect(format!(
                "offload artifact capture {} omitted captured receipts{released_note}",
                child.key
            )));
        };
        let records: Vec<CapturedArtifactRecord> =
            serde_json::from_value(raw.clone()).map_err(|e| {
                ComputeFailure::Effect(format!(
                    "offload artifact capture {} returned malformed receipts: {e}{released_note}",
                    child.key
                ))
            })?;
        for rec in records {
            if !sw_compute::validate_offload_artifact_id(&rec.artifact_id) {
                return Err(ComputeFailure::Effect(format!(
                    "offload artifact capture {} returned invalid artifact_id {:?}{released_note}",
                    child.key, rec.artifact_id
                )));
            }
            let Some(digest) = valid_sha256_digest(&rec.sha256) else {
                return Err(ComputeFailure::Effect(format!(
                    "offload artifact capture {} returned invalid sha256 {:?}{released_note}",
                    child.key, rec.sha256
                )));
            };
            let norm = validate_artifact_path(&rec.path).map_err(|msg| {
                ComputeFailure::Effect(format!(
                    "offload artifact capture {} returned unsafe path: {msg}{released_note}",
                    child.key
                ))
            })?;
            by_path.insert(
                norm.clone(),
                CapturedArtifactRecord {
                    path: norm,
                    sha256: digest,
                    size_bytes: rec.size_bytes,
                    artifact_id: rec.artifact_id,
                },
            );
        }
    }

    for art in artifacts.iter_mut() {
        if let Some(rec) = by_path.remove(&art.path) {
            if rec.sha256 != art.sha256 {
                return Err(ComputeFailure::Effect(format!(
                    "captured offload artifact {:?} SHA-256 ({}) differs from hashed digest ({}){released_note}",
                    art.path, rec.sha256, art.sha256
                )));
            }
            art.size_bytes = Some(rec.size_bytes);
            art.artifact_id = Some(rec.artifact_id);
        } else if art.content_base64.is_none() {
            return Err(ComputeFailure::Effect(format!(
                "large offload artifact {:?} was not durably captured before teardown{released_note}",
                art.path
            )));
        }
    }
    Ok(())
}
