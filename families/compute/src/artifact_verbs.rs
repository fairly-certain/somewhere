//! First-class kernel artefact verbs and the `artifacts` View:
//! - `artifacts.publish.v1`: stream a regular file from a running machine into the daemon's
//!   private disk-backed `OffloadArtifactStore` (zero payload bytes in SQLite).
//! - `artifacts.materialize.v1`: verify and stream a Context-owned artefact into a running machine.
//! - `artifacts.retire.v1`: unlink a Context-owned artefact and mark its `artifacts` View row retired.

use std::io::Read;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sw_compose::FamilyRegistrar;
use sw_compute::{
    AbortStagedRequest, CommitStagedRequest, DEFAULT_EXEC_CHUNK_BYTES, FileTransferReply,
    MAX_TRANSFER_CHUNK_BYTES, OperationContext, StageWriteRequest, download_file_streaming,
    normalize_sha256_hex, sha256_hex, transfer as compute_transfer, validate_offload_artifact_id,
    validate_transfer_mode, validate_transfer_path,
};
use sw_kernel_types::{CapabilityName, Code, EffectCall, FoldSpec, Refusal, ViewDecl, ViewUpdate};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, IdempotentWrite, Plain, Ran, Verb, complete, declare};

use crate::failure::ComputeFailure;
use crate::{ADAPTER, Family, RegisterError, reason};

pub const ARTIFACTS_PUBLISH: &str = <PublishArtifact as Verb>::NAME;
pub const ARTIFACTS_MATERIALIZE: &str = <MaterializeArtifact as Verb>::NAME;
pub const ARTIFACTS_RETIRE: &str = <RetireArtifact as Verb>::NAME;
pub const ARTIFACTS_VIEW: &str = "artifacts";

const ARTIFACT_TIMEOUT: SignedDuration = SignedDuration::from_mins(15);

fn context_key(call: &EffectCall<'_>) -> String {
    call.context.as_str().to_owned()
}

fn refused(reason_code: sw_kernel_types::Reason, msg: impl Into<String>) -> ComputeFailure {
    ComputeFailure::Plan(Refusal::new(Code::Failed, reason_code, msg.into()))
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct PublishArtifactArguments {
    pub instance: String,
    pub machine: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct MaterializeArtifactArguments {
    pub artifact_id: String,
    pub instance: String,
    pub machine: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "sw_verb::schema::integer")]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::undefaulted)]
#[serde(deny_unknown_fields)]
pub struct RetireArtifactArguments {
    pub artifact_id: String,
}

/// Bounded metadata row folded into the `artifacts` View (never holds payload bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ArtifactRow {
    pub artifact_id: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct ArtifactOutput {
    pub artifact: ArtifactRow,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
pub struct MaterializeArtifactOutput {
    pub artifact_id: String,
    pub instance: String,
    pub machine: String,
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub mode: u32,
}

pub(crate) struct PublishArtifact {
    pub(crate) family: Arc<Family>,
}

impl Verb for PublishArtifact {
    const NAME: &'static str = "artifacts.publish.v1";
    type Input = PublishArtifactArguments;
    type Output = ArtifactOutput;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Stream a regular file from a running machine into durable private artefact storage.",
            "Publishing a build or test output as a reusable, Context-scoped artefact without storing payload bytes in SQLite.",
        )
        .prerequisite(
            "running machine",
            Some("The source machine must be running with a FileTransfer channel."),
        )
        .arguments(&[
            ("instance", "Provider instance ID hosting the machine."),
            ("machine", "Target machine name within the instance."),
            ("path", "Guest file path relative to the user home."),
            ("expected_sha256", "Optional expected lowercase 64-hex SHA-256 digest."),
        ])
        .example(json!({
            "instance": "local",
            "machine": "vm-1",
            "path": "dist/app.bin"
        }))
    }

    async fn run(
        &self,
        input: PublishArtifactArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ArtifactOutput>, ComputeFailure> {
        let store = self.family.artifact_store.as_ref().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                "durable artifact store is not configured on this daemon",
            )
        })?;
        let instance = self.family.instance(&input.instance).ok_or_else(|| {
            refused(
                reason::SW_PLACEMENT_INSTANCE,
                format!("unknown provider instance {:?}", input.instance),
            )
        })?;
        let ft = instance.file_transfer().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                format!(
                    "instance {:?} does not support file transfer",
                    input.instance
                ),
            )
        })?;
        let clean_path = validate_transfer_path(&input.path, &input.machine).map_err(|e| {
            refused(
                compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                e.to_string(),
            )
        })?;
        let expected_sha = input
            .expected_sha256
            .as_deref()
            .map(|s| normalize_sha256_hex(s, &input.machine))
            .transpose()
            .map_err(|e| {
                refused(
                    compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                    e.to_string(),
                )
            })?;

        let ctx = context_key(&call);
        let mut writer = store
            .begin_write(&ctx, &clean_path)
            .map_err(|e| refused(compute_transfer::reason::SW_TRANSFER_NO_SPACE, e))?;
        let op = OperationContext::of(&call, None);
        let step = ft
            .capabilities()
            .max_response_bytes
            .clamp(4096, DEFAULT_EXEC_CHUNK_BYTES.max(MAX_TRANSFER_CHUNK_BYTES));
        match download_file_streaming(
            ft.as_ref(),
            &op,
            &input.machine,
            &clean_path,
            step,
            |chunk| {
                writer
                    .write_chunk(chunk)
                    .map_err(|e| sw_compute::ProviderError::Failed {
                        reason: compute_transfer::reason::SW_TRANSFER_NO_SPACE,
                        message: e,
                    })
            },
        )
        .await
        .map_err(|e| {
            refused(
                compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                e.to_string(),
            )
        })? {
            FileTransferReply::NotRunning(state) => {
                return Err(refused(
                    compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                    format!("machine {} is {}", input.machine, state.word()),
                ));
            }
            FileTransferReply::Ok(_) => {}
        }
        let stored = writer
            .commit(expected_sha.as_deref())
            .map_err(|e| refused(compute_transfer::reason::SW_TRANSFER_INTEGRITY, e))?;
        let row = ArtifactRow {
            artifact_id: stored.artifact_id,
            path: stored.path,
            sha256: stored.sha256,
            size_bytes: stored.size_bytes,
            state: "active".into(),
            instance: Some(input.instance),
            machine: Some(input.machine),
        };
        Ok(Ran::new(
            ArtifactOutput {
                artifact: row.clone(),
            },
            json!({"artifact_id": row.artifact_id, "size_bytes": row.size_bytes}),
            format!(
                "published artifact {} ({} bytes)",
                row.artifact_id, row.size_bytes
            ),
        ))
    }
}

pub(crate) struct MaterializeArtifact {
    pub(crate) family: Arc<Family>,
}

impl Verb for MaterializeArtifact {
    const NAME: &'static str = "artifacts.materialize.v1";
    type Input = MaterializeArtifactArguments;
    type Output = MaterializeArtifactOutput;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Verify and stream a Context-owned artefact into a running target machine.",
            "Materialising a previously published artefact into another machine via its FileTransfer channel.",
        )
        .prerequisite(
            "published artefact",
            Some("Read sw://views/artifacts and ensure the target machine is running."),
        )
        .arguments(&[
            ("artifact_id", "Identifier of the published Context-owned artefact."),
            ("instance", "Provider instance ID hosting the target machine."),
            ("machine", "Target machine name within the instance."),
            ("path", "Destination guest file path relative to the user home."),
            ("mode", "Optional POSIX permission mode (0o000-0o777)."),
        ])
        .example(json!({
            "artifact_id": "art_00000000000000000000000000000000",
            "instance": "local",
            "machine": "vm-2",
            "path": "dist/app.bin"
        }))
    }

    async fn run(
        &self,
        input: MaterializeArtifactArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<MaterializeArtifactOutput>, ComputeFailure> {
        if !validate_offload_artifact_id(&input.artifact_id) {
            return Err(refused(
                reason::SW_REQUEST_PLACEMENT,
                format!("invalid artifact_id {:?}", input.artifact_id),
            ));
        }
        let store = self.family.artifact_store.as_ref().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                "durable artifact store is not configured on this daemon",
            )
        })?;
        let instance = self.family.instance(&input.instance).ok_or_else(|| {
            refused(
                reason::SW_PLACEMENT_INSTANCE,
                format!("unknown provider instance {:?}", input.instance),
            )
        })?;
        let ft = instance.file_transfer().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                format!(
                    "instance {:?} does not support file transfer",
                    input.instance
                ),
            )
        })?;
        let clean_path = validate_transfer_path(&input.path, &input.machine).map_err(|e| {
            refused(
                compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                e.to_string(),
            )
        })?;
        let mode =
            validate_transfer_mode(input.mode.unwrap_or(0o644), &input.machine).map_err(|e| {
                refused(
                    compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    e.to_string(),
                )
            })?;
        let ctx = context_key(&call);
        let mut opened = store
            .open_for_context(&input.artifact_id, &ctx)
            .map_err(|e| refused(compute_transfer::reason::SW_TRANSFER_INTEGRITY, e))?
            .ok_or_else(|| {
                refused(
                    reason::SW_REQUEST_PLACEMENT,
                    format!(
                        "artifact {} not found in current context",
                        input.artifact_id
                    ),
                )
            })?;

        let op = OperationContext::of(&call, None);
        let chunk_cap = (ft.capabilities().max_request_bytes as usize)
            .clamp(4096, MAX_TRANSFER_CHUNK_BYTES as usize);
        let stage_id = format!(
            "mat_{}",
            &sha256_hex(format!("{}:{}", call.attempt.operation, input.artifact_id).as_bytes())
                [..16]
        );
        let mut buf = vec![0u8; chunk_cap];
        let mut offset = 0u64;
        let expected_sha = opened
            .sha256
            .strip_prefix("sha256:")
            .unwrap_or(&opened.sha256)
            .to_owned();

        let stream_res: Result<sw_compute::CommitStagedReply, ComputeFailure> = async {
            loop {
                let n = opened.file.read(&mut buf).map_err(|e| {
                    refused(
                        compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                        format!("read artifact: {e}"),
                    )
                })?;
                if n == 0 && offset > 0 {
                    break;
                }
                match ft
                    .stage_write_range(
                        &op,
                        StageWriteRequest {
                            machine: input.machine.clone(),
                            stage_id: stage_id.clone(),
                            path: clean_path.clone(),
                            offset,
                            data: buf[..n].to_vec(),
                        },
                    )
                    .await
                    .map_err(|e| {
                        refused(
                            compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                            e.to_string(),
                        )
                    })? {
                    FileTransferReply::NotRunning(state) => {
                        return Err(refused(
                            compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                            format!("machine {} is {}", input.machine, state.word()),
                        ));
                    }
                    FileTransferReply::Ok(_) => {
                        offset = offset.saturating_add(n as u64);
                    }
                }
                if n == 0 {
                    break;
                }
            }
            match ft
                .commit_staged_file(
                    &op,
                    CommitStagedRequest {
                        machine: input.machine.clone(),
                        stage_id: stage_id.clone(),
                        path: clean_path.clone(),
                        expected_size: opened.size_bytes,
                        expected_sha256: expected_sha.clone(),
                        mode,
                    },
                )
                .await
                .map_err(|e| {
                    refused(
                        compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                        e.to_string(),
                    )
                })? {
                FileTransferReply::NotRunning(state) => Err(refused(
                    compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                    format!("machine {} is {}", input.machine, state.word()),
                )),
                FileTransferReply::Ok(committed) => Ok(committed),
            }
        }
        .await;

        let committed = match stream_res {
            Ok(c) => c,
            Err(err) => {
                let _ = ft
                    .abort_staged_file(
                        &op,
                        AbortStagedRequest {
                            machine: input.machine.clone(),
                            stage_id,
                            path: clean_path.clone(),
                        },
                    )
                    .await;
                return Err(err);
            }
        };

        let out = MaterializeArtifactOutput {
            artifact_id: input.artifact_id.clone(),
            instance: input.instance,
            machine: input.machine.clone(),
            path: clean_path,
            size_bytes: committed.size,
            sha256: committed.sha256,
            mode: committed.mode,
        };
        Ok(Ran::new(
            out,
            json!({"artifact_id": input.artifact_id, "size_bytes": committed.size}),
            format!(
                "materialised artifact {} to {}",
                input.artifact_id, input.machine
            ),
        ))
    }
}

pub(crate) struct RetireArtifact {
    pub(crate) family: Arc<Family>,
}

impl Verb for RetireArtifact {
    const NAME: &'static str = "artifacts.retire.v1";
    type Input = RetireArtifactArguments;
    type Output = ArtifactOutput;
    type Class = IdempotentWrite;
    type Failure = ComputeFailure;
    type Mode = Plain;

    fn describe() -> Described {
        Described::new(
            "Retire and unlink a Context-owned artefact from durable storage.",
            "Reclaiming artefact storage once downstream consumers no longer need it.",
        )
        .prerequisite(
            "published artefact",
            Some("Read sw://views/artifacts for the artefact identifier."),
        )
        .arguments(&[(
            "artifact_id",
            "Identifier of the Context-owned artefact to retire.",
        )])
        .example(json!({"artifact_id": "art_00000000000000000000000000000000"}))
    }

    async fn run(
        &self,
        input: RetireArtifactArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<ArtifactOutput>, ComputeFailure> {
        if !validate_offload_artifact_id(&input.artifact_id) {
            return Err(refused(
                reason::SW_REQUEST_PLACEMENT,
                format!("invalid artifact_id {:?}", input.artifact_id),
            ));
        }
        let store = self.family.artifact_store.as_ref().ok_or_else(|| {
            refused(
                compute_transfer::reason::SW_TRANSFER_UNSUPPORTED,
                "durable artifact store is not configured on this daemon",
            )
        })?;
        let ctx = context_key(&call);
        let removed = store
            .retire_for_context(&input.artifact_id, &ctx)
            .map_err(|e| refused(compute_transfer::reason::SW_TRANSFER_INTEGRITY, e))?;
        let row = ArtifactRow {
            artifact_id: input.artifact_id.clone(),
            path: String::new(),
            sha256: String::new(),
            size_bytes: 0,
            state: "retired".into(),
            instance: None,
            machine: None,
        };
        Ok(Ran::new(
            ArtifactOutput { artifact: row },
            json!({"artifact_id": input.artifact_id, "removed": removed}),
            format!("retired artifact {}", input.artifact_id),
        ))
    }
}

pub fn artifacts_view() -> Result<ViewDecl, RegisterError> {
    let mut decl = ViewDecl::new(
        FoldSpec {
            view: ARTIFACTS_VIEW.into(),
            key: "/artifact_id".into(),
            replace: false,
            stale_seconds: None,
            unavailable_seconds: None,
        },
        CapabilityName::new(ARTIFACTS_PUBLISH)?,
        "/artifact",
    )
    .context_partitioned();
    decl.updates.push(ViewUpdate {
        capability: CapabilityName::new(ARTIFACTS_RETIRE)?,
        rows: "/artifact".into(),
        whole: false,
    });
    Ok(decl)
}

pub(crate) fn register(
    composer: &mut FamilyRegistrar,
    family: Arc<Family>,
) -> Result<(), RegisterError> {
    composer.capability(complete(
        declare(
            PublishArtifact {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = ARTIFACT_TIMEOUT;
            o.publishes = vec![ARTIFACTS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.capability(complete(
        declare(
            MaterializeArtifact {
                family: family.clone(),
            },
            ADAPTER,
        )
        .options(|o| {
            o.timeout = ARTIFACT_TIMEOUT;
        }),
    )?);
    composer.capability(complete(
        declare(RetireArtifact { family }, ADAPTER).options(|o| {
            o.timeout = SignedDuration::from_mins(1);
            o.publishes = vec![ARTIFACTS_VIEW.into(), "operation".into()];
        }),
    )?);
    composer.fold(artifacts_view()?);
    Ok(())
}
