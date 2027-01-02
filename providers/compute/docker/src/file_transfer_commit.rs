//! Streaming archive commit routines for [`super::DockerFileTransfer`].

use std::sync::Arc;

use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, Executor, FileTransfer,
    FileTransferReply, OperationContext, ProviderError, ProviderRefusal, ResourceGeneration,
    RunReply, RunRequest, StageWriteRequest, TransferEntryKind, reason, transfer,
};

use super::DockerFileTransfer;
use crate::archive_api::{
    ATOMIC_COMMIT_SCRIPT, CLEANUP_STAGE_SCRIPT, PREPARE_STAGE_SCRIPT, classify_docker_mode,
    is_transfer_handle_refusal, split_parent_and_leaf,
};
use crate::instance::{Docker, before, generation};
use crate::stage::{StagedFile, random_stage_token};
use crate::wire::ContainerInspect;

pub(super) struct DockerExecBridge(pub(super) Arc<Docker>);

impl Executor for DockerExecBridge {
    fn run<'a>(
        &'a self,
        op: &'a OperationContext,
        request: RunRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<RunReply, ProviderError>> {
        Box::pin(async move { self.0.run_command(op, request).await })
    }

    fn reconcile<'a>(
        &'a self,
        _lookup: &'a sw_compute::LookupContext,
        _request: &'a RunRequest,
    ) -> sw_kernel_types::EffectFuture<'a, Result<sw_kernel_types::Disposition, ProviderError>>
    {
        let id = self.0.id.to_string();
        Box::pin(async move {
            Ok(sw_kernel_types::Disposition::Unknown {
                observation: sw_kernel_types::Observation {
                    provider: id,
                    native: serde_json::Value::Null,
                },
            })
        })
    }
}

impl sw_compute::Inventory for DockerExecBridge {
    fn observe(
        &self,
        query: sw_compute::InventoryQuery,
    ) -> sw_kernel_types::EffectFuture<'_, Result<sw_compute::InventoryPage, ProviderError>> {
        Box::pin(async move { self.0.listing(query).await })
    }
}

impl DockerFileTransfer {
    async fn verify_container_identity(
        &self,
        op: &OperationContext,
        machine: &str,
        expected_container_id: &str,
        expected_gen: ResourceGeneration,
    ) -> Result<Result<(), sw_compute::MachineState>, ProviderError> {
        let current = match self.running_container(op, machine).await? {
            Ok(c) => c,
            Err(state) => return Ok(Err(state)),
        };
        if current.id != expected_container_id || generation(&current) != expected_gen {
            return Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_GENERATION_CHANGED,
                "container identity or generation changed during upload commit",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        Ok(Ok(()))
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_via_fallback_for_rpc_bridge(
        &self,
        op: &OperationContext,
        machine: &str,
        expected_container_id: &str,
        expected_gen: ResourceGeneration,
        stage_id: &str,
        clean_path: &str,
        staged: &mut StagedFile,
        expected_sha: &str,
        mode: u32,
    ) -> Result<FileTransferReply<CommitStagedReply>, ProviderError> {
        use std::io::{Read as _, Seek as _, SeekFrom};
        let chunk_max = self.fallback.capabilities().max_request_bytes as usize;
        let fb_stage = format!(
            "lg-{}",
            &random_stage_token(&format!(
                "{stage_id}:{expected_container_id}:{}",
                expected_gen.0
            ))[..16]
        );
        let mut offset = 0u64;
        let mut buf = vec![0u8; chunk_max];
        let mut file = staged.open_read()?;
        while offset < staged.len {
            if let Err(state) = self
                .verify_container_identity(op, machine, expected_container_id, expected_gen)
                .await?
            {
                return Ok(FileTransferReply::NotRunning(state));
            }
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("failed seeking Docker staging file: {e}"),
                })?;
            let mut filled = 0usize;
            while filled < chunk_max {
                let n = file
                    .read(&mut buf[filled..])
                    .map_err(|e| ProviderError::Failed {
                        reason: reason::SW_PROVIDER_FAILED,
                        message: format!("failed reading Docker staging chunk: {e}"),
                    })?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let res = self
                .fallback
                .stage_write_range(
                    op,
                    StageWriteRequest {
                        machine: machine.to_owned(),
                        stage_id: fb_stage.clone(),
                        path: clean_path.to_owned(),
                        offset,
                        data: buf[..filled].to_vec(),
                    },
                )
                .await;
            match res {
                Ok(FileTransferReply::Ok(_)) => offset = offset.saturating_add(filled as u64),
                Ok(FileTransferReply::NotRunning(state)) => {
                    return Ok(FileTransferReply::NotRunning(state));
                }
                Err(err) => {
                    let _ = self
                        .fallback
                        .abort_staged_file(
                            op,
                            AbortStagedRequest {
                                machine: machine.to_owned(),
                                stage_id: fb_stage,
                                path: clean_path.to_owned(),
                            },
                        )
                        .await;
                    return Err(err);
                }
            }
        }
        if let Err(state) = self
            .verify_container_identity(op, machine, expected_container_id, expected_gen)
            .await?
        {
            return Ok(FileTransferReply::NotRunning(state));
        }
        self.fallback
            .commit_staged_file(
                op,
                CommitStagedRequest {
                    machine: machine.to_owned(),
                    stage_id: fb_stage,
                    path: clean_path.to_owned(),
                    expected_size: staged.len,
                    expected_sha256: expected_sha.to_owned(),
                    mode,
                },
            )
            .await
    }

    async fn cleanup_stage_dir(&self, container_id: &str, parent_dir: &str, stage_dir_name: &str) {
        let deadline = self
            .docker
            .clock()
            .now()
            .checked_add(jiff::SignedDuration::from_secs(30))
            .ok();
        let body = serde_json::json!({
            "Cmd": [
                "sh",
                "-c",
                CLEANUP_STAGE_SCRIPT,
                "sw-docker-cleanup",
                parent_dir,
                stage_dir_name,
            ],
            "AttachStdout": false,
            "AttachStderr": false,
        });
        if let Ok(exec_id) = self
            .docker
            .engine
            .exec_create(container_id, &body, deadline)
            .await
        {
            let _ = self
                .docker
                .engine
                .exec_start(
                    &exec_id,
                    false,
                    jiff::SignedDuration::from_secs(30),
                    deadline,
                )
                .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_via_archive(
        &self,
        op: &OperationContext,
        container: &ContainerInspect,
        expected_gen: ResourceGeneration,
        machine: &str,
        stage_id: &str,
        clean_path: &str,
        staged: &mut StagedFile,
        expected_size: u64,
        expected_sha: String,
        got_sha: String,
        mode: u32,
    ) -> Result<FileTransferReply<CommitStagedReply>, ProviderError> {
        let full_path = self.resolve_container_path(container, machine, clean_path)?;
        if let Some(existing) = self
            .inspect_path_stat(&container.id, &full_path, machine, op.deadline)
            .await?
        {
            let kind = classify_docker_mode(&existing, machine)?;
            if kind != TransferEntryKind::Regular {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    format!("refusing to overwrite non-regular destination {full_path:?}"),
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
        }
        let (parent_dir, dest_leaf) = split_parent_and_leaf(&full_path, machine)?;
        let stage_dir_name = format!(".sw-docker-stage-{}", random_stage_token(stage_id));
        let stage_dir_full = if parent_dir == "/" {
            format!("/{stage_dir_name}")
        } else {
            format!("{parent_dir}/{stage_dir_name}")
        };
        // Unconditionally verify all parent ancestors (even existing ones) and create an
        // exclusive random 0700 staging directory BEFORE PUT /archive.
        let prep = self
            .run_helper_exit(
                op,
                machine,
                vec![
                    "sh".into(),
                    "-c".into(),
                    PREPARE_STAGE_SCRIPT.into(),
                    "sw-docker-prepare".into(),
                    parent_dir.clone(),
                    dest_leaf.clone(),
                    stage_dir_name.clone(),
                ],
            )
            .await?;
        match prep {
            Err(state) => return Ok(FileTransferReply::NotRunning(state)),
            Ok(Some(0)) => {}
            Ok(Some(77)) => {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    format!("refused unsafe parent or destination ({full_path})"),
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            Ok(Some(79)) => {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_CONFLICT,
                    "exclusive Docker staging directory already exists",
                )
                .action(Action::EXEC)
                .resource(machine)
                .into());
            }
            Ok(other) => {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("failed preparing Docker staging dir (exit {other:?})"),
                });
            }
        }
        let stage_leaf = "payload";
        let tar_guard = match staged.write_tar_to_temp(stage_leaf, 0o600) {
            Ok(guard) => guard,
            Err(err) => {
                self.cleanup_stage_dir(&container.id, &parent_dir, &stage_dir_name)
                    .await;
                return Err(err);
            }
        };
        let put_res = self
            .docker
            .engine
            .put_archive_file_checked(
                &container.id,
                &stage_dir_full,
                tar_guard.path(),
                op.deadline,
            )
            .await;
        // Reclaim the temporary tar file immediately after PUT completes or fails.
        drop(tar_guard);
        if let Err(err) = put_res {
            self.cleanup_stage_dir(&container.id, &parent_dir, &stage_dir_name)
                .await;
            if is_transfer_handle_refusal(&err) {
                return self
                    .commit_via_fallback_for_rpc_bridge(
                        op,
                        machine,
                        &container.id,
                        expected_gen,
                        stage_id,
                        clean_path,
                        staged,
                        &expected_sha,
                        mode,
                    )
                    .await;
            }
            return Err(before(&Action::EXEC, err));
        }

        // Verify the container wasn't replaced between PUT and exec commit.
        // Any cleanup targets the immutable `container.id`, never a replacement container.
        match self
            .verify_container_identity(op, machine, &container.id, expected_gen)
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(state)) => {
                self.cleanup_stage_dir(&container.id, &parent_dir, &stage_dir_name)
                    .await;
                return Ok(FileTransferReply::NotRunning(state));
            }
            Err(err) => {
                self.cleanup_stage_dir(&container.id, &parent_dir, &stage_dir_name)
                    .await;
                return Err(err);
            }
        }

        let exit = match self
            .run_helper_exit(
                op,
                machine,
                vec![
                    "sh".into(),
                    "-c".into(),
                    ATOMIC_COMMIT_SCRIPT.into(),
                    "sw-docker-commit".into(),
                    parent_dir.clone(),
                    dest_leaf,
                    stage_dir_name.clone(),
                    stage_leaf.into(),
                    expected_size.to_string(),
                    expected_sha,
                    format!("{mode:04o}"),
                ],
            )
            .await
        {
            Ok(exit) => exit,
            Err(err) => {
                self.cleanup_stage_dir(&container.id, &parent_dir, &stage_dir_name)
                    .await;
                return Err(err);
            }
        };
        if !matches!(exit, Ok(Some(0))) {
            self.cleanup_stage_dir(&container.id, &parent_dir, &stage_dir_name)
                .await;
        }
        match exit {
            Err(state) => Ok(FileTransferReply::NotRunning(state)),
            Ok(Some(0)) => Ok(FileTransferReply::Ok(CommitStagedReply {
                size: expected_size,
                sha256: got_sha,
                mode,
            })),
            Ok(Some(77)) => Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                format!("refused unsafe destination during Docker commit ({full_path})"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into()),
            Ok(Some(76)) => Err(ProviderRefusal::new(
                transfer::reason::SW_TRANSFER_INTEGRITY,
                format!("Docker commit verification failed ({full_path})"),
            )
            .action(Action::EXEC)
            .resource(machine)
            .into()),
            Ok(Some(81)) => Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("Docker commit durability sync failed ({full_path})"),
            }),
            Ok(other) => Err(ProviderError::Failed {
                reason: reason::SW_PROVIDER_FAILED,
                message: format!("Docker commit failed (exit {other:?})"),
            }),
        }
    }
}
