//! Archive and large-file commit routines for [`super::DockerFileTransfer`].

use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, FileTransfer,
    FileTransferReply, OperationContext, ProviderError, ProviderRefusal, ResourceGeneration,
    StageWriteRequest, TransferEntryKind, reason, transfer,
};

use super::DockerFileTransfer;
use crate::archive_api::{
    ATOMIC_COMMIT_SCRIPT, CLEANUP_STAGE_SCRIPT, MAX_DIRECT_ARCHIVE_BYTES, PREPARE_STAGE_SCRIPT,
    classify_docker_mode, split_parent_and_leaf,
};
use crate::instance::{before, generation};
use crate::stage::{StagedFile, random_stage_token};
use crate::tar::encode_single_file_tar;
use crate::wire::ContainerInspect;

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
                "container identity or generation changed during large upload commit",
            )
            .action(Action::EXEC)
            .resource(machine)
            .into());
        }
        Ok(Ok(()))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_large_via_fallback(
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
        let chunk_max = self.fallback.capabilities().max_request_bytes as usize;
        let fb_stage = format!(
            "lg-{}",
            &random_stage_token(&format!(
                "{stage_id}:{expected_container_id}:{}",
                expected_gen.0
            ))[..16]
        );
        let mut offset = 0u64;
        while offset < staged.len {
            if let Err(state) = self
                .verify_container_identity(op, machine, expected_container_id, expected_gen)
                .await?
            {
                return Ok(FileTransferReply::NotRunning(state));
            }
            let chunk = staged.read_chunk(offset, chunk_max)?;
            if chunk.is_empty() {
                break;
            }
            let len = chunk.len() as u64;
            let res = self
                .fallback
                .stage_write_range(
                    op,
                    StageWriteRequest {
                        machine: machine.to_owned(),
                        stage_id: fb_stage.clone(),
                        path: clean_path.to_owned(),
                        offset,
                        data: chunk,
                    },
                )
                .await;
            match res {
                Ok(FileTransferReply::Ok(_)) => offset = offset.saturating_add(len),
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

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_via_archive(
        &self,
        op: &OperationContext,
        container: &ContainerInspect,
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
        // Finding C: unconditionally verify all parent ancestors (even existing ones) and
        // create an exclusive random 0700 staging directory BEFORE PUT /archive.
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
        let payload_bytes = staged.read_all_bounded(MAX_DIRECT_ARCHIVE_BYTES)?;
        let tar = encode_single_file_tar(stage_leaf, &payload_bytes, 0o600).map_err(|e| {
            ProviderRefusal::new(transfer::reason::SW_TRANSFER_PATH_UNSAFE, e)
                .action(Action::EXEC)
                .resource(machine)
        })?;
        if let Err(err) = self
            .docker
            .engine
            .put_archive_checked(&container.id, &stage_dir_full, tar, op.deadline)
            .await
        {
            let _ = self
                .run_helper_exit(
                    op,
                    machine,
                    vec![
                        "sh".into(),
                        "-c".into(),
                        CLEANUP_STAGE_SCRIPT.into(),
                        "sw-docker-cleanup".into(),
                        parent_dir.clone(),
                        stage_dir_name.clone(),
                    ],
                )
                .await;
            return Err(before(&Action::EXEC, err));
        }

        let exit = self
            .run_helper_exit(
                op,
                machine,
                vec![
                    "sh".into(),
                    "-c".into(),
                    ATOMIC_COMMIT_SCRIPT.into(),
                    "sw-docker-commit".into(),
                    parent_dir,
                    dest_leaf,
                    stage_dir_name,
                    stage_leaf.into(),
                    expected_size.to_string(),
                    expected_sha,
                    format!("{mode:04o}"),
                ],
            )
            .await?;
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
