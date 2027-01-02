//! Verified download execution helpers for `machine.transfer.v1` (streaming fast path and
//! bounded-range fallback with mode preservation and atomic local publication).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use sw_compute::{
    DownloadFileRequest, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES, OperationContext,
    ProviderError, TransferStatRequest, download_file_streaming, sha256_hex,
    transfer as compute_transfer, validate_transfer_mode,
};

use crate::handlers::refused;
use crate::reason;
use crate::row::MachineName;
use crate::verb::Failure;

static LOCAL_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

fn finalize_download_file(
    stage_file: File,
    temp_path: &Path,
    local_path: &Path,
    requested_mode: Option<u32>,
    final_mode: u32,
    stage_only: bool,
) -> Result<(), Failure> {
    if requested_mode.is_some() || final_mode != 0 {
        stage_file
            .set_permissions(std::fs::Permissions::from_mode(final_mode))
            .map_err(|e| {
                let _ = std::fs::remove_file(temp_path);
                refused(
                    compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                    format!("set permissions on local stage file: {e}"),
                )
            })?;
    }
    stage_file.sync_all().map_err(|e| {
        let _ = std::fs::remove_file(temp_path);
        refused(
            compute_transfer::reason::SW_TRANSFER_NO_SPACE,
            format!("sync local stage file: {e}"),
        )
    })?;
    drop(stage_file);
    if stage_only {
        // Leave the existing local destination untouched; verified bytes stay in the private stage file.
        return Ok(());
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "atomic publication of verified private stage file to local download path"
    )]
    std::fs::rename(temp_path, local_path).map_err(|e| {
        let _ = std::fs::remove_file(temp_path);
        refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            format!("publish local download file: {e}"),
        )
    })?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "transfer execution parameters stay explicit and typed"
)]
pub(super) async fn run_download(
    ft: &dyn sw_compute::FileTransfer,
    op: &OperationContext,
    name: &MachineName,
    qualified: &str,
    local_path: &Path,
    clean_remote: &str,
    transfer_id: &str,
    requested_mode: Option<u32>,
    max_response_bytes: u64,
    binary_stream: bool,
    stage_only: bool,
) -> Result<(u64, String, u32), Failure> {
    let Some(parent) = local_path.parent() else {
        return Err(refused(
            compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
            "local download path has no parent directory".to_owned(),
        )
        .into());
    };
    let seq = LOCAL_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".sw-tx-{}-{}-{seq}.tmp",
        &sha256_hex(transfer_id.as_bytes())[..12],
        std::process::id(),
    ));
    if binary_stream {
        match ft
            .download_file(
                op,
                DownloadFileRequest {
                    machine: name.name.clone(),
                    path: clean_remote.to_owned(),
                    local_path: temp_path.clone(),
                    max_bytes: None,
                },
            )
            .await
        {
            Ok(FileTransferReply::Ok(dl)) => {
                let final_mode = match requested_mode {
                    Some(m) => validate_transfer_mode(m, &name.name).inspect_err(|_| {
                        let _ = std::fs::remove_file(&temp_path);
                    })?,
                    None => match ft
                        .stat_file(
                            op,
                            TransferStatRequest {
                                machine: name.name.clone(),
                                path: clean_remote.to_owned(),
                            },
                        )
                        .await
                    {
                        Ok(FileTransferReply::Ok(stat)) => {
                            stat.mode.map(|m| m & 0o777).unwrap_or(0o600)
                        }
                        Ok(FileTransferReply::NotRunning(state)) => {
                            let _ = std::fs::remove_file(&temp_path);
                            return Err(refused(
                                reason::SW_MACHINE_NOT_RUNNING,
                                format!("{qualified} is {}", state.word()),
                            )
                            .into());
                        }
                        Err(ProviderError::Refused(ref r))
                            if r.reason == compute_transfer::reason::SW_TRANSFER_UNSUPPORTED =>
                        {
                            0o600
                        }
                        Err(err) => {
                            let _ = std::fs::remove_file(&temp_path);
                            return Err(err.into());
                        }
                    },
                };
                let stage_file = File::open(&temp_path).map_err(|e| {
                    let _ = std::fs::remove_file(&temp_path);
                    refused(
                        compute_transfer::reason::SW_TRANSFER_INTEGRITY,
                        format!("open streamed local download file: {e}"),
                    )
                })?;
                finalize_download_file(
                    stage_file,
                    &temp_path,
                    local_path,
                    requested_mode,
                    final_mode,
                    stage_only,
                )?;
                return Ok((dl.size, dl.sha256, final_mode));
            }
            Ok(FileTransferReply::NotRunning(state)) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(refused(
                    reason::SW_MACHINE_NOT_RUNNING,
                    format!("{qualified} is {}", state.word()),
                )
                .into());
            }
            Err(ProviderError::Refused(ref r))
                if r.reason == compute_transfer::reason::SW_TRANSFER_UNSUPPORTED =>
            {
                let _ = std::fs::remove_file(&temp_path);
            }
            Err(err) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(err.into());
            }
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "private exclusive 0600 staging file beside download destination; synced and atomically renamed"
    )]
    let mut stage_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|e| {
            refused(
                compute_transfer::reason::SW_TRANSFER_PATH_UNSAFE,
                format!("create local stage file: {e}"),
            )
        })?;
    let step = max_response_bytes.min(MAX_TRANSFER_CHUNK_BYTES);
    let dl_res = download_file_streaming(ft, op, &name.name, clean_remote, step, |chunk| {
        stage_file
            .write_all(chunk)
            .map_err(|e| sw_compute::ProviderError::Failed {
                reason: compute_transfer::reason::SW_TRANSFER_NO_SPACE,
                message: format!("write local stage file: {e}"),
            })
    })
    .await;
    let committed = match dl_res {
        Ok(FileTransferReply::Ok(c)) => c,
        Ok(FileTransferReply::NotRunning(state)) => {
            drop(stage_file);
            let _ = std::fs::remove_file(&temp_path);
            return Err(refused(
                reason::SW_MACHINE_NOT_RUNNING,
                format!("{qualified} is {}", state.word()),
            )
            .into());
        }
        Err(err) => {
            drop(stage_file);
            let _ = std::fs::remove_file(&temp_path);
            return Err(err.into());
        }
    };
    let final_mode = match requested_mode {
        Some(m) => match validate_transfer_mode(m, &name.name) {
            Ok(mode) => mode,
            Err(err) => {
                drop(stage_file);
                let _ = std::fs::remove_file(&temp_path);
                return Err(err.into());
            }
        },
        None => committed.mode & 0o777,
    };
    finalize_download_file(
        stage_file,
        &temp_path,
        local_path,
        requested_mode,
        final_mode,
        stage_only,
    )?;
    Ok((committed.size, committed.sha256, final_mode))
}
