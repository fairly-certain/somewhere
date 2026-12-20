//! Native [`GuestCas`] implementation for Firecracker guests over `sw-guestd` v2 `cas.*`.

use std::sync::Arc;
use std::time::Duration;

use sw_compute::{
    Action, FileTransferReply, GuestCas, GuestCasApplyReply, GuestCasApplyRequest,
    GuestCasConflict, GuestCasManifestEntry, GuestCasManifestReply, GuestCasManifestRequest,
    GuestCasMissingReply, GuestCasMissingRequest, GuestCasPutReply, GuestCasPutRequest,
    MAX_CAS_CHUNK_BYTES, OperationContext, ProviderError, ProviderRefusal, TransferFuture,
    WorkspaceFsReply, reason, transfer,
};
use sw_guest_protocol::wire::{
    CasApplyFile, CasApplyReq, CasDeleteEntry, CasManifestReq, CasMissingReq,
};

use crate::workspace_fs::{FirecrackerFs, Outcome};

const CAS_CALL_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) struct FirecrackerGuestCas {
    fs: Arc<FirecrackerFs>,
}

impl std::fmt::Debug for FirecrackerGuestCas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirecrackerGuestCas")
            .finish_non_exhaustive()
    }
}

impl FirecrackerGuestCas {
    pub(crate) fn new(fs: Arc<FirecrackerFs>) -> Self {
        Self { fs }
    }
}

pub(crate) fn map_guest_problem(machine: &str, code: &str, message: String) -> ProviderError {
    match code {
        "not_found" | "parent_not_found" | "root_not_found" => {
            ProviderRefusal::new(reason::SW_PROVIDER_TARGET_ABSENT, message)
                .action(Action::EXEC)
                .resource(machine)
                .into()
        }
        "escape_refused" | "invalid_path" | "not_regular" | "is_directory" | "unsafe_mode"
        | "unsupported_entry" | "case_collision" => {
            ProviderRefusal::new(transfer::reason::SW_TRANSFER_PATH_UNSAFE, message)
                .action(Action::EXEC)
                .resource(machine)
                .into()
        }
        "digest_mismatch" | "size_mismatch" | "offset_mismatch" | "missing_chunk" => {
            ProviderRefusal::new(transfer::reason::SW_TRANSFER_INTEGRITY, message)
                .action(Action::EXEC)
                .resource(machine)
                .into()
        }
        _ => ProviderError::Failed {
            reason: reason::SW_PROVIDER_FAILED,
            message: format!("{code}: {message}"),
        },
    }
}

fn unsupported(machine: &str, method: &str) -> ProviderError {
    ProviderRefusal::new(
        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
        format!("guest companion on {machine} does not advertise {method}"),
    )
    .action(Action::EXEC)
    .resource(machine)
    .into()
}

impl GuestCas for FirecrackerGuestCas {
    fn manifest<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: GuestCasManifestRequest,
    ) -> TransferFuture<'a, GuestCasManifestReply> {
        Box::pin(async move {
            let wire = CasManifestReq {
                root: request.root,
                max_entries: request.max_entries,
                chunk_size: request.chunk_size,
            };
            match self
                .fs
                .over_v2(&request.machine, wire, CAS_CALL_TIMEOUT, true)
                .await?
            {
                WorkspaceFsReply::NotRunning(state) => Ok(FileTransferReply::NotRunning(state)),
                WorkspaceFsReply::Ok(Outcome::Fallback) => {
                    Err(unsupported(&request.machine, "cas.manifest"))
                }
                WorkspaceFsReply::Ok(Outcome::GuestFailure { code, message }) => {
                    Err(map_guest_problem(&request.machine, &code, message))
                }
                WorkspaceFsReply::Ok(Outcome::Reply(reply)) => {
                    Ok(FileTransferReply::Ok(GuestCasManifestReply {
                        entries: reply
                            .entries
                            .into_iter()
                            .map(|e| GuestCasManifestEntry {
                                path: e.path,
                                size: e.size,
                                mode: e.mode,
                                sha256: e.sha256,
                                chunks: e.chunks,
                            })
                            .collect(),
                        total_bytes: reply.total_bytes,
                        truncated: reply.truncated,
                    }))
                }
            }
        })
    }

    fn missing_chunks<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: GuestCasMissingRequest,
    ) -> TransferFuture<'a, GuestCasMissingReply> {
        Box::pin(async move {
            let wire = CasMissingReq {
                root: request.root,
                digests: request.digests,
            };
            match self
                .fs
                .over_v2(&request.machine, wire, CAS_CALL_TIMEOUT, true)
                .await?
            {
                WorkspaceFsReply::NotRunning(state) => Ok(FileTransferReply::NotRunning(state)),
                WorkspaceFsReply::Ok(Outcome::Fallback) => {
                    Err(unsupported(&request.machine, "cas.missing"))
                }
                WorkspaceFsReply::Ok(Outcome::GuestFailure { code, message }) => {
                    Err(map_guest_problem(&request.machine, &code, message))
                }
                WorkspaceFsReply::Ok(Outcome::Reply(reply)) => {
                    Ok(FileTransferReply::Ok(GuestCasMissingReply {
                        missing: reply.missing,
                    }))
                }
            }
        })
    }

    fn put_chunk<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: GuestCasPutRequest,
    ) -> TransferFuture<'a, GuestCasPutReply> {
        Box::pin(async move {
            if request.data.len() > MAX_CAS_CHUNK_BYTES {
                return Err(ProviderRefusal::new(
                    transfer::reason::SW_TRANSFER_UNSUPPORTED,
                    format!(
                        "CAS chunk size {} exceeds maximum {MAX_CAS_CHUNK_BYTES}",
                        request.data.len()
                    ),
                )
                .action(Action::EXEC)
                .resource(&request.machine)
                .into());
            }
            let root = request.root;
            let digest = request.digest;
            let data = request.data;
            match self
                .fs
                .over_v2_fn(
                    &request.machine,
                    "cas.put",
                    CAS_CALL_TIMEOUT,
                    true,
                    move |client, wait| client.cas_put(&root, &digest, &data, Some(wait)),
                )
                .await?
            {
                WorkspaceFsReply::NotRunning(state) => Ok(FileTransferReply::NotRunning(state)),
                WorkspaceFsReply::Ok(Outcome::Fallback) => {
                    Err(unsupported(&request.machine, "cas.put"))
                }
                WorkspaceFsReply::Ok(Outcome::GuestFailure { code, message }) => {
                    Err(map_guest_problem(&request.machine, &code, message))
                }
                WorkspaceFsReply::Ok(Outcome::Reply(reply)) => {
                    Ok(FileTransferReply::Ok(GuestCasPutReply {
                        stored: reply.stored,
                        size: reply.size,
                    }))
                }
            }
        })
    }

    fn apply_tree<'a>(
        &'a self,
        _op: &'a OperationContext,
        request: GuestCasApplyRequest,
    ) -> TransferFuture<'a, GuestCasApplyReply> {
        Box::pin(async move {
            let wire = CasApplyReq {
                root: request.root,
                files: request
                    .files
                    .into_iter()
                    .map(|f| CasApplyFile {
                        path: f.path,
                        size: f.size,
                        mode: f.mode,
                        sha256: f.sha256,
                        chunks: f.chunks,
                        base_sha256: f.base_sha256,
                    })
                    .collect(),
                deletes: request
                    .deletes
                    .into_iter()
                    .map(|d| CasDeleteEntry {
                        path: d.path,
                        base_sha256: d.base_sha256,
                    })
                    .collect(),
                conflict_policy: request.conflict_policy.as_str().to_owned(),
            };
            match self
                .fs
                .over_v2(&request.machine, wire, CAS_CALL_TIMEOUT, false)
                .await?
            {
                WorkspaceFsReply::NotRunning(state) => Ok(FileTransferReply::NotRunning(state)),
                WorkspaceFsReply::Ok(Outcome::Fallback) => {
                    Err(unsupported(&request.machine, "cas.apply"))
                }
                WorkspaceFsReply::Ok(Outcome::GuestFailure { code, message }) => {
                    Err(map_guest_problem(&request.machine, &code, message))
                }
                WorkspaceFsReply::Ok(Outcome::Reply(reply)) => {
                    Ok(FileTransferReply::Ok(GuestCasApplyReply {
                        applied: reply.applied,
                        written: reply.written,
                        unchanged: reply.unchanged,
                        deleted: reply.deleted,
                        conflicts: reply
                            .conflicts
                            .into_iter()
                            .map(|c| GuestCasConflict {
                                path: c.path,
                                reason: c.reason,
                                target_sha256: c.target_sha256,
                            })
                            .collect(),
                    }))
                }
            }
        })
    }
}
