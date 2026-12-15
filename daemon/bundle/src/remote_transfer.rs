//! Daemon-side [`sw_compute::FileTransfer`] adapter over a bundle process [`Remote`].

use serde_json::json;
use sw_compute::{
    AbortStagedRequest, Action, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, FileTransferReply, MAX_TRANSFER_CHUNK_BYTES, NetworkScope,
    OperationContext, StageWriteReply, StageWriteRequest, TransferCapabilities, TransferFuture,
    TransferStatReply, TransferStatRequest,
};

use crate::remote::{Class, Remote, lock};
use crate::wire::{WireOp, method};
use crate::wire_transfer::{WireDownloadRangeReply, WireStageWriteRequest, decode_download_reply};

/// Default advertised capabilities for a bundle declaring `file_transfer: true` before its
/// first `instance.configure` response populates the exact runtime capabilities.
pub(crate) fn default_native_capabilities() -> TransferCapabilities {
    TransferCapabilities {
        read_range: true,
        write_range: true,
        immutable_read: false,
        source_digest: true,
        staging: true,
        atomic_file_replace: true,
        atomic_tree_swap: false,
        conditional_commit: false,
        durable_resume: false,
        guest_companion: false,
        binary_stream: true,
        sparse_extents: false,
        max_request_bytes: MAX_TRANSFER_CHUNK_BYTES,
        max_response_bytes: MAX_TRANSFER_CHUNK_BYTES,
        max_parallel: 4,
        network_scope: NetworkScope::LocalOnly,
    }
}

impl FileTransfer for Remote {
    fn capabilities(&self) -> TransferCapabilities {
        lock(&self.shared.transfer_caps)
            .get(&self.instance)
            .cloned()
            .unwrap_or_else(default_native_capabilities)
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        Box::pin(self.send(
            Class::Read,
            Self::request(
                method::TRANSFER_STAT,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        Box::pin(async move {
            let wire: FileTransferReply<WireDownloadRangeReply> = self
                .send(
                    Class::Read,
                    Self::request(
                        method::TRANSFER_DOWNLOAD_RANGE,
                        json!({"op": WireOp::from(op), "request": request}),
                    ),
                )
                .await?;
            Ok(decode_download_reply(wire))
        })
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        let wire = WireStageWriteRequest::from(request);
        Box::pin(self.send(
            Self::write(op, Action::EXEC),
            Self::request(
                method::TRANSFER_STAGE_WRITE,
                json!({"op": WireOp::from(op), "request": wire}),
            ),
        ))
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        Box::pin(self.send(
            Self::write(op, Action::EXEC),
            Self::request(
                method::TRANSFER_COMMIT_STAGED,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        Box::pin(self.send(
            Self::write(op, Action::EXEC),
            Self::request(
                method::TRANSFER_ABORT_STAGED,
                json!({"op": WireOp::from(op), "request": request}),
            ),
        ))
    }
}
