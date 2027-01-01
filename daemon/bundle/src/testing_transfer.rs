//! Settled [`sw_compute::FileTransfer`] forwarding for [`super::Settled`].

use sw_compute::{
    AbortStagedRequest, CommitStagedReply, CommitStagedRequest, DownloadRangeReply,
    DownloadRangeRequest, FileTransfer, OperationContext, StageWriteReply, StageWriteRequest,
    TransferCapabilities, TransferFuture, TransferStatReply, TransferStatRequest,
};

use super::{Settled, missing};

impl FileTransfer for Settled {
    fn capabilities(&self) -> TransferCapabilities {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        inner.capabilities()
    }

    fn configured_capabilities(
        &self,
    ) -> sw_kernel_types::EffectFuture<'_, Result<TransferCapabilities, sw_compute::ProviderError>>
    {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.configured_capabilities())
    }

    fn stat_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: TransferStatRequest,
    ) -> TransferFuture<'a, TransferStatReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.stat_file(op, request))
    }

    fn download_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: DownloadRangeRequest,
    ) -> TransferFuture<'a, DownloadRangeReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.download_range(op, request))
    }

    fn stage_write_range<'a>(
        &'a self,
        op: &'a OperationContext,
        request: StageWriteRequest,
    ) -> TransferFuture<'a, StageWriteReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.stage_write_range(op, request))
    }

    fn commit_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CommitStagedRequest,
    ) -> TransferFuture<'a, CommitStagedReply> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.commit_staged_file(op, request))
    }

    fn abort_staged_file<'a>(
        &'a self,
        op: &'a OperationContext,
        request: AbortStagedRequest,
    ) -> TransferFuture<'a, ()> {
        let Some(inner) = &self.instance.file_transfer else {
            missing()
        };
        self.settle(inner.abort_staged_file(op, request))
    }
}
