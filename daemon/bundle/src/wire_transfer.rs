//! Compact base64-backed wire types for Protocol 2 `transfer.*` RPCs.

use serde::{Deserialize, Serialize};
use sw_compute::{DownloadRangeReply, FileTransferReply, StageWriteRequest};

use crate::wire::Bytes;

/// Maximum raw transfer chunk size safely carried inside one 4 MiB JSON-RPC frame
/// (`frame::MAX_FRAME`) after 4/3 base64 expansion and envelope overhead (2 MiB -> ~2.67 MiB).
pub(crate) const MAX_FRAME_SAFE_TRANSFER_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

/// Wire encoding of [`DownloadRangeReply`] carrying `data` as base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireDownloadRangeReply {
    pub(crate) data: Bytes,
    pub(crate) offset: u64,
    pub(crate) total_size: u64,
    pub(crate) eof: bool,
    pub(crate) chunk_sha256: String,
}

impl From<DownloadRangeReply> for WireDownloadRangeReply {
    fn from(r: DownloadRangeReply) -> Self {
        Self {
            data: Bytes(r.data),
            offset: r.offset,
            total_size: r.total_size,
            eof: r.eof,
            chunk_sha256: r.chunk_sha256,
        }
    }
}

impl From<WireDownloadRangeReply> for DownloadRangeReply {
    fn from(r: WireDownloadRangeReply) -> Self {
        Self {
            data: r.data.0,
            offset: r.offset,
            total_size: r.total_size,
            eof: r.eof,
            chunk_sha256: r.chunk_sha256,
        }
    }
}

/// Wire encoding of [`StageWriteRequest`] carrying `data` as base64.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireStageWriteRequest {
    pub(crate) machine: String,
    pub(crate) stage_id: String,
    pub(crate) path: String,
    pub(crate) offset: u64,
    pub(crate) data: Bytes,
}

impl From<StageWriteRequest> for WireStageWriteRequest {
    fn from(r: StageWriteRequest) -> Self {
        Self {
            machine: r.machine,
            stage_id: r.stage_id,
            path: r.path,
            offset: r.offset,
            data: Bytes(r.data),
        }
    }
}

impl From<WireStageWriteRequest> for StageWriteRequest {
    fn from(r: WireStageWriteRequest) -> Self {
        Self {
            machine: r.machine,
            stage_id: r.stage_id,
            path: r.path,
            offset: r.offset,
            data: r.data.0,
        }
    }
}

pub(crate) fn encode_download_reply(
    reply: FileTransferReply<DownloadRangeReply>,
) -> FileTransferReply<WireDownloadRangeReply> {
    reply.map(WireDownloadRangeReply::from)
}

pub(crate) fn decode_download_reply(
    reply: FileTransferReply<WireDownloadRangeReply>,
) -> FileTransferReply<DownloadRangeReply> {
    reply.map(DownloadRangeReply::from)
}
