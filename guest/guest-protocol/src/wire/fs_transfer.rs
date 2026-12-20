//! Typed protocol v2 wire bodies for binary file transfer (`transfer.*`).

use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter};
use crate::wire::{Method, Wire, u32_field};

/// Maximum raw chunk size accepted by guest `transfer.read` and `transfer.stage_write` (2 MiB).
pub const MAX_GUEST_TRANSFER_CHUNK: usize = 2 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStatReq {
    pub root: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStatResp {
    pub exists: bool,
    pub kind: Option<String>,
    pub size: u64,
    pub sha256: Option<String>,
    pub mode: Option<u32>,
}

impl Wire for TransferStatReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("path", &self.path)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.stat")?;
        let req = Self {
            root: m.string("root")?,
            path: m.string("path")?,
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for TransferStatReq {
    const NAME: &'static str = "transfer.stat";
    type Reply = TransferStatResp;
}

impl Wire for TransferStatResp {
    fn encode(&self) -> Vec<u8> {
        let mut w = ObjectWriter::new();
        w.bool("exists", self.exists)
            .u64("size", self.size)
            .opt_str("kind", self.kind.as_deref())
            .opt_str("sha256", self.sha256.as_deref())
            .opt_u64("mode", self.mode.map(u64::from));
        w.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.stat response")?;
        Ok(Self {
            exists: m.flag("exists")?,
            kind: m.str("kind")?,
            size: m.u64("size")?.unwrap_or(0),
            sha256: m.str("sha256")?,
            mode: u32_field(&mut m, "mode")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReadReq {
    pub root: String,
    pub path: String,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReadResp {
    pub data_b64: String,
    pub offset: u64,
    pub total_size: u64,
    pub eof: bool,
    pub chunk_sha256: String,
}

impl Wire for TransferReadReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("path", &self.path)
            .u64("offset", self.offset)
            .u64("length", self.length)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.read")?;
        let req = Self {
            root: m.string("root")?,
            path: m.string("path")?,
            offset: m.u64("offset")?.unwrap_or(0),
            length: m.u64("length")?.unwrap_or(0),
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for TransferReadReq {
    const NAME: &'static str = "transfer.read";
    type Reply = TransferReadResp;
}

impl Wire for TransferReadResp {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("data_b64", &self.data_b64)
            .u64("offset", self.offset)
            .u64("total_size", self.total_size)
            .bool("eof", self.eof)
            .str("chunk_sha256", &self.chunk_sha256)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.read response")?;
        Ok(Self {
            data_b64: m.string("data_b64")?,
            offset: m.u64("offset")?.unwrap_or(0),
            total_size: m.u64("total_size")?.unwrap_or(0),
            eof: m.flag("eof")?,
            chunk_sha256: m.string("chunk_sha256")?,
        })
    }
}

/// Metadata header for binary `transfer.read` replies (`RESULT_BIN`).
///
/// The raw file slice bytes follow this JSON object in the binary envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReadBinMeta {
    pub offset: u64,
    pub total_size: u64,
    pub eof: bool,
    pub chunk_sha256: String,
}

impl Wire for TransferReadBinMeta {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .u64("offset", self.offset)
            .u64("total_size", self.total_size)
            .bool("eof", self.eof)
            .str("chunk_sha256", &self.chunk_sha256)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.read binary response")?;
        let meta = Self {
            offset: m.u64("offset")?.unwrap_or(0),
            total_size: m.u64("total_size")?.unwrap_or(0),
            eof: m.flag("eof")?,
            chunk_sha256: m.string("chunk_sha256")?,
        };
        m.deny_unknown()?;
        Ok(meta)
    }
}

/// Decoded `transfer.read` reply carrying raw bytes (from either `RESULT_BIN` or JSON fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReadBytes {
    pub data: Vec<u8>,
    pub offset: u64,
    pub total_size: u64,
    pub eof: bool,
    pub chunk_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStageWriteReq {
    pub root: String,
    pub path: String,
    pub stage_id: String,
    pub offset: u64,
    pub data_b64: String,
}

/// Metadata header for binary `transfer.stage_write` calls (`CALL_BIN`).
///
/// The raw chunk bytes follow this JSON object in the binary envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStageWriteBinMeta {
    pub root: String,
    pub path: String,
    pub stage_id: String,
    pub offset: u64,
}

impl Wire for TransferStageWriteBinMeta {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("path", &self.path)
            .str("stage_id", &self.stage_id)
            .u64("offset", self.offset)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.stage_write")?;
        let req = Self {
            root: m.string("root")?,
            path: m.string("path")?,
            stage_id: m.string("stage_id")?,
            offset: m.u64("offset")?.unwrap_or(0),
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferStageWriteResp {
    pub bytes_written: u64,
    pub chunk_sha256: String,
}

impl Wire for TransferStageWriteReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("path", &self.path)
            .str("stage_id", &self.stage_id)
            .u64("offset", self.offset)
            .str("data_b64", &self.data_b64)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.stage_write")?;
        let req = Self {
            root: m.string("root")?,
            path: m.string("path")?,
            stage_id: m.string("stage_id")?,
            offset: m.u64("offset")?.unwrap_or(0),
            data_b64: m.string("data_b64")?,
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for TransferStageWriteReq {
    const NAME: &'static str = "transfer.stage_write";
    type Reply = TransferStageWriteResp;
}

impl Wire for TransferStageWriteResp {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .u64("bytes_written", self.bytes_written)
            .str("chunk_sha256", &self.chunk_sha256)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.stage_write response")?;
        Ok(Self {
            bytes_written: m.u64("bytes_written")?.unwrap_or(0),
            chunk_sha256: m.string("chunk_sha256")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCommitReq {
    pub root: String,
    pub path: String,
    pub stage_id: String,
    pub expected_size: u64,
    pub expected_sha256: String,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCommitResp {
    pub size: u64,
    pub sha256: String,
    pub mode: u32,
}

impl Wire for TransferCommitReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("path", &self.path)
            .str("stage_id", &self.stage_id)
            .u64("expected_size", self.expected_size)
            .str("expected_sha256", &self.expected_sha256)
            .u64("mode", u64::from(self.mode))
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.commit")?;
        let req = Self {
            root: m.string("root")?,
            path: m.string("path")?,
            stage_id: m.string("stage_id")?,
            expected_size: m.u64("expected_size")?.unwrap_or(0),
            expected_sha256: m.string("expected_sha256")?,
            mode: u32_field(&mut m, "mode")?.unwrap_or(0o644),
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for TransferCommitReq {
    const NAME: &'static str = "transfer.commit";
    type Reply = TransferCommitResp;
}

impl Wire for TransferCommitResp {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .u64("size", self.size)
            .str("sha256", &self.sha256)
            .u64("mode", u64::from(self.mode))
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.commit response")?;
        Ok(Self {
            size: m.u64("size")?.unwrap_or(0),
            sha256: m.string("sha256")?,
            mode: u32_field(&mut m, "mode")?.unwrap_or(0o644),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferAbortReq {
    pub root: String,
    pub path: String,
    pub stage_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferAbortResp {
    pub removed: bool,
}

impl Wire for TransferAbortReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("path", &self.path)
            .str("stage_id", &self.stage_id)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.abort")?;
        let req = Self {
            root: m.string("root")?,
            path: m.string("path")?,
            stage_id: m.string("stage_id")?,
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for TransferAbortReq {
    const NAME: &'static str = "transfer.abort";
    type Reply = TransferAbortResp;
}

impl Wire for TransferAbortResp {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new().bool("removed", self.removed).finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "transfer.abort response")?;
        Ok(Self {
            removed: m.flag("removed")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn round_trips_all_transfer_messages() {
        round_trip(&TransferStatReq {
            root: "repo".into(),
            path: "dist/app.bin".into(),
        });
        round_trip(&TransferStatResp {
            exists: true,
            kind: Some("regular".into()),
            size: 4096,
            sha256: Some("a".repeat(64)),
            mode: Some(0o640),
        });
        round_trip(&TransferReadReq {
            root: "".into(),
            path: "a.bin".into(),
            offset: 512,
            length: 1024,
        });
        round_trip(&TransferReadResp {
            data_b64: "YWJj".into(),
            offset: 512,
            total_size: 4096,
            eof: false,
            chunk_sha256: "b".repeat(64),
        });
        round_trip(&TransferReadBinMeta {
            offset: 512,
            total_size: 4096,
            eof: false,
            chunk_sha256: "b".repeat(64),
        });
        round_trip(&TransferStageWriteReq {
            root: "repo".into(),
            path: "a.bin".into(),
            stage_id: "st-1".into(),
            offset: 0,
            data_b64: "YWJj".into(),
        });
        round_trip(&TransferStageWriteBinMeta {
            root: "repo".into(),
            path: "a.bin".into(),
            stage_id: "st-1".into(),
            offset: 0,
        });
        round_trip(&TransferStageWriteResp {
            bytes_written: 3,
            chunk_sha256: "c".repeat(64),
        });
        round_trip(&TransferCommitReq {
            root: "repo".into(),
            path: "a.bin".into(),
            stage_id: "st-1".into(),
            expected_size: 3,
            expected_sha256: "c".repeat(64),
            mode: 0o600,
        });
        round_trip(&TransferCommitResp {
            size: 3,
            sha256: "c".repeat(64),
            mode: 0o600,
        });
        round_trip(&TransferAbortReq {
            root: "repo".into(),
            path: "a.bin".into(),
            stage_id: "st-1".into(),
        });
        round_trip(&TransferAbortResp { removed: true });
    }
}
