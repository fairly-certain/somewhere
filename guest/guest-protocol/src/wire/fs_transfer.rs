//! Typed protocol v2 wire bodies for binary file transfer (`transfer.*`).

use sw_guest_protocol_derive::Wire;

use crate::wire::Method;

/// Maximum raw chunk size accepted by guest `transfer.read` and `transfer.stage_write` (2 MiB).
pub const MAX_GUEST_TRANSFER_CHUNK: usize = 2 << 20;

const _: () = assert!(MAX_GUEST_TRANSFER_CHUNK >= crate::wire::fs_cas::MAX_CAS_PUT_BYTES);

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.stat", deny_unknown)]
pub struct TransferStatReq {
    pub root: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.stat response")]
pub struct TransferStatResp {
    pub exists: bool,
    #[wire(default)]
    pub size: u64,
    pub kind: Option<String>,
    pub sha256: Option<String>,
    #[wire(u32)]
    pub mode: Option<u32>,
}

impl Method for TransferStatReq {
    const NAME: &'static str = "transfer.stat";
    type Reply = TransferStatResp;
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.read", deny_unknown)]
pub struct TransferReadReq {
    pub root: String,
    pub path: String,
    #[wire(default)]
    pub offset: u64,
    #[wire(default)]
    pub length: u64,
}

/// Metadata header for binary `transfer.read` replies (`RESULT_BIN`).
///
/// The raw file slice bytes follow this JSON object in the binary envelope.
#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.read binary response", deny_unknown)]
pub struct TransferReadBinMeta {
    #[wire(default)]
    pub offset: u64,
    #[wire(default)]
    pub total_size: u64,
    pub eof: bool,
    pub chunk_sha256: String,
}

/// Decoded `transfer.read` reply carrying raw bytes from `RESULT_BIN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReadBytes {
    pub data: Vec<u8>,
    pub offset: u64,
    pub total_size: u64,
    pub eof: bool,
    pub chunk_sha256: String,
}

/// Metadata header for binary `transfer.stage_write` calls (`CALL_BIN`).
///
/// The raw chunk bytes follow this JSON object in the binary envelope.
#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.stage_write", deny_unknown)]
pub struct TransferStageWriteBinMeta {
    pub root: String,
    pub path: String,
    pub stage_id: String,
    #[wire(default)]
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.stage_write response")]
pub struct TransferStageWriteResp {
    #[wire(default)]
    pub bytes_written: u64,
    pub chunk_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.commit", deny_unknown)]
pub struct TransferCommitReq {
    pub root: String,
    pub path: String,
    pub stage_id: String,
    #[wire(default)]
    pub expected_size: u64,
    pub expected_sha256: String,
    #[wire(u32, default = "0o644")]
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.commit response")]
pub struct TransferCommitResp {
    #[wire(default)]
    pub size: u64,
    pub sha256: String,
    #[wire(u32, default = "0o644")]
    pub mode: u32,
}

impl Method for TransferCommitReq {
    const NAME: &'static str = "transfer.commit";
    type Reply = TransferCommitResp;
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.abort", deny_unknown)]
pub struct TransferAbortReq {
    pub root: String,
    pub path: String,
    pub stage_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "transfer.abort response")]
pub struct TransferAbortResp {
    pub removed: bool,
}

impl Method for TransferAbortReq {
    const NAME: &'static str = "transfer.abort";
    type Reply = TransferAbortResp;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn round_trips_all_transfer_messages() {
        use crate::wire::Wire as _;

        round_trip(&TransferStatReq {
            root: "repo".into(),
            path: "dist/app.bin".into(),
        });
        let stat = TransferStatResp {
            exists: true,
            size: 4096,
            kind: Some("regular".into()),
            sha256: Some("a".repeat(64)),
            mode: Some(0o640),
        };
        round_trip(&stat);
        assert_eq!(
            String::from_utf8(stat.encode()).unwrap(),
            format!(
                r#"{{"exists":true,"size":4096,"kind":"regular","sha256":"{}","mode":416}}"#,
                "a".repeat(64)
            )
        );
        round_trip(&TransferReadReq {
            root: "".into(),
            path: "a.bin".into(),
            offset: 512,
            length: 1024,
        });
        round_trip(&TransferReadBinMeta {
            offset: 512,
            total_size: 4096,
            eof: false,
            chunk_sha256: "b".repeat(64),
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
