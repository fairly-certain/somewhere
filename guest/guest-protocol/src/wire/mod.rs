//! Typed protocol v2 request and response bodies with their JSON codecs. Each request type
//! names its method and reply through [`Method`], so a client calls
//! `client.invoke(&ReadRequest { .. })` and gets a [`ReadResponse`] back.
//!
//! Paths are relative to a request's `root`: a home-relative or absolute directory the guest
//! confines every path to (no `..`, no leading `/`, symbolic links resolved only inside it).

pub mod exec_warm;
pub mod fs_cas;
pub mod fs_meta;
pub mod fs_patch;
pub mod fs_read;
pub mod fs_search;
pub mod fs_transfer;

pub use exec_warm::{ExecRequest, ExecResponse, Step, StepResult};
pub use fs_cas::{
    CAS_CHUNK_BYTES, CasApplyFile, CasApplyReq, CasApplyResp, CasConflict, CasDeleteEntry,
    CasManifestEntry, CasManifestReq, CasManifestResp, CasMissingReq, CasMissingResp,
    CasPutBinMeta, CasPutReq, CasPutResp, MAX_CAS_PUT_BYTES,
};
pub use fs_meta::{ListRequest, ListResponse, Meta, StatRequest, StatResponse};
pub use fs_patch::{
    AfterDigest, BeforeSnapshot, ContextLine, Edit, EditOp, PatchError, PatchRequest, PatchResponse,
};
pub use fs_read::{ReadItem, ReadRequest, ReadResponse, ReadResult};
pub use fs_search::{SearchMatch, SearchRequest, SearchResponse};
pub use fs_transfer::{
    MAX_GUEST_TRANSFER_CHUNK, TransferAbortReq, TransferAbortResp, TransferCommitReq,
    TransferCommitResp, TransferReadBinMeta, TransferReadBytes, TransferReadReq, TransferReadResp,
    TransferStageWriteBinMeta, TransferStageWriteReq, TransferStageWriteResp, TransferStatReq,
    TransferStatResp,
};

use crate::json::Value;
use crate::jsonw::{self, DecodeError, Members, ObjectWriter};

/// A v2 body with a JSON codec.
pub trait Wire: Sized {
    fn encode(&self) -> Vec<u8>;
    fn decode(value: Value) -> Result<Self, DecodeError>;

    fn from_json(data: &[u8]) -> Result<Self, DecodeError> {
        Self::decode(jsonw::parse(data)?)
    }
}

/// A request body: its method name and the body the guest replies with.
pub trait Method: Wire {
    const NAME: &'static str;
    type Reply: Wire;
}

/// A per-item problem that leaves the rest of a batch intact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub code: String,
    pub message: String,
}

impl Problem {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("code", &self.code)
            .str("message", &self.message)
            .finish()
    }

    pub(crate) fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut members = Members::new(value, "error")?;
        Ok(Self {
            code: members.string("code")?,
            message: members.string("message")?,
        })
    }

    pub(crate) fn take(members: &mut Members, name: &str) -> Result<Option<Self>, DecodeError> {
        members.take(name).map(Self::decode).transpose()
    }

    pub(crate) fn put(object: &mut ObjectWriter, name: &str, problem: &Option<Self>) {
        if let Some(problem) = problem {
            object.raw(name, &problem.encode());
        }
    }
}

/// Decodes each element of `items` with `decode`.
pub(crate) fn each<T>(
    items: Vec<Value>,
    decode: impl Fn(Value) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    items.into_iter().map(decode).collect()
}

/// Reads `name` as a `u64` that must fit in a `u32`.
pub(crate) fn u32_field(members: &mut Members, name: &str) -> Result<Option<u32>, DecodeError> {
    members
        .u64(name)?
        .map(|value| u32::try_from(value).map_err(|_| DecodeError(format!("{name} is too large"))))
        .transpose()
}

#[cfg(test)]
pub(crate) fn round_trip<T: Wire + PartialEq + std::fmt::Debug>(value: &T) {
    let encoded = value.encode();
    let decoded = T::from_json(&encoded)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&encoded)));
    assert_eq!(&decoded, value);
}
