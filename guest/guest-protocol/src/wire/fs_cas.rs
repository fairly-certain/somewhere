//! Typed protocol v2 wire bodies for incremental content-addressed tree sync (`cas.*`).

use crate::json::Value;
use crate::jsonw::{self, DecodeError, Members, ObjectWriter};
use crate::wire::{Method, Wire, each, u32_field};

/// Fixed chunk size for content-addressed tree sync (256 KiB).
pub const CAS_CHUNK_BYTES: usize = 256 * 1024;
/// Maximum raw chunk size accepted by `cas.put` (1 MiB).
pub const MAX_CAS_PUT_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasManifestEntry {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub sha256: String,
    pub chunks: Vec<String>,
}

impl CasManifestEntry {
    fn encode_obj(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("path", &self.path)
            .u64("size", self.size)
            .u64("mode", u64::from(self.mode))
            .str("sha256", &self.sha256)
            .strs("chunks", &self.chunks)
            .finish()
    }

    fn decode_obj(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas manifest entry")?;
        Ok(Self {
            path: m.string("path")?,
            size: m.u64("size")?.unwrap_or(0),
            mode: u32_field(&mut m, "mode")?.unwrap_or(0o644),
            sha256: m.string("sha256")?,
            chunks: m.strs("chunks")?.unwrap_or_default(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasManifestReq {
    pub root: String,
    pub max_entries: u32,
    pub chunk_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasManifestResp {
    pub entries: Vec<CasManifestEntry>,
    pub total_bytes: u64,
    pub truncated: bool,
}

impl Wire for CasManifestReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .u64("max_entries", u64::from(self.max_entries))
            .u64("chunk_size", u64::from(self.chunk_size))
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.manifest")?;
        let req = Self {
            root: m.string("root")?,
            max_entries: u32_field(&mut m, "max_entries")?.unwrap_or(50_000),
            chunk_size: u32_field(&mut m, "chunk_size")?.unwrap_or(CAS_CHUNK_BYTES as u32),
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for CasManifestReq {
    const NAME: &'static str = "cas.manifest";
    type Reply = CasManifestResp;
}

impl Wire for CasManifestResp {
    fn encode(&self) -> Vec<u8> {
        let entries = jsonw::array(&self.entries, CasManifestEntry::encode_obj);
        ObjectWriter::new()
            .raw("entries", &entries)
            .u64("total_bytes", self.total_bytes)
            .bool("truncated", self.truncated)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.manifest response")?;
        let entries = each(m.array("entries")?, CasManifestEntry::decode_obj)?;
        Ok(Self {
            entries,
            total_bytes: m.u64("total_bytes")?.unwrap_or(0),
            truncated: m.flag("truncated")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMissingReq {
    pub root: String,
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMissingResp {
    pub missing: Vec<String>,
}

impl Wire for CasMissingReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .strs("digests", &self.digests)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.missing")?;
        let req = Self {
            root: m.string("root")?,
            digests: m.strs("digests")?.unwrap_or_default(),
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for CasMissingReq {
    const NAME: &'static str = "cas.missing";
    type Reply = CasMissingResp;
}

impl Wire for CasMissingResp {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new().strs("missing", &self.missing).finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.missing response")?;
        Ok(Self {
            missing: m.strs("missing")?.unwrap_or_default(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasPutReq {
    pub root: String,
    pub digest: String,
    pub data_b64: String,
}

/// Metadata header for binary `cas.put` calls (`CALL_BIN`).
///
/// The raw chunk bytes follow this JSON object in the binary envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasPutBinMeta {
    pub root: String,
    pub digest: String,
}

impl Wire for CasPutBinMeta {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("digest", &self.digest)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.put")?;
        let req = Self {
            root: m.string("root")?,
            digest: m.string("digest")?,
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasPutResp {
    pub stored: bool,
    pub size: u64,
}

impl Wire for CasPutReq {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .str("digest", &self.digest)
            .str("data_b64", &self.data_b64)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.put")?;
        let req = Self {
            root: m.string("root")?,
            digest: m.string("digest")?,
            data_b64: m.string("data_b64")?,
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for CasPutReq {
    const NAME: &'static str = "cas.put";
    type Reply = CasPutResp;
}

impl Wire for CasPutResp {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .bool("stored", self.stored)
            .u64("size", self.size)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.put response")?;
        Ok(Self {
            stored: m.flag("stored")?,
            size: m.u64("size")?.unwrap_or(0),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasApplyFile {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    pub sha256: String,
    pub chunks: Vec<String>,
    pub base_sha256: Option<String>,
}

impl CasApplyFile {
    fn encode_obj(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("path", &self.path)
            .u64("size", self.size)
            .u64("mode", u64::from(self.mode))
            .str("sha256", &self.sha256)
            .strs("chunks", &self.chunks)
            .opt_str("base_sha256", self.base_sha256.as_deref())
            .finish()
    }

    fn decode_obj(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas apply file")?;
        let item = Self {
            path: m.string("path")?,
            size: m.u64("size")?.unwrap_or(0),
            mode: u32_field(&mut m, "mode")?.unwrap_or(0o644),
            sha256: m.string("sha256")?,
            chunks: m.strs("chunks")?.unwrap_or_default(),
            base_sha256: m.str("base_sha256")?,
        };
        m.deny_unknown()?;
        Ok(item)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasDeleteEntry {
    pub path: String,
    pub base_sha256: String,
}

impl CasDeleteEntry {
    fn encode_obj(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("path", &self.path)
            .str("base_sha256", &self.base_sha256)
            .finish()
    }

    fn decode_obj(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas delete entry")?;
        let item = Self {
            path: m.string("path")?,
            base_sha256: m.string("base_sha256")?,
        };
        m.deny_unknown()?;
        Ok(item)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasConflict {
    pub path: String,
    pub reason: String,
    pub target_sha256: Option<String>,
}

impl CasConflict {
    fn encode_obj(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("path", &self.path)
            .str("reason", &self.reason)
            .opt_str("target_sha256", self.target_sha256.as_deref())
            .finish()
    }

    fn decode_obj(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas conflict")?;
        Ok(Self {
            path: m.string("path")?,
            reason: m.string("reason")?,
            target_sha256: m.str("target_sha256")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasApplyReq {
    pub root: String,
    pub files: Vec<CasApplyFile>,
    pub deletes: Vec<CasDeleteEntry>,
    /// `"fail"` (default), `"overwrite"`, or `"keep_both"`.
    pub conflict_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasApplyResp {
    pub applied: bool,
    pub written: u32,
    pub unchanged: u32,
    pub deleted: u32,
    pub conflicts: Vec<CasConflict>,
}

impl Wire for CasApplyReq {
    fn encode(&self) -> Vec<u8> {
        let files = jsonw::array(&self.files, CasApplyFile::encode_obj);
        let deletes = jsonw::array(&self.deletes, CasDeleteEntry::encode_obj);
        ObjectWriter::new()
            .str("root", &self.root)
            .raw("files", &files)
            .raw("deletes", &deletes)
            .str("conflict_policy", &self.conflict_policy)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.apply")?;
        let files = each(m.array("files")?, CasApplyFile::decode_obj)?;
        let deletes = each(m.array("deletes")?, CasDeleteEntry::decode_obj)?;
        let req = Self {
            root: m.string("root")?,
            files,
            deletes,
            conflict_policy: m
                .str("conflict_policy")?
                .unwrap_or_else(|| "fail".to_owned()),
        };
        m.deny_unknown()?;
        Ok(req)
    }
}

impl Method for CasApplyReq {
    const NAME: &'static str = "cas.apply";
    type Reply = CasApplyResp;
}

impl Wire for CasApplyResp {
    fn encode(&self) -> Vec<u8> {
        let conflicts = jsonw::array(&self.conflicts, CasConflict::encode_obj);
        ObjectWriter::new()
            .bool("applied", self.applied)
            .u64("written", u64::from(self.written))
            .u64("unchanged", u64::from(self.unchanged))
            .u64("deleted", u64::from(self.deleted))
            .raw("conflicts", &conflicts)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "cas.apply response")?;
        let conflicts = each(m.array("conflicts")?, CasConflict::decode_obj)?;
        Ok(Self {
            applied: m.flag("applied")?,
            written: u32_field(&mut m, "written")?.unwrap_or(0),
            unchanged: u32_field(&mut m, "unchanged")?.unwrap_or(0),
            deleted: u32_field(&mut m, "deleted")?.unwrap_or(0),
            conflicts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn round_trips_all_cas_messages() {
        round_trip(&CasManifestReq {
            root: "repo".into(),
            max_entries: 1000,
            chunk_size: CAS_CHUNK_BYTES as u32,
        });
        round_trip(&CasManifestResp {
            entries: vec![CasManifestEntry {
                path: "src/main.rs".into(),
                size: 42,
                mode: 0o644,
                sha256: "a".repeat(64),
                chunks: vec!["b".repeat(64)],
            }],
            total_bytes: 42,
            truncated: false,
        });
        round_trip(&CasMissingReq {
            root: "repo".into(),
            digests: vec!["a".repeat(64)],
        });
        round_trip(&CasMissingResp {
            missing: vec!["a".repeat(64)],
        });
        round_trip(&CasPutReq {
            root: "repo".into(),
            digest: "a".repeat(64),
            data_b64: "YWJj".into(),
        });
        round_trip(&CasPutBinMeta {
            root: "repo".into(),
            digest: "a".repeat(64),
        });
        round_trip(&CasPutResp {
            stored: true,
            size: 3,
        });
        round_trip(&CasApplyReq {
            root: "repo".into(),
            files: vec![CasApplyFile {
                path: "src/main.rs".into(),
                size: 3,
                mode: 0o644,
                sha256: "a".repeat(64),
                chunks: vec!["b".repeat(64)],
                base_sha256: Some("c".repeat(64)),
            }],
            deletes: vec![CasDeleteEntry {
                path: "old.txt".into(),
                base_sha256: "d".repeat(64),
            }],
            conflict_policy: "fail".into(),
        });
        round_trip(&CasApplyResp {
            applied: false,
            written: 0,
            unchanged: 1,
            deleted: 0,
            conflicts: vec![CasConflict {
                path: "src/main.rs".into(),
                reason: "target_modified".into(),
                target_sha256: Some("e".repeat(64)),
            }],
        });
    }
}
