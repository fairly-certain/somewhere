//! Typed protocol v2 wire bodies for incremental content-addressed tree sync (`cas.*`).

use sw_guest_protocol_derive::Wire;

use crate::wire::Method;

/// Fixed chunk size for content-addressed tree sync (256 KiB).
pub const CAS_CHUNK_BYTES: usize = 256 * 1024;
/// Maximum raw chunk size accepted by `cas.put` (1 MiB).
pub const MAX_CAS_PUT_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas manifest entry")]
pub struct CasManifestEntry {
    pub path: String,
    #[wire(default)]
    pub size: u64,
    #[wire(u32, default = "0o644")]
    pub mode: u32,
    pub sha256: String,
    pub chunks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.manifest", deny_unknown)]
pub struct CasManifestReq {
    pub root: String,
    #[wire(u32, default = "50_000")]
    pub max_entries: u32,
    #[wire(u32, default = "CAS_CHUNK_BYTES as u32")]
    pub chunk_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.manifest response")]
pub struct CasManifestResp {
    pub entries: Vec<CasManifestEntry>,
    #[wire(default)]
    pub total_bytes: u64,
    pub truncated: bool,
}

impl Method for CasManifestReq {
    const NAME: &'static str = "cas.manifest";
    type Reply = CasManifestResp;
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.missing", deny_unknown)]
pub struct CasMissingReq {
    pub root: String,
    pub digests: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.missing response")]
pub struct CasMissingResp {
    pub missing: Vec<String>,
}

impl Method for CasMissingReq {
    const NAME: &'static str = "cas.missing";
    type Reply = CasMissingResp;
}

/// Metadata header for binary `cas.put` calls (`CALL_BIN`).
///
/// The raw chunk bytes follow this JSON object in the binary envelope.
#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.put", deny_unknown)]
pub struct CasPutBinMeta {
    pub root: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.put response")]
pub struct CasPutResp {
    pub stored: bool,
    #[wire(default)]
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas apply file", deny_unknown)]
pub struct CasApplyFile {
    pub path: String,
    #[wire(default)]
    pub size: u64,
    #[wire(u32, default = "0o644")]
    pub mode: u32,
    pub sha256: String,
    pub chunks: Vec<String>,
    pub base_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas delete entry", deny_unknown)]
pub struct CasDeleteEntry {
    pub path: String,
    pub base_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas conflict")]
pub struct CasConflict {
    pub path: String,
    pub reason: String,
    pub target_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.apply", deny_unknown)]
pub struct CasApplyReq {
    pub root: String,
    pub files: Vec<CasApplyFile>,
    pub deletes: Vec<CasDeleteEntry>,
    /// `"fail"` (default), `"overwrite"`, or `"keep_both"`.
    #[wire(default = "\"fail\".to_owned()")]
    pub conflict_policy: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Wire)]
#[wire(context = "cas.apply response")]
pub struct CasApplyResp {
    pub applied: bool,
    #[wire(u32, default)]
    pub written: u32,
    #[wire(u32, default)]
    pub unchanged: u32,
    #[wire(u32, default)]
    pub deleted: u32,
    pub conflicts: Vec<CasConflict>,
}

impl Method for CasApplyReq {
    const NAME: &'static str = "cas.apply";
    type Reply = CasApplyResp;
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
