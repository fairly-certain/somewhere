//! `fs.stat` (batched metadata) and `fs.list` (a bounded directory walk that skips `.git` and
//! `node_modules` unless asked).

use sw_guest_protocol_derive::Wire;

use super::{Method, Problem};

pub const DEFAULT_LIST_DEPTH: u64 = 1;
pub const MAX_LIST_DEPTH: u64 = 16;
pub const DEFAULT_LIST_ENTRIES: u64 = 1000;
pub const MAX_LIST_ENTRIES: u64 = 20_000;
pub const DEFAULT_SKIP: &[&str] = &[".git", "node_modules"];

/// One path's metadata. `kind` is `file`, `directory`, `symlink`, `fifo`, `socket`,
/// `char_device`, `block_device` or `other`; a symbolic link is described, not followed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs metadata")]
pub struct Meta {
    pub path: String,
    pub exists: bool,
    pub kind: Option<String>,
    pub size: Option<u64>,
    #[wire(u32)]
    pub mode: Option<u32>,
    pub mtime_ms: Option<i64>,
    pub sha256: Option<String>,
    pub error: Option<Problem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs.stat", deny_unknown)]
pub struct StatRequest {
    pub root: String,
    pub paths: Vec<String>,
    /// Digest each regular file too.
    pub include_sha256: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs.stat response")]
pub struct StatResponse {
    pub items: Vec<Meta>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs.list", deny_unknown)]
pub struct ListRequest {
    pub root: String,
    /// The directory to list, relative to `root`; empty for the root itself.
    pub path: String,
    pub depth: Option<u64>,
    pub max_entries: Option<u64>,
    /// Defaults to true.
    pub include_hidden: Option<bool>,
    /// Names never descended into or listed; defaults to [`DEFAULT_SKIP`].
    pub skip: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs.list response")]
pub struct ListResponse {
    pub entries: Vec<Meta>,
    pub truncated: bool,
    /// Paths of skipped entries, so a caller knows what it did not see.
    pub skipped: Vec<String>,
    pub error: Option<Problem>,
}

impl Method for StatRequest {
    const NAME: &'static str = "fs.stat";
    type Reply = StatResponse;
}

impl Method for ListRequest {
    const NAME: &'static str = "fs.list";
    type Reply = ListResponse;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn stat_and_list_round_trip() {
        let meta = Meta {
            path: "a".into(),
            exists: true,
            kind: Some("file".into()),
            size: Some(3),
            mode: Some(0o100644),
            mtime_ms: Some(-5),
            sha256: Some("sha256:x".into()),
            error: None,
        };
        round_trip(&StatRequest {
            root: "r".into(),
            paths: vec!["a".into(), ".".into()],
            include_sha256: true,
        });
        round_trip(&StatResponse {
            items: vec![
                meta.clone(),
                Meta {
                    path: "b".into(),
                    error: Some(Problem::new("escape_refused", "..")),
                    ..Meta::default()
                },
            ],
        });
        round_trip(&ListRequest {
            root: "r".into(),
            path: "src".into(),
            depth: Some(3),
            max_entries: Some(10),
            include_hidden: Some(false),
            skip: Some(vec!["target".into()]),
        });
        round_trip(&ListResponse {
            entries: vec![meta],
            truncated: true,
            skipped: vec![".git".into()],
            error: None,
        });
    }
}
