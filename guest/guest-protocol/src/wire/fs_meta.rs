//! `fs.stat` (batched metadata) and `fs.list` (a bounded directory walk that skips `.git` and
//! `node_modules` unless asked).

use super::{Method, Problem, Wire, each, u32_field};
use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter, array};

pub const DEFAULT_LIST_DEPTH: u64 = 1;
pub const MAX_LIST_DEPTH: u64 = 16;
pub const DEFAULT_LIST_ENTRIES: u64 = 1000;
pub const MAX_LIST_ENTRIES: u64 = 20_000;
pub const DEFAULT_SKIP: &[&str] = &[".git", "node_modules"];

/// One path's metadata. `kind` is `file`, `directory`, `symlink`, `fifo`, `socket`,
/// `char_device`, `block_device` or `other`; a symbolic link is described, not followed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub path: String,
    pub exists: bool,
    pub kind: Option<String>,
    pub size: Option<u64>,
    pub mode: Option<u32>,
    pub mtime_ms: Option<i64>,
    pub sha256: Option<String>,
    pub error: Option<Problem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatRequest {
    pub root: String,
    pub paths: Vec<String>,
    /// Digest each regular file too.
    pub include_sha256: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatResponse {
    pub items: Vec<Meta>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

impl Meta {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("path", &self.path)
            .bool("exists", self.exists)
            .opt_str("kind", self.kind.as_deref())
            .opt_u64("size", self.size)
            .opt_u64("mode", self.mode.map(u64::from));
        if let Some(mtime) = self.mtime_ms {
            o.i64("mtime_ms", mtime);
        }
        o.opt_str("sha256", self.sha256.as_deref());
        Problem::put(&mut o, "error", &self.error);
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs metadata")?;
        Ok(Self {
            path: m.string("path")?,
            exists: m.flag("exists")?,
            kind: m.str("kind")?,
            size: m.u64("size")?,
            mode: u32_field(&mut m, "mode")?,
            mtime_ms: m.i64("mtime_ms")?,
            sha256: m.str("sha256")?,
            error: Problem::take(&mut m, "error")?,
        })
    }
}

impl Wire for StatRequest {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .strs("paths", &self.paths)
            .bool("include_sha256", self.include_sha256)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.stat")?;
        let request = Self {
            root: m.string("root")?,
            paths: m.strs("paths")?.unwrap_or_default(),
            include_sha256: m.flag("include_sha256")?,
        };
        m.deny_unknown()?;
        Ok(request)
    }
}

impl Wire for StatResponse {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .raw("items", &array(&self.items, Meta::encode))
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.stat response")?;
        Ok(Self {
            items: each(m.array("items")?, Meta::decode)?,
        })
    }
}

impl Wire for ListRequest {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("root", &self.root)
            .str("path", &self.path)
            .opt_u64("depth", self.depth)
            .opt_u64("max_entries", self.max_entries);
        if let Some(hidden) = self.include_hidden {
            o.bool("include_hidden", hidden);
        }
        if let Some(skip) = &self.skip {
            o.strs("skip", skip);
        }
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.list")?;
        let request = Self {
            root: m.string("root")?,
            path: m.string("path")?,
            depth: m.u64("depth")?,
            max_entries: m.u64("max_entries")?,
            include_hidden: m.bool("include_hidden")?,
            skip: m.strs("skip")?,
        };
        m.deny_unknown()?;
        Ok(request)
    }
}

impl Wire for ListResponse {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.raw("entries", &array(&self.entries, Meta::encode))
            .bool("truncated", self.truncated)
            .strs("skipped", &self.skipped);
        Problem::put(&mut o, "error", &self.error);
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.list response")?;
        Ok(Self {
            entries: each(m.array("entries")?, Meta::decode)?,
            truncated: m.flag("truncated")?,
            skipped: m.strs("skipped")?.unwrap_or_default(),
            error: Problem::take(&mut m, "error")?,
        })
    }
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
