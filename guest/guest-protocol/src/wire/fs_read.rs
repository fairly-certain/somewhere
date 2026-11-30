//! `fs.read`: a batch of line- or byte-range reads, each with the whole file's SHA-256.

use super::{Method, Problem, Wire, each};
use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter, array};

/// Default byte budget for the whole batch.
pub const DEFAULT_TOTAL_BYTES: u64 = 64 << 10;
/// Default byte budget for one item.
pub const DEFAULT_ITEM_BYTES: u64 = 48 << 10;
/// The most either budget may be raised to.
pub const HARD_CAP_BYTES: u64 = 128 << 10;

/// One file to read. Without `byte_offset` it reads lines `start_line..=end_line` (1-based,
/// defaulting to the whole file); with it, bytes from that offset. Whole lines are returned
/// while the budget allows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadItem {
    pub path: String,
    pub start_line: Option<u64>,
    pub end_line: Option<u64>,
    pub byte_offset: Option<u64>,
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadRequest {
    pub root: String,
    pub items: Vec<ReadItem>,
    pub max_total_bytes: Option<u64>,
    /// Prefixes each returned line with its number, right-aligned to six columns, and a tab.
    pub include_line_numbers: bool,
}

/// One item's outcome. `error` codes: `invalid_path`, `escape_refused`, `not_found`,
/// `is_directory`, `not_regular`, `binary_file`, `too_large`, `permission_denied`, `io`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadResult {
    pub path: String,
    pub exists: bool,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub total_lines: Option<u64>,
    pub start_line: Option<u64>,
    pub end_line: Option<u64>,
    pub truncated: bool,
    /// Where to continue with `byte_offset` when `truncated`.
    pub next_byte_offset: Option<u64>,
    pub content: String,
    pub error: Option<Problem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadResponse {
    pub items: Vec<ReadResult>,
    pub total_bytes: u64,
}

impl Method for ReadRequest {
    const NAME: &'static str = "fs.read";
    type Reply = ReadResponse;
}

impl ReadItem {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("path", &self.path)
            .opt_u64("start_line", self.start_line)
            .opt_u64("end_line", self.end_line)
            .opt_u64("byte_offset", self.byte_offset)
            .opt_u64("max_bytes", self.max_bytes)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        if let Value::String(path) = value {
            return Ok(Self {
                path,
                ..Self::default()
            });
        }
        let mut m = Members::new(value, "fs.read item")?;
        let item = Self {
            path: m.string("path")?,
            start_line: m.u64("start_line")?,
            end_line: m.u64("end_line")?,
            byte_offset: m.u64("byte_offset")?,
            max_bytes: m.u64("max_bytes")?,
        };
        m.deny_unknown()?;
        Ok(item)
    }
}

impl Wire for ReadRequest {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .raw("items", &array(&self.items, ReadItem::encode))
            .opt_u64("max_total_bytes", self.max_total_bytes)
            .bool("include_line_numbers", self.include_line_numbers)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.read")?;
        let request = Self {
            root: m.string("root")?,
            items: each(m.array("items")?, ReadItem::decode)?,
            max_total_bytes: m.u64("max_total_bytes")?,
            include_line_numbers: m.flag("include_line_numbers")?,
        };
        m.deny_unknown()?;
        Ok(request)
    }
}

impl ReadResult {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("path", &self.path)
            .bool("exists", self.exists)
            .opt_u64("size", self.size)
            .opt_str("sha256", self.sha256.as_deref())
            .opt_u64("total_lines", self.total_lines)
            .opt_u64("start_line", self.start_line)
            .opt_u64("end_line", self.end_line)
            .bool("truncated", self.truncated)
            .opt_u64("next_byte_offset", self.next_byte_offset)
            .str("content", &self.content);
        Problem::put(&mut o, "error", &self.error);
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.read result")?;
        Ok(Self {
            path: m.string("path")?,
            exists: m.flag("exists")?,
            size: m.u64("size")?,
            sha256: m.str("sha256")?,
            total_lines: m.u64("total_lines")?,
            start_line: m.u64("start_line")?,
            end_line: m.u64("end_line")?,
            truncated: m.flag("truncated")?,
            next_byte_offset: m.u64("next_byte_offset")?,
            content: m.string("content")?,
            error: Problem::take(&mut m, "error")?,
        })
    }
}

impl Wire for ReadResponse {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .raw("items", &array(&self.items, ReadResult::encode))
            .u64("total_bytes", self.total_bytes)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.read response")?;
        Ok(Self {
            items: each(m.array("items")?, ReadResult::decode)?,
            total_bytes: m.u64("total_bytes")?.unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn requests_and_responses_round_trip() {
        round_trip(&ReadRequest {
            root: "src".into(),
            items: vec![
                ReadItem {
                    path: "a.rs".into(),
                    start_line: Some(1),
                    end_line: Some(20),
                    ..ReadItem::default()
                },
                ReadItem {
                    path: "b.rs".into(),
                    byte_offset: Some(10),
                    max_bytes: Some(100),
                    ..ReadItem::default()
                },
            ],
            max_total_bytes: Some(1000),
            include_line_numbers: true,
        });
        round_trip(&ReadResponse {
            items: vec![
                ReadResult {
                    path: "a.rs".into(),
                    exists: true,
                    size: Some(3),
                    sha256: Some("sha256:00".into()),
                    total_lines: Some(1),
                    start_line: Some(1),
                    end_line: Some(1),
                    content: "fn\n".into(),
                    ..ReadResult::default()
                },
                ReadResult {
                    path: "gone".into(),
                    error: Some(Problem::new("not_found", "no such file")),
                    ..ReadResult::default()
                },
            ],
            total_bytes: 3,
        });
    }

    #[test]
    fn items_may_be_bare_paths_and_unknown_fields_fail() {
        let request = ReadRequest::from_json(br#"{"items":["a","b"]}"#).unwrap();
        assert_eq!(request.items[1].path, "b");
        assert!(ReadRequest::from_json(br#"{"items":[{"path":"a","start_lin":1}]}"#).is_err());
        assert!(ReadRequest::from_json(br#"{"itemz":[]}"#).is_err());
    }
}
