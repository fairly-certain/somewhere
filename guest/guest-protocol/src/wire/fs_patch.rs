//! `fs.patch`: a batch of structured edits applied all or not at all. The guest validates
//! every edit in memory first and writes nothing if any fails; then it writes each changed
//! file to a sibling temporary file and renames it into place, keeping its mode.

use super::{Method, Wire, each, u32_field};
use crate::b64;
use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter, array};

/// Default limit on the pre-edit bytes returned in `before_snapshots`.
pub const DEFAULT_BEFORE_BYTES_LIMIT: u64 = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditOp {
    /// Replace `target` with `replacement`. Exactly `expected_matches` occurrences (default 1)
    /// must exist, unless `replace_all` is set without `expected_matches`.
    ReplaceExact {
        target: String,
        replacement: String,
        expected_matches: Option<u64>,
        replace_all: bool,
    },
    /// Replace lines `start_line..=end_line` (1-based). `end_line = start_line - 1` inserts
    /// before `start_line`; `start_line = total_lines + 1` appends.
    ReplaceRange {
        start_line: u64,
        end_line: u64,
        replacement: String,
    },
    /// Write the whole file. Bytes that are not UTF-8 travel as `content_base64`.
    WriteFile {
        content: Vec<u8>,
        create_parents: bool,
        overwrite: bool,
    },
    DeleteFile,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub path: String,
    /// The file's digest when the caller read it; a different current digest refuses the batch.
    pub expected_sha256: Option<String>,
    pub op: EditOp,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchRequest {
    pub root: String,
    pub edits: Vec<Edit>,
    pub return_before_bytes_limit: Option<u64>,
    /// Sync each written file before its rename.
    pub fsync: bool,
}

/// A touched file as it was before the batch, for revert. `content` is `None` when the file did
/// not exist or the snapshot limit was reached (`omitted`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BeforeSnapshot {
    pub path: String,
    pub existed: bool,
    pub sha256: Option<String>,
    pub mode: Option<u32>,
    pub content: Option<Vec<u8>>,
    pub omitted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AfterDigest {
    pub path: String,
    pub exists: bool,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextLine {
    pub line: u64,
    pub text: String,
}

/// Why a batch was refused. Codes: `invalid_path`, `escape_refused`, `not_found`,
/// `not_regular`, `stale_digest`, `target_not_found`, `ambiguous_match`, `range_out_of_bounds`,
/// `exists`, `parent_not_found`, `binary_file`, `concurrent_modification`, `conflicting_paths`,
/// `too_large`, `reply_too_large`, `cancelled`, `io`. `count` and `lines` give the matches
/// found; `context` the nearest lines to a missed target. `rollback_errors` names each file or
/// directory a failed commit could not put back as it was: non-empty means the batch is
/// partly applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchError {
    pub code: String,
    pub message: String,
    pub edit_index: Option<u64>,
    pub path: Option<String>,
    pub count: Option<u64>,
    pub lines: Vec<u64>,
    pub context: Vec<ContextLine>,
    pub rollback_errors: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatchResponse {
    pub applied: bool,
    pub touched: Vec<String>,
    pub before_snapshots: Vec<BeforeSnapshot>,
    pub after_digests: Vec<AfterDigest>,
    pub error: Option<PatchError>,
}

impl Method for PatchRequest {
    const NAME: &'static str = "fs.patch";
    type Reply = PatchResponse;
}

fn put_bytes(o: &mut ObjectWriter, text: &str, base64: &str, bytes: &[u8]) {
    match std::str::from_utf8(bytes) {
        Ok(utf8) => o.str(text, utf8),
        Err(_) => o.str(base64, &b64::encode(bytes)),
    };
}

fn take_bytes(m: &mut Members, text: &str, base64: &str) -> Result<Option<Vec<u8>>, DecodeError> {
    match (m.str(text)?, m.str(base64)?) {
        (Some(_), Some(_)) => Err(DecodeError(format!("give {text} or {base64}, not both"))),
        (Some(utf8), None) => Ok(Some(utf8.into_bytes())),
        (None, Some(coded)) => b64::decode(&coded)
            .map(Some)
            .ok_or_else(|| DecodeError(format!("{base64} is not standard base64"))),
        (None, None) => Ok(None),
    }
}

impl Edit {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("path", &self.path)
            .opt_str("expected_sha256", self.expected_sha256.as_deref());
        match &self.op {
            EditOp::ReplaceExact {
                target,
                replacement,
                expected_matches,
                replace_all,
            } => {
                o.str("op", "replace_exact")
                    .str("target", target)
                    .str("replacement", replacement)
                    .opt_u64("expected_matches", *expected_matches)
                    .bool("replace_all", *replace_all);
            }
            EditOp::ReplaceRange {
                start_line,
                end_line,
                replacement,
            } => {
                o.str("op", "replace_range")
                    .u64("start_line", *start_line)
                    .u64("end_line", *end_line)
                    .str("replacement", replacement);
            }
            EditOp::WriteFile {
                content,
                create_parents,
                overwrite,
            } => {
                o.str("op", "write_file");
                put_bytes(&mut o, "content", "content_base64", content);
                o.bool("create_parents", *create_parents)
                    .bool("overwrite", *overwrite);
            }
            EditOp::DeleteFile => {
                o.str("op", "delete_file");
            }
        }
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.patch edit")?;
        let path = m.string("path")?;
        let expected_sha256 = m.str("expected_sha256")?;
        let required = |m: &mut Members, name: &str| {
            m.u64(name)?
                .ok_or_else(|| DecodeError(format!("fs.patch edit.{name} is required")))
        };
        let op = match m.string("op")?.as_str() {
            "replace_exact" => EditOp::ReplaceExact {
                target: m.string("target")?,
                replacement: m.string("replacement")?,
                expected_matches: m.u64("expected_matches")?,
                replace_all: m.flag("replace_all")?,
            },
            "replace_range" => EditOp::ReplaceRange {
                start_line: required(&mut m, "start_line")?,
                end_line: required(&mut m, "end_line")?,
                replacement: m.string("replacement")?,
            },
            "write_file" => EditOp::WriteFile {
                content: take_bytes(&mut m, "content", "content_base64")?.unwrap_or_default(),
                create_parents: m.flag("create_parents")?,
                overwrite: m.bool("overwrite")?.unwrap_or(true),
            },
            "delete_file" => EditOp::DeleteFile,
            other => {
                return Err(DecodeError(format!(
                    "fs.patch edit.op {other:?} is unknown"
                )));
            }
        };
        m.deny_unknown()?;
        Ok(Self {
            path,
            expected_sha256,
            op,
        })
    }
}

impl Wire for PatchRequest {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("root", &self.root)
            .raw("edits", &array(&self.edits, Edit::encode))
            .opt_u64("return_before_bytes_limit", self.return_before_bytes_limit)
            .bool("fsync", self.fsync)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.patch")?;
        let request = Self {
            root: m.string("root")?,
            edits: each(m.array("edits")?, Edit::decode)?,
            return_before_bytes_limit: m.u64("return_before_bytes_limit")?,
            fsync: m.flag("fsync")?,
        };
        m.deny_unknown()?;
        Ok(request)
    }
}

impl BeforeSnapshot {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("path", &self.path)
            .bool("existed", self.existed)
            .opt_str("sha256", self.sha256.as_deref())
            .opt_u64("mode", self.mode.map(u64::from));
        if let Some(content) = &self.content {
            o.str("content_base64", &b64::encode(content));
        }
        o.bool("omitted", self.omitted).finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "before snapshot")?;
        Ok(Self {
            path: m.string("path")?,
            existed: m.flag("existed")?,
            sha256: m.str("sha256")?,
            mode: u32_field(&mut m, "mode")?,
            content: take_bytes(&mut m, "content", "content_base64")?,
            omitted: m.flag("omitted")?,
        })
    }
}

impl AfterDigest {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .str("path", &self.path)
            .bool("exists", self.exists)
            .opt_str("sha256", self.sha256.as_deref())
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "after digest")?;
        Ok(Self {
            path: m.string("path")?,
            exists: m.flag("exists")?,
            sha256: m.str("sha256")?,
        })
    }
}

impl ContextLine {
    fn encode(&self) -> Vec<u8> {
        ObjectWriter::new()
            .u64("line", self.line)
            .str("text", &self.text)
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "context line")?;
        Ok(Self {
            line: m.u64("line")?.unwrap_or(0),
            text: m.string("text")?,
        })
    }
}

impl PatchError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            ..Self::default()
        }
    }

    fn encode(&self) -> Vec<u8> {
        let lines: Vec<String> = self.lines.iter().map(u64::to_string).collect();
        let mut o = ObjectWriter::new();
        o.str("code", &self.code)
            .str("message", &self.message)
            .opt_u64("edit_index", self.edit_index)
            .opt_str("path", self.path.as_deref())
            .opt_u64("count", self.count)
            .raw("lines", format!("[{}]", lines.join(",")).as_bytes())
            .raw("context", &array(&self.context, ContextLine::encode));
        if !self.rollback_errors.is_empty() {
            o.strs("rollback_errors", &self.rollback_errors);
        }
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.patch error")?;
        let lines = m
            .array("lines")?
            .into_iter()
            .map(|line| match line {
                Value::Number(text) => text.parse().map_err(|_| DecodeError("bad line".into())),
                _ => Err(DecodeError("fs.patch error.lines must be integers".into())),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            code: m.string("code")?,
            message: m.string("message")?,
            edit_index: m.u64("edit_index")?,
            path: m.str("path")?,
            count: m.u64("count")?,
            lines,
            context: each(m.array("context")?, ContextLine::decode)?,
            rollback_errors: m.strs("rollback_errors")?.unwrap_or_default(),
        })
    }
}

impl Wire for PatchResponse {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.bool("applied", self.applied)
            .strs("touched", &self.touched)
            .raw(
                "before_snapshots",
                &array(&self.before_snapshots, BeforeSnapshot::encode),
            )
            .raw(
                "after_digests",
                &array(&self.after_digests, AfterDigest::encode),
            );
        if let Some(error) = &self.error {
            o.raw("error", &error.encode());
        }
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.patch response")?;
        Ok(Self {
            applied: m.flag("applied")?,
            touched: m.strs("touched")?.unwrap_or_default(),
            before_snapshots: each(m.array("before_snapshots")?, BeforeSnapshot::decode)?,
            after_digests: each(m.array("after_digests")?, AfterDigest::decode)?,
            error: m.take("error").map(PatchError::decode).transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn every_op_round_trips() {
        let edit = |op| Edit {
            path: "a".into(),
            expected_sha256: Some("sha256:ab".into()),
            op,
        };
        round_trip(&PatchRequest {
            root: "r".into(),
            edits: vec![
                edit(EditOp::ReplaceExact {
                    target: "x".into(),
                    replacement: "y".into(),
                    expected_matches: Some(2),
                    replace_all: false,
                }),
                edit(EditOp::ReplaceRange {
                    start_line: 3,
                    end_line: 2,
                    replacement: "z\n".into(),
                }),
                edit(EditOp::WriteFile {
                    content: vec![0, 159, 146, 150],
                    create_parents: true,
                    overwrite: false,
                }),
                edit(EditOp::WriteFile {
                    content: b"text".to_vec(),
                    create_parents: false,
                    overwrite: true,
                }),
                edit(EditOp::DeleteFile),
            ],
            return_before_bytes_limit: Some(10),
            fsync: true,
        });
    }

    #[test]
    fn responses_round_trip_with_binary_snapshots_and_errors() {
        round_trip(&PatchResponse {
            applied: true,
            touched: vec!["a".into()],
            before_snapshots: vec![BeforeSnapshot {
                path: "a".into(),
                existed: true,
                sha256: Some("sha256:1".into()),
                mode: Some(0o100644),
                content: Some(vec![0xff, 0, 1]),
                omitted: false,
            }],
            after_digests: vec![AfterDigest {
                path: "a".into(),
                exists: true,
                sha256: Some("sha256:2".into()),
            }],
            error: None,
        });
        round_trip(&PatchResponse {
            error: Some(PatchError {
                code: "ambiguous_match".into(),
                message: "2 matches".into(),
                edit_index: Some(0),
                path: Some("a".into()),
                count: Some(2),
                lines: vec![3, 9],
                context: vec![ContextLine {
                    line: 3,
                    text: "x".into(),
                }],
                rollback_errors: vec!["a: still the batch's".into()],
            }),
            ..PatchResponse::default()
        });
    }

    #[test]
    fn write_file_defaults_to_overwrite_and_refuses_both_contents() {
        let request =
            PatchRequest::from_json(br#"{"edits":[{"path":"a","op":"write_file","content":"x"}]}"#)
                .unwrap();
        assert!(matches!(
            request.edits[0].op,
            EditOp::WriteFile {
                overwrite: true,
                ..
            }
        ));
        assert!(PatchRequest::from_json(
            br#"{"edits":[{"path":"a","op":"write_file","content":"x","content_base64":"eA=="}]}"#
        )
        .is_err());
        assert!(PatchRequest::from_json(br#"{"edits":[{"path":"a","op":"rename"}]}"#).is_err());
        assert!(
            PatchRequest::from_json(br#"{"edits":[{"path":"a","op":"replace_range"}]}"#).is_err()
        );
    }
}
