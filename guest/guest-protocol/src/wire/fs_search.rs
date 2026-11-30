//! `fs.search`: code search under a root, by the guest's `rg --json` or, where `rg` is
//! absent, a built-in literal substring search.

use super::{Method, Problem, Wire, each};
use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter, array};

pub const DEFAULT_MAX_MATCHES: u64 = 200;
pub const MAX_MATCHES_CAP: u64 = 5000;
pub const MAX_CONTEXT_LINES: u64 = 10;
pub const DEFAULT_MAX_BYTES: u64 = 64 << 10;
pub const MAX_BYTES_CAP: u64 = 1 << 20;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchRequest {
    pub root: String,
    pub pattern: String,
    /// Match `pattern` as a literal string rather than a regular expression.
    pub literal: bool,
    /// Defaults to true.
    pub case_sensitive: Option<bool>,
    /// rg globs (`*.ts`, `!dist/**`) selecting the files searched. Hidden entries, ignored
    /// files and `node_modules` are skipped unless a glob names them.
    pub globs: Vec<String>,
    pub max_matches: Option<u64>,
    pub context_lines: Option<u64>,
    pub max_bytes: Option<u64>,
    /// `auto` (the default), `rg` or `builtin`.
    pub engine: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchMatch {
    pub path: String,
    pub line: u64,
    /// 1-based byte column of the first match on the line.
    pub column: u64,
    pub text: String,
    pub context_before: Vec<String>,
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchResponse {
    pub matches: Vec<SearchMatch>,
    pub truncated: bool,
    pub files_searched: u64,
    /// `rg`, `builtin`, or `builtin-literal` when a regular expression fell back to a literal.
    pub engine: String,
    pub error: Option<Problem>,
}

impl Method for SearchRequest {
    const NAME: &'static str = "fs.search";
    type Reply = SearchResponse;
}

impl Wire for SearchRequest {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("root", &self.root)
            .str("pattern", &self.pattern)
            .bool("literal", self.literal);
        if let Some(case) = self.case_sensitive {
            o.bool("case_sensitive", case);
        }
        o.strs("globs", &self.globs)
            .opt_u64("max_matches", self.max_matches)
            .opt_u64("context_lines", self.context_lines)
            .opt_u64("max_bytes", self.max_bytes)
            .opt_str("engine", self.engine.as_deref())
            .finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.search")?;
        let request = Self {
            root: m.string("root")?,
            pattern: m.string("pattern")?,
            literal: m.flag("literal")?,
            case_sensitive: m.bool("case_sensitive")?,
            globs: m.strs("globs")?.unwrap_or_default(),
            max_matches: m.u64("max_matches")?,
            context_lines: m.u64("context_lines")?,
            max_bytes: m.u64("max_bytes")?,
            engine: m.str("engine")?,
        };
        m.deny_unknown()?;
        if request.pattern.is_empty() {
            return Err(DecodeError("fs.search.pattern is required".into()));
        }
        Ok(request)
    }
}

impl SearchMatch {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.str("path", &self.path)
            .u64("line", self.line)
            .u64("column", self.column)
            .str("text", &self.text);
        if !self.context_before.is_empty() {
            o.strs("context_before", &self.context_before);
        }
        if !self.context_after.is_empty() {
            o.strs("context_after", &self.context_after);
        }
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.search match")?;
        Ok(Self {
            path: m.string("path")?,
            line: m.u64("line")?.unwrap_or(0),
            column: m.u64("column")?.unwrap_or(0),
            text: m.string("text")?,
            context_before: m.strs("context_before")?.unwrap_or_default(),
            context_after: m.strs("context_after")?.unwrap_or_default(),
        })
    }
}

impl Wire for SearchResponse {
    fn encode(&self) -> Vec<u8> {
        let mut o = ObjectWriter::new();
        o.raw("matches", &array(&self.matches, SearchMatch::encode))
            .bool("truncated", self.truncated)
            .u64("files_searched", self.files_searched)
            .str("engine", &self.engine);
        Problem::put(&mut o, "error", &self.error);
        o.finish()
    }

    fn decode(value: Value) -> Result<Self, DecodeError> {
        let mut m = Members::new(value, "fs.search response")?;
        Ok(Self {
            matches: each(m.array("matches")?, SearchMatch::decode)?,
            truncated: m.flag("truncated")?,
            files_searched: m.u64("files_searched")?.unwrap_or(0),
            engine: m.string("engine")?,
            error: Problem::take(&mut m, "error")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::round_trip;

    #[test]
    fn requests_and_responses_round_trip() {
        round_trip(&SearchRequest {
            root: "src".into(),
            pattern: "fn main".into(),
            literal: true,
            case_sensitive: Some(false),
            globs: vec!["*.rs".into(), "!target/**".into()],
            max_matches: Some(5),
            context_lines: Some(2),
            max_bytes: Some(4096),
            engine: Some("builtin".into()),
        });
        round_trip(&SearchResponse {
            matches: vec![SearchMatch {
                path: "a.rs".into(),
                line: 4,
                column: 1,
                text: "fn main() {".into(),
                context_before: vec!["".into()],
                context_after: vec!["}".into()],
            }],
            truncated: true,
            files_searched: 9,
            engine: "rg".into(),
            error: None,
        });
        assert!(SearchRequest::from_json(br#"{"root":"x"}"#).is_err());
    }
}
