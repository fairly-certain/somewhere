//! `fs.search`: code search under a root, by the guest's `rg --json` or, where `rg` is
//! absent, a built-in literal substring search.

use sw_guest_protocol_derive::Wire;

use super::{Method, Problem, Wire};
use crate::json::Value;
use crate::jsonw::{DecodeError, Members, ObjectWriter};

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs.search match")]
pub struct SearchMatch {
    pub path: String,
    #[wire(default)]
    pub line: u64,
    /// 1-based byte column of the first match on the line.
    #[wire(default)]
    pub column: u64,
    pub text: String,
    #[wire(skip_empty)]
    pub context_before: Vec<String>,
    #[wire(skip_empty)]
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Wire)]
#[wire(context = "fs.search response")]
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
