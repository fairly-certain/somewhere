//! Minimal Rust lexer sufficient to distinguish marks in code from comments and strings.

/// Classifies a token emitted by [`lex_rust`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RustTokenKind {
    /// Identifier (`foo`, `_bar`).
    Ident,
    /// Single-character punctuation.
    Punct,
    /// String or byte-string literal value (without surrounding quotes).
    String,
    /// Plain `//` line comment (also `////...`).
    LineComment,
    /// Doc comment (`///` or `//!`).
    DocComment,
    /// Block comment (`/* ... */`), supporting nesting.
    BlockComment,
}

/// One token emitted by [`lex_rust`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustToken {
    /// Token classification.
    pub kind: RustTokenKind,
    /// Identifier, punctuation character, string value, or full comment text.
    pub text: String,
    /// 1-indexed starting line number.
    pub line: usize,
}

impl RustToken {
    /// Returns whether this token has the given `kind` and exact `text`.
    pub fn is(&self, kind: RustTokenKind, text: &str) -> bool {
        self.kind == kind && self.text == text
    }
}

fn is_ident_start(c: u8) -> bool {
    c == b'_' || c.is_ascii_lowercase() || c.is_ascii_uppercase()
}

fn is_ident(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

/// Number of `#` characters in a raw string `r"..."` or `r#"..."#` starting at `i`, or `None`.
fn raw_string_at(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i).copied() != Some(b'r') {
        return None;
    }
    let mut j = i + 1;
    while bytes.get(j).copied() == Some(b'#') {
        j += 1;
    }
    if bytes.get(j).copied() == Some(b'"') {
        Some(j - i - 1)
    } else {
        None
    }
}

/// Splits Rust source text into tokens. Unterminated literals and comments run to the end.
pub fn lex_rust(src: &str) -> Vec<RustToken> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut line = 1usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c == b' ' || c == b'\t' || c == b'\r' {
            i += 1;
        } else if bytes[i..].starts_with(b"//") {
            let rel_end = src[i..].find('\n').unwrap_or(src.len() - i);
            let text = &src[i..i + rel_end];
            let kind = if text.starts_with("//!")
                || (text.starts_with("///") && !text.starts_with("////"))
            {
                RustTokenKind::DocComment
            } else {
                RustTokenKind::LineComment
            };
            out.push(RustToken {
                kind,
                text: text.to_owned(),
                line,
            });
            i += rel_end;
        } else if bytes[i..].starts_with(b"/*") {
            let start_line = line;
            let mut depth = 0usize;
            let mut j = i;
            while j < bytes.len() {
                if bytes[j..].starts_with(b"/*") {
                    depth += 1;
                    j += 2;
                } else if bytes[j..].starts_with(b"*/") {
                    depth -= 1;
                    j += 2;
                } else {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    j += 1;
                }
                if depth == 0 {
                    break;
                }
            }
            out.push(RustToken {
                kind: RustTokenKind::BlockComment,
                text: src[i..j].to_owned(),
                line: start_line,
            });
            i = j;
        } else if c == b'"' || (c == b'b' && bytes.get(i + 1).copied() == Some(b'"')) {
            if c == b'b' {
                i += 1;
            }
            let start_line = line;
            let mut value = Vec::new();
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] != b'"' {
                if bytes[j] == b'\\' && j + 1 < bytes.len() {
                    value.push(bytes[j]);
                    j += 1;
                }
                if bytes[j] == b'\n' {
                    line += 1;
                }
                value.push(bytes[j]);
                j += 1;
            }
            let text = String::from_utf8_lossy(&value).into_owned();
            out.push(RustToken {
                kind: RustTokenKind::String,
                text,
                line: start_line,
            });
            i = j.saturating_add(1);
        } else if let Some(hashes) = raw_string_at(bytes, i).or_else(|| {
            if c == b'b' {
                raw_string_at(bytes, i + 1).inspect(|_| {
                    i += 1;
                })
            } else {
                None
            }
        }) {
            let closing = format!("\"{}", "#".repeat(hashes));
            let body_start = i + 2 + hashes;
            let body_slice = src.get(body_start..).unwrap_or("");
            let rel_end = body_slice.find(&closing).unwrap_or(body_slice.len());
            let body = &body_slice[..rel_end];
            out.push(RustToken {
                kind: RustTokenKind::String,
                text: body.to_owned(),
                line,
            });
            line += body.bytes().filter(|&b| b == b'\n').count();
            i = body_start + rel_end + closing.len();
        } else if c == b'\'' {
            // Character literal ('a', '\n') or lifetime ('a), skipped.
            if bytes.get(i + 1).copied() == Some(b'\\') {
                let tail = &bytes[i + 2..];
                let end = tail.iter().position(|&b| b == b'\'').unwrap_or(tail.len());
                i += end + 3;
            } else if bytes.get(i + 2).copied() == Some(b'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else if is_ident_start(c) {
            let mut j = i;
            while j < bytes.len() && is_ident(bytes[j]) {
                j += 1;
            }
            out.push(RustToken {
                kind: RustTokenKind::Ident,
                text: src[i..j].to_owned(),
                line,
            });
            i = j;
        } else if c.is_ascii_digit() {
            while i < bytes.len() && (is_ident(bytes[i]) || bytes[i] == b'.') {
                i += 1;
            }
        } else {
            // Preserve valid UTF-8 characters when advancing.
            let ch_len = src[i..].chars().next().map_or(1, char::len_utf8);
            out.push(RustToken {
                kind: RustTokenKind::Punct,
                text: src[i..i + ch_len].to_owned(),
                line,
            });
            i += ch_len;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_line_doc_and_block_comments() {
        let src = "// plain\n/// doc\n//! inner\n//// four\n/* a /* b */ c */\n";
        let toks = lex_rust(src);
        assert_eq!(toks.len(), 5);
        assert!(toks[0].is(RustTokenKind::LineComment, "// plain"));
        assert_eq!(toks[0].line, 1);
        assert!(toks[1].is(RustTokenKind::DocComment, "/// doc"));
        assert_eq!(toks[1].line, 2);
        assert!(toks[2].is(RustTokenKind::DocComment, "//! inner"));
        assert_eq!(toks[2].line, 3);
        assert!(toks[3].is(RustTokenKind::LineComment, "//// four"));
        assert_eq!(toks[3].line, 4);
        assert_eq!(toks[4].kind, RustTokenKind::BlockComment);
        assert_eq!(toks[4].line, 5);
    }

    #[test]
    fn handles_raw_and_escaped_strings_and_char_literals() {
        let src = "let s = r#\"// not comment\"#; let t = \"a\\\"b\"; let c = '\\''; // real\n";
        let toks = lex_rust(src);
        let comments: Vec<_> = toks
            .iter()
            .filter(|t| t.kind == RustTokenKind::LineComment)
            .collect();
        assert_eq!(comments.len(), 1);
        assert_eq!(comments[0].text, "// real");
        assert!(
            toks.iter()
                .any(|t| t.is(RustTokenKind::String, "// not comment"))
        );
        assert!(toks.iter().any(|t| t.is(RustTokenKind::String, "a\\\"b")));
    }

    #[test]
    fn handles_byte_raw_string() {
        let src = "let b = br#\"hello\"#; // end\n";
        let toks = lex_rust(src);
        assert!(toks.iter().any(|t| t.is(RustTokenKind::String, "hello")));
        assert!(
            toks.iter()
                .any(|t| t.is(RustTokenKind::LineComment, "// end"))
        );
    }

    #[test]
    fn handles_utf8_in_string_and_comments() {
        let src = "let x = \"café\"; // naïve\n#[expect(clippy::disallowed_methods, reason = \"debt(time): wait\")]\n";
        let toks = lex_rust(src);
        assert!(toks.iter().any(|t| t.is(RustTokenKind::String, "café")));
        assert!(
            toks.iter()
                .any(|t| t.is(RustTokenKind::LineComment, "// naïve"))
        );
        assert!(
            toks.iter()
                .any(|t| t.is(RustTokenKind::String, "debt(time): wait"))
        );
    }
}
