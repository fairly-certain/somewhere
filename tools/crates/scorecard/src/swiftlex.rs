//! Minimal Swift lexer extracting plain `//` line comments for suppression scanning.

/// A plain `//` line comment emitted by [`lex_swift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftComment {
    /// Full comment text starting with `//`.
    pub text: String,
    /// 1-indexed line number.
    pub line: usize,
}

struct SwiftLexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    i: usize,
    line: usize,
    out: Vec<SwiftComment>,
}

impl<'a> SwiftLexer<'a> {
    fn advance(&mut self, n: usize) {
        let end = (self.i + n).min(self.bytes.len());
        self.line += self.bytes[self.i..end]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        self.i = end;
    }

    fn code(&mut self, interpolation: bool) {
        let mut depth = 0isize;
        while self.i < self.bytes.len() {
            let rest = &self.bytes[self.i..];
            if rest.starts_with(b"//") {
                let end = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
                if !rest.starts_with(b"///") {
                    let text = &self.src[self.i..self.i + end];
                    self.out.push(SwiftComment {
                        text: text.to_owned(),
                        line: self.line,
                    });
                }
                self.advance(end);
            } else if rest.starts_with(b"/*") {
                self.block();
            } else if rest[0] == b'"'
                || (rest[0] == b'#' && rest.iter().find(|&&b| b != b'#') == Some(&b'"'))
            {
                self.string_lit();
            } else if rest[0] == b'(' {
                depth += 1;
                self.advance(1);
            } else if rest[0] == b')' {
                self.advance(1);
                if interpolation && depth == 0 {
                    return;
                }
                depth -= 1;
            } else {
                let ch_len = self.src[self.i..].chars().next().map_or(1, char::len_utf8);
                self.advance(ch_len);
            }
        }
    }

    fn block(&mut self) {
        let mut depth = 0usize;
        while self.i < self.bytes.len() {
            let rest = &self.bytes[self.i..];
            if rest.starts_with(b"/*") {
                depth += 1;
                self.advance(2);
            } else if rest.starts_with(b"*/") {
                depth -= 1;
                self.advance(2);
                if depth == 0 {
                    return;
                }
            } else {
                let ch_len = self.src[self.i..].chars().next().map_or(1, char::len_utf8);
                self.advance(ch_len);
            }
        }
    }

    fn string_lit(&mut self) {
        let rest = &self.bytes[self.i..];
        let hash_count = rest.iter().take_while(|&&b| b == b'#').count();
        let after_hashes = &rest[hash_count..];
        let quotes_len = if after_hashes.starts_with(b"\"\"\"") {
            3
        } else {
            1
        };
        let hashes = "#".repeat(hash_count);
        let quotes = if quotes_len == 3 { "\"\"\"" } else { "\"" };
        let closing = format!("{quotes}{hashes}");
        let escape_interp = format!("\\{hashes}(");
        let escape = format!("\\{hashes}");

        self.advance(hash_count + quotes_len);
        while self.i < self.bytes.len() {
            let cur = &self.bytes[self.i..];
            if cur.starts_with(closing.as_bytes()) {
                self.advance(closing.len());
                return;
            } else if cur.starts_with(escape_interp.as_bytes()) {
                self.advance(escape_interp.len());
                self.code(true);
            } else if cur.starts_with(escape.as_bytes()) {
                self.advance(escape.len() + 1);
            } else if quotes_len == 1 && cur[0] == b'\n' {
                return;
            } else {
                let ch_len = self.src[self.i..].chars().next().map_or(1, char::len_utf8);
                self.advance(ch_len);
            }
        }
    }
}

/// Returns the plain `//` line comments of Swift source `src`, excluding `///` doc comments.
/// Strings (raw, multi-line, interpolated) and nested block comments are skipped.
pub fn lex_swift(src: &str) -> Vec<SwiftComment> {
    let mut lexer = SwiftLexer {
        src,
        bytes: src.as_bytes(),
        i: 0,
        line: 1,
        out: Vec::new(),
    };
    lexer.code(false);
    lexer.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_doc_block_and_string_comments() {
        let src = r##"/// doc comment
// plain 1
let a = "// inside string"
let b = #"// inside raw"#
let c = """
// inside multiline
"""
/* outer /* inner */ // inside block */
let d = "x \(1 /* hi */ // inside interp
)"
// plain 2
"##;
        let comments = lex_swift(src);
        let texts: Vec<_> = comments.iter().map(|c| (c.line, c.text.as_str())).collect();
        assert_eq!(
            texts,
            vec![
                (2, "// plain 1"),
                (9, "// inside interp"),
                (11, "// plain 2"),
            ]
        );
    }

    #[test]
    fn skips_raw_interpolation_and_unterminated_single_line() {
        let src = "let a = \"unterminated\n// next line\nlet b = #\"\\#(foo())\"# // tail\n";
        let comments = lex_swift(src);
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[0].line, 2);
        assert_eq!(comments[0].text, "// next line");
        assert_eq!(comments[1].line, 3);
        assert_eq!(comments[1].text, "// tail");
    }
}
