//! Go top-level test-function counting matching `go test` rules.

use crate::DevLoopError;

/// Counts top-level Go `func TestXxx` declarations matching `go test` rules.
pub(crate) fn go_tests(name: &str, text: &[u8]) -> Result<usize, DevLoopError> {
    let src = std::str::from_utf8(text)
        .map_err(|e| DevLoopError::msg(format!("{name}: invalid UTF-8: {e}")))?;
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut expect_func_name = false;
    let mut count = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'`' {
            expect_func_name = false;
            i += 1;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(DevLoopError::msg(format!(
                    "{name}: unterminated raw string literal"
                )));
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            expect_func_name = false;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i >= bytes.len() || bytes[i] != b'"' {
                return Err(DevLoopError::msg(format!(
                    "{name}: unterminated string literal"
                )));
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            expect_func_name = false;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' && bytes[i] != b'\n' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            expect_func_name = false;
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            expect_func_name = false;
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if brace_depth == 0
            && let Some(ch) = src[i..].chars().next()
            && (ch == '_' || ch.is_alphabetic())
        {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len()
                && let Some(c) = src[i..].chars().next()
                && (c == '_' || c.is_alphanumeric())
            {
                i += c.len_utf8();
            }
            let ident = &src[start..i];
            if expect_func_name {
                expect_func_name = false;
                if ident != "TestMain"
                    && let Some(rest) = ident.strip_prefix("Test")
                    && rest.chars().next().is_none_or(|c| !c.is_lowercase())
                {
                    count += 1;
                }
            } else if ident == "func" {
                expect_func_name = true;
            }
            continue;
        }
        expect_func_name = false;
        let step = src[i..].chars().next().map_or(1, char::len_utf8);
        i += step;
    }

    Ok(count)
}
