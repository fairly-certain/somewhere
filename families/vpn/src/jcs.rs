//! RFC 8785 JSON canonicalization and SHA-256 helpers for signed release manifests.

use std::borrow::Cow;

use sha2::{Digest, Sha256};

const MAX_DEPTH: usize = 1000;

/// Canonicalizes `text` according to RFC 8785 (JCS).
pub(crate) fn canonicalize(text: &str) -> Result<String, String> {
    let mut parser = Parser { text, at: 0 };
    parser.space();
    let value = parser.value(0)?;
    parser.space();
    if parser.at != text.len() {
        return Err(format!("jcs: trailing data at byte {}", parser.at));
    }
    let mut out = String::with_capacity(text.len());
    value.write(&mut out)?;
    Ok(out)
}

/// Computes lowercase hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Formats `sha256:<hex>` over `bytes`.
pub(crate) fn prefixed_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

enum JcsValue<'a> {
    Null,
    Bool(bool),
    Number(f64),
    String(Cow<'a, str>),
    Array(Vec<JcsValue<'a>>),
    Object(Vec<(Cow<'a, str>, JcsValue<'a>)>),
}

impl JcsValue<'_> {
    fn write(&self, out: &mut String) -> Result<(), String> {
        match self {
            JcsValue::Null => out.push_str("null"),
            JcsValue::Bool(true) => out.push_str("true"),
            JcsValue::Bool(false) => out.push_str("false"),
            JcsValue::Number(n) => write_number(*n, out)?,
            JcsValue::String(s) => write_string(s, out),
            JcsValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out)?;
                }
                out.push(']');
            }
            JcsValue::Object(members) => {
                let mut sorted: Vec<(Vec<u16>, &str, &JcsValue<'_>)> = members
                    .iter()
                    .map(|(name, value)| (name.encode_utf16().collect(), name.as_ref(), value))
                    .collect();
                sorted.sort_by(|a, b| a.0.cmp(&b.0));
                out.push('{');
                for (i, (_, name, value)) in sorted.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(name, out);
                    out.push(':');
                    value.write(out)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

fn write_string(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let byte = u32::from(c) as usize;
                out.push_str("\\u00");
                out.push(char::from(HEX[byte >> 4]));
                out.push(char::from(HEX[byte & 15]));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn scientific(x: f64, precision: Option<usize>) -> Result<(String, i32), String> {
    let text = match precision {
        Some(p) => format!("{x:.p$e}"),
        None => format!("{x:e}"),
    };
    let (mantissa, exponent) = text
        .split_once('e')
        .ok_or_else(|| format!("jcs: number {text} is not finite"))?;
    let digits = mantissa.chars().filter(|c| *c != '.').collect();
    let exponent = exponent
        .parse()
        .map_err(|_| format!("jcs: invalid exponent in {text}"))?;
    Ok((digits, exponent))
}

fn write_number(x: f64, out: &mut String) -> Result<(), String> {
    if !x.is_finite() {
        return Err(format!("jcs: number {x} is not finite"));
    }
    if x == 0.0 {
        out.push('0');
        return Ok(());
    }
    let magnitude = x.abs();
    let (mut digits, mut exponent) = scientific(magnitude, None)?;
    let nearest = format!("{magnitude:.*e}", digits.len().saturating_sub(1));
    if nearest.parse::<f64>() == Ok(magnitude) {
        (digits, exponent) = scientific(magnitude, Some(digits.len().saturating_sub(1)))?;
    }
    let k = digits.len() as i32;
    let n = exponent + 1;
    if x < 0.0 {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(n as usize);
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if n > 0 { '+' } else { '-' });
        out.push_str(&(n - 1).abs().to_string());
    }
    Ok(())
}

struct Parser<'a> {
    text: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn fail<T>(&self, what: &'static str) -> Result<T, String> {
        Err(format!("jcs: {what} at byte {}", self.at))
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn rest(&self) -> &'a [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    fn slice(&self, from: usize, to: usize) -> Result<&'a str, String> {
        self.text
            .get(from..to)
            .ok_or_else(|| format!("jcs: split character at byte {from}"))
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, value: JcsValue<'a>) -> Result<JcsValue<'a>, String> {
        if self.rest().starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            self.fail("invalid literal")
        }
    }

    fn value(&mut self, depth: usize) -> Result<JcsValue<'a>, String> {
        if depth > MAX_DEPTH {
            return Err(format!(
                "jcs: nesting deeper than {MAX_DEPTH} at {}",
                self.at
            ));
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(JcsValue::String(self.string()?)),
            Some(b't') => self.literal("true", JcsValue::Bool(true)),
            Some(b'f') => self.literal("false", JcsValue::Bool(false)),
            Some(b'n') => self.literal("null", JcsValue::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => self.fail("unexpected character"),
            None => self.fail("unexpected end"),
        }
    }

    fn object(&mut self, depth: usize) -> Result<JcsValue<'a>, String> {
        self.at += 1;
        let mut members: Vec<(Cow<'a, str>, JcsValue<'a>)> = Vec::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(JcsValue::Object(members));
        }
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return self.fail("expected a member name");
            }
            let at = self.at;
            let name = self.string()?;
            if members.iter().any(|(existing, _)| *existing == name) {
                return Err(format!("jcs: duplicate member {name:?} at byte {at}"));
            }
            self.space();
            if self.peek() != Some(b':') {
                return self.fail("expected ':'");
            }
            self.at += 1;
            self.space();
            let value = self.value(depth + 1)?;
            members.push((name, value));
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(JcsValue::Object(members));
                }
                _ => return self.fail("expected ',' or '}'"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<JcsValue<'a>, String> {
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(JcsValue::Array(items));
        }
        loop {
            self.space();
            items.push(self.value(depth + 1)?);
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(JcsValue::Array(items));
                }
                _ => return self.fail("expected ',' or ']'"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self.rest().get(..4).unwrap_or_default();
        if digits.len() != 4 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return self.fail("bad \\u escape");
        }
        let unit = digits.iter().fold(0, |unit, &d| {
            let nibble = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                _ => d - b'A' + 10,
            };
            unit << 4 | u32::from(nibble)
        });
        self.at += 4;
        Ok(unit)
    }

    fn string(&mut self) -> Result<Cow<'a, str>, String> {
        self.at += 1;
        let mut owned: Option<String> = None;
        loop {
            let start = self.at;
            while let Some(byte) = self.peek() {
                if byte == b'"' || byte == b'\\' || byte < 0x20 {
                    break;
                }
                self.at += 1;
            }
            let run = self.slice(start, self.at)?;
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(match owned {
                        None => Cow::Borrowed(run),
                        Some(mut s) => {
                            s.push_str(run);
                            Cow::Owned(s)
                        }
                    });
                }
                Some(b'\\') => {
                    let out = owned.get_or_insert_with(String::new);
                    out.push_str(run);
                    self.at += 1;
                    let Some(escape) = self.peek() else {
                        return self.fail("unterminated escape");
                    };
                    self.at += 1;
                    let c = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let unit = self.hex4()?;
                            self.code_point(unit)?
                        }
                        _ => return self.fail("invalid escape"),
                    };
                    if let Some(out) = owned.as_mut() {
                        out.push(c);
                    }
                }
                Some(_) => return self.fail("control character in a string"),
                None => return self.fail("unterminated string"),
            }
        }
    }

    fn code_point(&mut self, unit: u32) -> Result<char, String> {
        if (0xD800..0xDC00).contains(&unit) && self.rest().starts_with(b"\\u") {
            let save = self.at;
            self.at += 2;
            let low = self.hex4()?;
            if (0xDC00..0xE000).contains(&low) {
                let point = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                return Ok(char::from_u32(point).unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            self.at = save;
        }
        Ok(char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER))
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn number(&mut self) -> Result<JcsValue<'a>, String> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return self.fail("invalid number"),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return self.fail("invalid fraction");
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return self.fail("invalid exponent");
            }
        }
        let text = self.slice(start, self.at)?;
        match text.parse::<f64>() {
            Ok(number) if number.is_finite() => Ok(JcsValue::Number(number)),
            _ => Err(format!("jcs: number {text} is not finite")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_and_digests_rfc8785_vectors() {
        let input = r#"{"b": [], "a": {}, "c": [{"z": null, "y": true}, false, "", 0, -0, 1.0]}"#;
        let canon = canonicalize(input).expect("canonicalize");
        assert_eq!(
            canon,
            r#"{"a":{},"b":[],"c":[{"y":true,"z":null},false,"",0,0,1]}"#
        );
        assert_eq!(
            prefixed_sha256(canon.as_bytes()),
            "sha256:6e4869c9b97d4b8be872e9160c091f717d6f604237c0e78d2848e0355ab4a9e9"
        );
        assert!(canonicalize(r#"{"a":1,"a":2}"#).is_err());
    }
}
