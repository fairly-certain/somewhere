//! RFC 8785 canonical JSON: members sorted by their names' UTF-16 code units, no
//! insignificant whitespace, strings with the minimal escapes and numbers in ECMAScript's
//! shortest round-trip form. A duplicate member, trailing data, a number past the double
//! range and nesting deeper than 1000 are refused. A lone surrogate escape reads as U+FFFD,
//! as Go's decoder reads it.

/// The deepest nesting a text may have.
const MAX_DEPTH: usize = 1000;

/// Why a text has no canonical form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    /// The text is not JSON at the byte offset.
    #[error("jcs: {what} at byte {at}")]
    Syntax { what: &'static str, at: usize },
    /// An object names the member twice.
    #[error("jcs: duplicate member {name:?} at byte {at}")]
    DuplicateMember { name: String, at: usize },
    /// Nesting passes the limit.
    #[error("jcs: nesting deeper than {MAX_DEPTH} at byte {at}")]
    TooDeep { at: usize },
    /// A number is outside the double range, or not finite.
    #[error("jcs: number {text} has no finite double value")]
    NotFinite { text: String },
    /// More follows the JSON value.
    #[error("jcs: data after the JSON value at byte {at}")]
    TrailingData { at: usize },
}

/// The canonical form of a JSON text.
pub fn canonicalize(text: &str) -> Result<String, CanonicalError> {
    let value = parse(text)?;
    let mut out = String::with_capacity(text.len());
    value.write(&mut out)?;
    Ok(out)
}

/// The length in bytes of the canonical form of a JSON text, without building it. It
/// refuses what [`canonicalize`] refuses.
pub fn canonical_len(text: &str) -> Result<usize, CanonicalError> {
    let value = parse(text)?;
    let mut count = Count(0);
    value.write(&mut count)?;
    Ok(count.0)
}

/// A double as ECMAScript's `Number.prototype.toString` writes it, which RFC 8785 adopts:
/// the shortest digits that read back as the same double, placed by the exponent. A NaN or
/// an infinity has no JSON form.
pub fn format_number(x: f64) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_number(x, &mut out)?;
    Ok(out)
}

fn parse(text: &str) -> Result<Value<'_>, CanonicalError> {
    let mut parser = Parser { text, at: 0 };
    parser.space();
    let value = parser.value(0)?;
    parser.space();
    if parser.at != text.len() {
        return Err(CanonicalError::TrailingData { at: parser.at });
    }
    Ok(value)
}

/// One parsed JSON value. Member names and strings without escapes borrow from the text.
enum Value<'a> {
    Null,
    Bool(bool),
    Number(f64),
    String(std::borrow::Cow<'a, str>),
    Array(Vec<Value<'a>>),
    Object(Vec<(std::borrow::Cow<'a, str>, Value<'a>)>),
}

/// Where the canonical form goes: a string, or a count of its bytes.
trait Sink {
    fn push_str(&mut self, s: &str);
    fn push(&mut self, c: char);
}

impl Sink for String {
    fn push_str(&mut self, s: &str) {
        String::push_str(self, s);
    }
    fn push(&mut self, c: char) {
        String::push(self, c);
    }
}

struct Count(usize);

impl Sink for Count {
    fn push_str(&mut self, s: &str) {
        self.0 += s.len();
    }
    fn push(&mut self, c: char) {
        self.0 += c.len_utf8();
    }
}

impl Value<'_> {
    fn write(&self, out: &mut impl Sink) -> Result<(), CanonicalError> {
        match self {
            Value::Null => out.push_str("null"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(n) => write_number(*n, out)?,
            Value::String(s) => write_string(s, out),
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out)?;
                }
                out.push(']');
            }
            Value::Object(members) => {
                // Members sort by their names' UTF-16 code units (RFC 8785 section 3.2.3).
                let mut sorted: Vec<(Vec<u16>, &str, &Value<'_>)> = members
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

fn write_string(s: &str, out: &mut impl Sink) {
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

/// The shortest decimal digits of a positive finite double and its decimal exponent, as
/// `LowerExp` writes them with or without a precision.
fn scientific(x: f64, precision: Option<usize>) -> Result<(String, i32), CanonicalError> {
    let text = match precision {
        Some(p) => format!("{x:.p$e}"),
        None => format!("{x:e}"),
    };
    let not_finite = || CanonicalError::NotFinite { text: text.clone() };
    let (mantissa, exponent) = text.split_once('e').ok_or_else(not_finite)?;
    let digits = mantissa.chars().filter(|c| *c != '.').collect();
    let exponent = exponent.parse().map_err(|_| not_finite())?;
    Ok((digits, exponent))
}

fn write_number(x: f64, out: &mut impl Sink) -> Result<(), CanonicalError> {
    if !x.is_finite() {
        return Err(CanonicalError::NotFinite {
            text: x.to_string(),
        });
    }
    if x == 0.0 {
        out.push('0');
        return Ok(());
    }
    // Rust's LowerExp without a precision writes the shortest round-trip digits, rounding
    // an exact midpoint up. ECMAScript takes the closest of the shortest candidates and the
    // even one at a midpoint, which is the exact value rounded to as many digits, ties to
    // even, as LowerExp with a precision rounds it, whenever that reads back as x.
    let magnitude = x.abs();
    let (mut digits, mut exponent) = scientific(magnitude, None)?;
    let nearest = format!("{magnitude:.*e}", digits.len().saturating_sub(1));
    if nearest.parse::<f64>() == Ok(magnitude) {
        (digits, exponent) = scientific(magnitude, Some(digits.len().saturating_sub(1)))?;
    }
    // At most 17 digits and an exponent within ±324, so the casts are exact.
    let k = digits.len() as i32;
    let n = exponent + 1;
    if x < 0.0 {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        (0..n - k).for_each(|_| out.push('0'));
    } else if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(n as usize);
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        (0..-n).for_each(|_| out.push('0'));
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
    fn fail<T>(&self, what: &'static str) -> Result<T, CanonicalError> {
        Err(CanonicalError::Syntax { what, at: self.at })
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn rest(&self) -> &'a [u8] {
        self.text.as_bytes().get(self.at..).unwrap_or_default()
    }

    /// The text between two offsets that lie on ASCII bytes, so on character boundaries.
    fn slice(&self, from: usize, to: usize) -> Result<&'a str, CanonicalError> {
        self.text.get(from..to).ok_or(CanonicalError::Syntax {
            what: "split character",
            at: from,
        })
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn literal(&mut self, word: &str, value: Value<'a>) -> Result<Value<'a>, CanonicalError> {
        if self.rest().starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            self.fail("invalid literal")
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value<'a>, CanonicalError> {
        if depth > MAX_DEPTH {
            return Err(CanonicalError::TooDeep { at: self.at });
        }
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => self.fail("unexpected character"),
            None => self.fail("unexpected end"),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value<'a>, CanonicalError> {
        self.at += 1;
        let mut members: Vec<(std::borrow::Cow<'a, str>, Value<'a>)> = Vec::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.space();
            if self.peek() != Some(b'"') {
                return self.fail("expected a member name");
            }
            let at = self.at;
            let name = self.string()?;
            if members.iter().any(|(existing, _)| *existing == name) {
                return Err(CanonicalError::DuplicateMember {
                    name: name.into_owned(),
                    at,
                });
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
                    return Ok(Value::Object(members));
                }
                _ => return self.fail("expected ',' or '}'"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value<'a>, CanonicalError> {
        self.at += 1;
        let mut items = Vec::new();
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.space();
            items.push(self.value(depth + 1)?);
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Value::Array(items));
                }
                _ => return self.fail("expected ',' or ']'"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, CanonicalError> {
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

    fn string(&mut self) -> Result<std::borrow::Cow<'a, str>, CanonicalError> {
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
                        None => std::borrow::Cow::Borrowed(run),
                        Some(mut s) => {
                            s.push_str(run);
                            std::borrow::Cow::Owned(s)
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

    /// The character a \u escape names, reading the low half of a surrogate pair. A lone
    /// surrogate becomes U+FFFD, as Go's decoder reads it.
    fn code_point(&mut self, unit: u32) -> Result<char, CanonicalError> {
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

    fn number(&mut self) -> Result<Value<'a>, CanonicalError> {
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
            Ok(number) if number.is_finite() => Ok(Value::Number(number)),
            _ => Err(CanonicalError::NotFinite { text: text.into() }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lone_surrogate_reads_as_the_replacement_character() {
        assert_eq!(canonicalize(r#""\ud83d""#).unwrap(), "\"\u{FFFD}\"");
        assert_eq!(canonicalize(r#""\ud83dA""#).unwrap(), "\"\u{FFFD}A\"");
        assert_eq!(canonicalize(r#""😀""#).unwrap(), "\"😀\"");
    }

    #[test]
    fn refusals_say_why() {
        assert!(matches!(
            canonicalize(r#"{"a":1,"a":2}"#),
            Err(CanonicalError::DuplicateMember { name, at: 7 }) if name == "a"
        ));
        assert!(matches!(
            canonicalize("1e400"),
            Err(CanonicalError::NotFinite { .. })
        ));
        assert!(matches!(
            canonicalize("1 2"),
            Err(CanonicalError::TrailingData { at: 2 })
        ));
        assert!(matches!(
            canonicalize(&"[".repeat(MAX_DEPTH + 2)),
            Err(CanonicalError::TooDeep { .. })
        ));
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(format_number(x).is_err(), "{x} has no JSON form");
        }
    }

    #[test]
    fn escapes_are_minimal() {
        assert_eq!(
            canonicalize(r#""\u0000\u001f\u007f \/\"\\\b\f\n\r\t""#).unwrap(),
            "\"\\u0000\\u001f\u{7f} /\\\"\\\\\\b\\f\\n\\r\\t\""
        );
    }
}
