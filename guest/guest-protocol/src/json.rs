//! JSON with the semantics of Go's `encoding/json`, which the Go agent and
//! its clients use. The parser follows Go's scanner: strict RFC 8259 syntax,
//! nesting up to 10,000 levels, each byte of invalid UTF-8 and each `\u`
//! escape of a lone UTF-16 surrogate read as U+FFFD. Object members stay in
//! document order with duplicates, and numbers keep their literal text, so
//! the decoders below can apply Go's rules: a member name matches a field
//! exactly or by Go's case folding, `null` leaves a scalar unchanged, a later
//! duplicate wins and integers parse as `strconv` parses them. Strings are
//! written with Go's escapes.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The literal text of a valid JSON number.
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Members in document order, duplicates kept.
    Object(Vec<(String, Value)>),
}

const MAX_DEPTH: usize = 10_000;

struct Parser<'a> {
    data: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while matches!(self.data.get(self.at), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn take(&mut self, literal: &[u8]) -> Option<()> {
        if self.data[self.at..].starts_with(literal) {
            self.at += literal.len();
            Some(())
        } else {
            None
        }
    }

    /// One value, iteratively, so nesting depth never reaches the stack.
    fn value(&mut self) -> Option<Value> {
        enum Open {
            Array(Vec<Value>),
            Object(Vec<(String, Value)>, String),
        }
        let mut open: Vec<Open> = Vec::new();
        loop {
            self.space();
            let mut value = match *self.data.get(self.at)? {
                b'n' => self.take(b"null").map(|_| Value::Null)?,
                b't' => self.take(b"true").map(|_| Value::Bool(true))?,
                b'f' => self.take(b"false").map(|_| Value::Bool(false))?,
                b'"' => Value::String(self.string()?),
                b'-' | b'0'..=b'9' => Value::Number(self.number()?),
                b'[' => {
                    if open.len() >= MAX_DEPTH {
                        return None;
                    }
                    self.at += 1;
                    self.space();
                    if self.take(b"]").is_none() {
                        open.push(Open::Array(Vec::new()));
                        continue;
                    }
                    Value::Array(Vec::new())
                }
                b'{' => {
                    if open.len() >= MAX_DEPTH {
                        return None;
                    }
                    self.at += 1;
                    self.space();
                    if self.take(b"}").is_none() {
                        open.push(Open::Object(Vec::new(), self.key()?));
                        continue;
                    }
                    Value::Object(Vec::new())
                }
                _ => return None,
            };
            // Attach the finished value and close every container it ends.
            loop {
                let Some(parent) = open.last_mut() else {
                    return Some(value);
                };
                match parent {
                    Open::Array(items) => items.push(value),
                    Open::Object(members, key) => members.push((std::mem::take(key), value)),
                }
                self.space();
                let byte = *self.data.get(self.at)?;
                self.at += 1;
                match (byte, parent) {
                    (b',', Open::Array(_)) => break,
                    (b',', Open::Object(_, key)) => {
                        *key = self.key()?;
                        break;
                    }
                    (b']', Open::Array(_)) | (b'}', Open::Object(..)) => {
                        value = match open.pop()? {
                            Open::Array(items) => Value::Array(items),
                            Open::Object(members, _) => Value::Object(members),
                        };
                    }
                    _ => return None,
                }
            }
        }
    }

    /// A member name and its colon.
    fn key(&mut self) -> Option<String> {
        self.space();
        if self.data.get(self.at) != Some(&b'"') {
            return None;
        }
        let key = self.string()?;
        self.space();
        self.take(b":")?;
        Some(key)
    }

    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.data.get(self.at), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.data.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        match self.data.get(self.at)? {
            b'0' => self.at += 1,
            b'1'..=b'9' => {
                self.digits();
            }
            _ => return None,
        }
        if self.data.get(self.at) == Some(&b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return None;
            }
        }
        if matches!(self.data.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.data.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return None;
            }
        }
        Some(())
    }

    fn number(&mut self) -> Option<String> {
        let start = self.at;
        self.skip_number()?;
        Some(String::from_utf8_lossy(&self.data[start..self.at]).into_owned())
    }

    fn hex4(&self, at: usize) -> Option<u32> {
        let digits = self.data.get(at..at + 4)?;
        digits.iter().try_fold(0u32, |sum, digit| {
            Some(sum * 16 + (*digit as char).to_digit(16)?)
        })
    }

    fn string(&mut self) -> Option<String> {
        self.at += 1;
        let mut out = String::new();
        loop {
            let run_start = self.at;
            while let Some(&b) = self.data.get(self.at) {
                if (0x20..=0x7F).contains(&b) && b != b'"' && b != b'\\' {
                    self.at += 1;
                } else {
                    break;
                }
            }
            if self.at > run_start
                && let Ok(run) = std::str::from_utf8(&self.data[run_start..self.at])
            {
                out.push_str(run);
            }
            let byte = *self.data.get(self.at)?;
            match byte {
                b'"' => {
                    self.at += 1;
                    return Some(out);
                }
                0..=0x1F => return None,
                b'\\' => {
                    let escape = *self.data.get(self.at + 1)?;
                    self.at += 2;
                    let simple = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let unit = self.hex4(self.at)?;
                            self.at += 4;
                            if (0xD800..0xE000).contains(&unit) {
                                let low = if self.data.get(self.at..self.at + 2) == Some(b"\\u") {
                                    self.hex4(self.at + 2)
                                } else {
                                    None
                                };
                                match low {
                                    Some(low @ 0xDC00..=0xDFFF) if unit < 0xDC00 => {
                                        self.at += 6;
                                        let code =
                                            0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                                        char::from_u32(code).unwrap_or('\u{fffd}')
                                    }
                                    _ => '\u{fffd}',
                                }
                            } else {
                                char::from_u32(unit).unwrap_or('\u{fffd}')
                            }
                        }
                        _ => return None,
                    };
                    out.push(simple);
                }
                _ => {
                    let rest = &self.data[self.at..self.data.len().min(self.at + 4)];
                    let decoded = match std::str::from_utf8(rest) {
                        Ok(text) => text.chars().next(),
                        Err(error) => std::str::from_utf8(&rest[..error.valid_up_to()])
                            .ok()
                            .and_then(|text| text.chars().next()),
                    };
                    match decoded {
                        Some(c) => {
                            out.push(c);
                            self.at += c.len_utf8();
                        }
                        None => {
                            out.push('\u{fffd}');
                            self.at += 1;
                        }
                    }
                }
            }
        }
    }
}

pub(crate) type PeekedFields = (Vec<(String, Option<String>)>, bool);

/// Extracts top-level fields named in `wanted` (exact case, no folding) from a JSON call
/// envelope without allocating or parsing `params`. Skipped values are strictly validated
/// for RFC 8259 syntax and nesting depth in a single zero-DOM-allocation pass. Full envelope
/// validation still runs in the worker (and for locally handled calls like `ping`).
pub(crate) fn peek_object_fields(data: &[u8], wanted: &[&str]) -> Option<PeekedFields> {
    let mut parser = Parser { data, at: 0 };
    parser.space();
    parser.take(b"{")?;
    parser.space();
    let mut found = Vec::new();
    let mut has_unknown = false;
    if parser.take(b"}").is_some() {
        parser.space();
        if parser.at < data.len() {
            return None;
        }
        return Some((found, has_unknown));
    }
    loop {
        let key = parser.key()?;
        parser.space();
        if let Some(&name) = wanted.iter().find(|&&name| name == key) {
            let val = match *parser.data.get(parser.at)? {
                b'"' => Some(parser.string()?),
                b'n' => {
                    parser.take(b"null")?;
                    None
                }
                _ => return None,
            };
            found.push((name.to_owned(), val));
        } else {
            if key != "params" {
                has_unknown = true;
            }
            skip_json_value(&mut parser)?;
        }
        parser.space();
        match *parser.data.get(parser.at)? {
            b',' => parser.at += 1,
            b'}' => {
                parser.at += 1;
                parser.space();
                if parser.at < data.len() {
                    return None;
                }
                return Some((found, has_unknown));
            }
            _ => return None,
        }
    }
}

/// Strictly validates and skips one JSON value inside `parser` in a single iterative pass
/// without building a DOM or allocating strings/numbers.
fn skip_json_value(parser: &mut Parser<'_>) -> Option<()> {
    #[derive(Clone, Copy)]
    enum Container {
        Array,
        Object,
    }
    let mut open: Vec<Container> = Vec::new();
    loop {
        parser.space();
        match *parser.data.get(parser.at)? {
            b'n' => parser.take(b"null")?,
            b't' => parser.take(b"true")?,
            b'f' => parser.take(b"false")?,
            b'"' => skip_json_string(parser)?,
            b'-' | b'0'..=b'9' => parser.skip_number()?,
            b'[' => {
                if open.len() + 1 >= MAX_DEPTH {
                    return None;
                }
                parser.at += 1;
                parser.space();
                if parser.take(b"]").is_none() {
                    open.push(Container::Array);
                    continue;
                }
            }
            b'{' => {
                if open.len() + 1 >= MAX_DEPTH {
                    return None;
                }
                parser.at += 1;
                parser.space();
                if parser.take(b"}").is_none() {
                    skip_json_key(parser)?;
                    open.push(Container::Object);
                    continue;
                }
            }
            _ => return None,
        }
        loop {
            let Some(&parent) = open.last() else {
                return Some(());
            };
            parser.space();
            let byte = *parser.data.get(parser.at)?;
            parser.at += 1;
            match (byte, parent) {
                (b',', Container::Array) => break,
                (b',', Container::Object) => {
                    skip_json_key(parser)?;
                    break;
                }
                (b']', Container::Array) | (b'}', Container::Object) => {
                    open.pop();
                }
                _ => return None,
            }
        }
    }
}

fn skip_json_key(parser: &mut Parser<'_>) -> Option<()> {
    parser.space();
    if parser.data.get(parser.at) != Some(&b'"') {
        return None;
    }
    skip_json_string(parser)?;
    parser.space();
    parser.take(b":")
}

fn skip_json_string(parser: &mut Parser<'_>) -> Option<()> {
    parser.at += 1;
    while let Some(&b) = parser.data.get(parser.at) {
        match b {
            b'"' => {
                parser.at += 1;
                return Some(());
            }
            0..=0x1F => return None,
            b'\\' => {
                let escape = *parser.data.get(parser.at + 1)?;
                parser.at += 2;
                match escape {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        parser.hex4(parser.at)?;
                        parser.at += 4;
                    }
                    _ => return None,
                }
            }
            _ => parser.at += 1,
        }
    }
    None
}

/// The outcome of reading the first JSON value of a payload, as Go's
/// `json.Decoder` reads it.
#[derive(Debug)]
pub enum First {
    /// No value could be read.
    Invalid,
    /// A value, and whether anything but whitespace follows it.
    Value(Value, bool),
}

pub fn first_value(data: &[u8]) -> First {
    let mut parser = Parser { data, at: 0 };
    match parser.value() {
        Some(value) => {
            parser.space();
            First::Value(value, parser.at < data.len())
        }
        None => First::Invalid,
    }
}

/// One whole JSON value, as `json.Unmarshal` requires.
pub fn whole_value(data: &[u8]) -> Option<Value> {
    match first_value(data) {
        First::Value(value, false) => Some(value),
        _ => None,
    }
}

/// Go's `foldName`: ASCII letters fold to upper case and every other rune to
/// the smallest rune of its simple fold orbit. Field names here are ASCII,
/// so only the long s (U+017F) and the Kelvin sign (U+212A) fold onto them.
fn fold(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            'a'..='z' => c.to_ascii_uppercase(),
            '\u{017F}' => 'S',
            '\u{212A}' => 'K',
            _ => c,
        })
        .collect()
}

/// The field a member name selects: an exact match first, then a folded one.
pub fn field<'a>(key: &str, names: &[&'a str]) -> Option<&'a str> {
    if let Some(name) = names.iter().find(|name| **name == key) {
        return Some(name);
    }
    let folded = fold(key);
    names.iter().find(|name| fold(name) == folded).copied()
}

#[derive(Debug)]
pub struct TypeError;

pub fn string(target: &mut String, value: Value) -> Result<(), TypeError> {
    match value {
        Value::Null => Ok(()),
        Value::String(text) => {
            *target = text;
            Ok(())
        }
        _ => Err(TypeError),
    }
}

pub fn int(target: &mut i64, value: Value) -> Result<(), TypeError> {
    match value {
        Value::Null => Ok(()),
        // strconv.ParseInt: an optional sign and decimal digits.
        Value::Number(text) => {
            *target = text.parse::<i64>().map_err(|_| TypeError)?;
            Ok(())
        }
        _ => Err(TypeError),
    }
}

pub fn uint16(target: &mut u16, value: Value) -> Result<(), TypeError> {
    match value {
        Value::Null => Ok(()),
        // strconv.ParseUint takes no sign, so even -0 is refused.
        Value::Number(text) if !text.starts_with('-') => {
            *target = text.parse::<u16>().map_err(|_| TypeError)?;
            Ok(())
        }
        _ => Err(TypeError),
    }
}

/// A Go slice: `null` empties it and a `null` element is the zero value.
pub fn slice<T: Default>(
    target: &mut Vec<T>,
    value: Value,
    element: fn(&mut T, Value) -> Result<(), TypeError>,
) -> Result<(), TypeError> {
    match value {
        Value::Null => {
            target.clear();
            Ok(())
        }
        Value::Array(items) => {
            target.clear();
            let mut result = Ok(());
            for item in items {
                let mut next = T::default();
                if element(&mut next, item).is_err() {
                    result = Err(TypeError);
                }
                target.push(next);
            }
            result
        }
        _ => Err(TypeError),
    }
}

/// The escape Go writes for each byte of invalid UTF-8.
const REPLACEMENT_ESCAPE: &[u8] = concat!("\\", "ufffd").as_bytes();

/// Go's `encodeState.string` with HTML escaping, over raw bytes.
pub fn write_string(out: &mut Vec<u8>, text: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let mut rest = text;
    while let Some(&byte) = rest.first() {
        if byte < 0x80 {
            match byte {
                b'\\' | b'"' => out.extend_from_slice(&[b'\\', byte]),
                0x08 => out.extend_from_slice(br"\b"),
                0x0C => out.extend_from_slice(br"\f"),
                b'\n' => out.extend_from_slice(br"\n"),
                b'\r' => out.extend_from_slice(br"\r"),
                b'\t' => out.extend_from_slice(br"\t"),
                b'<' | b'>' | b'&' | 0..=0x1F => out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 15) as usize],
                ]),
                _ => out.push(byte),
            }
            rest = &rest[1..];
            continue;
        }
        let prefix = &rest[..rest.len().min(4)];
        let decoded = match std::str::from_utf8(prefix) {
            Ok(text) => text.chars().next(),
            Err(error) if error.valid_up_to() > 0 => {
                std::str::from_utf8(&prefix[..error.valid_up_to()])
                    .ok()
                    .and_then(|text| text.chars().next())
            }
            Err(_) => None,
        };
        match decoded {
            None => {
                out.extend_from_slice(REPLACEMENT_ESCAPE);
                rest = &rest[1..];
            }
            Some(c @ ('\u{2028}' | '\u{2029}')) => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
                rest = &rest[c.len_utf8()..];
            }
            Some(c) => {
                out.extend_from_slice(&rest[..c.len_utf8()]);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(value: &[u8]) -> String {
        let mut out = Vec::new();
        write_string(&mut out, value);
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn strings_use_go_escapes() {
        assert_eq!(
            text(b"a<b>&\"\\"),
            r#""a%u003cb%u003e%u0026\"\\""#.replace('%', "\\")
        );
        assert_eq!(
            text(b"\x08\x0c\n\r\t\x01\x1f\x7f"),
            "\"\\b\\f\\n\\r\\t\\u0001\\u001f\x7f\""
        );
        assert_eq!(
            text("\u{2028}\u{2029}\u{e9}".as_bytes()),
            "\"%u2028%u2029\u{e9}\"".replace('%', "\\")
        );
        assert_eq!(
            text(b"\xff\xe2\x82A"),
            r#""%ufffd%ufffd%ufffdA""#.replace('%', "\\")
        );
    }

    fn parsed(data: &[u8]) -> Value {
        whole_value(data).expect("valid JSON")
    }

    #[test]
    fn invalid_text_becomes_replacement_characters() {
        let string = |data: &[u8]| match parsed(data) {
            Value::String(text) => text,
            other => panic!("{other:?}"),
        };
        assert_eq!(string(b"\"\xe2\x82A\""), "\u{fffd}\u{fffd}A");
        assert_eq!(string(br#""\ud800x""#), "\u{fffd}x");
        assert_eq!(string(br#""\ud800\u0041""#), "\u{fffd}A");
        assert_eq!(string(br#""\udc00\udc00""#), "\u{fffd}\u{fffd}");
        assert_eq!(string(br#""\ud83d\ude00""#), "\u{1f600}");
        assert_eq!(string(br#""\\ud800""#), "\\ud800");
    }

    #[test]
    fn syntax_follows_the_go_scanner() {
        for bad in [
            &b"01"[..],
            b"+1",
            b".5",
            b"1.",
            b"1e",
            b"\"\x01\"",
            b"\"\\x\"",
            b"[1,]",
            b"{\"a\"}",
            b"nul",
        ] {
            assert!(
                whole_value(bad).is_none(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(parsed(b"-0"), Value::Number("-0".into()));
        let deep = |n: usize| [vec![b'['; n], vec![b']'; n]].concat();
        assert!(whole_value(&deep(MAX_DEPTH)).is_some());
        assert!(whole_value(&deep(MAX_DEPTH + 1)).is_none());
        assert_eq!(
            parsed(br#"{"a":1,"A":2,"a":3}"#),
            Value::Object(vec![
                ("a".into(), Value::Number("1".into())),
                ("A".into(), Value::Number("2".into())),
                ("a".into(), Value::Number("3".into())),
            ])
        );
    }

    #[test]
    fn names_fold_as_go_does() {
        let names = ["user", "protocol"];
        assert_eq!(field("USER", &names), Some("user"));
        assert_eq!(field("u\u{017F}er", &names), Some("user"));
        assert_eq!(field("Protocol", &names), Some("protocol"));
        assert_eq!(field("us\u{e9}r", &names), None);
        assert_eq!(field("users", &names), None);
    }

    #[test]
    fn numbers_follow_go_integer_rules() {
        let parse = |data: &str| parsed(data.as_bytes());
        let mut target = 5i64;
        assert!(int(&mut target, parse("-0")).is_ok() && target == 0);
        assert!(int(&mut target, parse("1.0")).is_err());
        assert!(int(&mut target, parse("1e0")).is_err());
        assert!(int(&mut target, parse("9223372036854775808")).is_err());
        assert!(int(&mut target, parse("null")).is_ok() && target == 0);
        let mut small = 0u16;
        assert!(uint16(&mut small, parse("65535")).is_ok() && small == 65535);
        assert!(uint16(&mut small, parse("65536")).is_err());
        assert!(uint16(&mut small, parse("-1")).is_err());
        assert!(uint16(&mut small, parse("-0")).is_err());
        assert!(uint16(&mut small, parse("1.0")).is_err());
    }

    #[test]
    fn the_first_value_reports_trailing_data() {
        assert!(matches!(first_value(b"{} \n"), First::Value(_, false)));
        assert!(matches!(first_value(b"{}x"), First::Value(_, true)));
        assert!(matches!(first_value(b"{}{}"), First::Value(_, true)));
        assert!(matches!(first_value(b""), First::Invalid));
        assert!(matches!(first_value(b"{\"a\":"), First::Invalid));
        assert!(matches!(
            first_value(b" null"),
            First::Value(Value::Null, false)
        ));
    }
}
