//! Small helpers for the protocol v2 codecs: an object writer over [`json::write_string`] and
//! a member reader over a parsed [`Value`]. Version 2 matches member names exactly (no Go case
//! folding). Requests refuse unknown members, so a misspelt field fails loudly; responses
//! ignore them, so a newer guest can add fields.

use std::collections::BTreeMap;
use std::fmt;

use crate::json::{self, Value};

/// Why a v2 payload could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DecodeError {}

fn error(message: impl Into<String>) -> DecodeError {
    DecodeError(message.into())
}

/// Parses one whole JSON value.
pub fn parse(data: &[u8]) -> Result<Value, DecodeError> {
    json::whole_value(data).ok_or_else(|| error("payload is not one JSON value"))
}

/// Writes one JSON object, members in call order.
#[derive(Debug)]
pub struct ObjectWriter {
    out: Vec<u8>,
    empty: bool,
}

impl Default for ObjectWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl ObjectWriter {
    pub fn new() -> Self {
        Self {
            out: vec![b'{'],
            empty: true,
        }
    }

    fn key(&mut self, name: &str) -> &mut Vec<u8> {
        if !self.empty {
            self.out.push(b',');
        }
        self.empty = false;
        json::write_string(&mut self.out, name.as_bytes());
        self.out.push(b':');
        &mut self.out
    }

    pub fn str(&mut self, name: &str, value: &str) -> &mut Self {
        let out = self.key(name);
        json::write_string(out, value.as_bytes());
        self
    }

    pub fn opt_str(&mut self, name: &str, value: Option<&str>) -> &mut Self {
        if let Some(value) = value {
            self.str(name, value);
        }
        self
    }

    pub fn u64(&mut self, name: &str, value: u64) -> &mut Self {
        self.key(name)
            .extend_from_slice(value.to_string().as_bytes());
        self
    }

    pub fn opt_u64(&mut self, name: &str, value: Option<u64>) -> &mut Self {
        if let Some(value) = value {
            self.u64(name, value);
        }
        self
    }

    pub fn i64(&mut self, name: &str, value: i64) -> &mut Self {
        self.key(name)
            .extend_from_slice(value.to_string().as_bytes());
        self
    }

    pub fn bool(&mut self, name: &str, value: bool) -> &mut Self {
        self.key(name)
            .extend_from_slice(if value { b"true" } else { b"false" });
        self
    }

    /// A member whose value is already encoded JSON.
    pub fn raw(&mut self, name: &str, value: &[u8]) -> &mut Self {
        self.key(name).extend_from_slice(value);
        self
    }

    pub fn strs(&mut self, name: &str, values: &[String]) -> &mut Self {
        let encoded = array(values, |value| {
            let mut out = Vec::new();
            json::write_string(&mut out, value.as_bytes());
            out
        });
        self.raw(name, &encoded)
    }

    pub fn map(&mut self, name: &str, values: &BTreeMap<String, String>) -> &mut Self {
        let mut object = ObjectWriter::new();
        for (key, value) in values {
            object.str(key, value);
        }
        let encoded = object.finish();
        self.raw(name, &encoded)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.out);
        out.push(b'}');
        out
    }
}

/// A JSON array of `items`, each encoded by `encode`.
pub fn array<T>(items: &[T], encode: impl Fn(&T) -> Vec<u8>) -> Vec<u8> {
    let mut out = vec![b'['];
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&encode(item));
    }
    out.push(b']');
    out
}

/// The members of one JSON object, taken by name.
#[derive(Debug)]
pub struct Members {
    context: &'static str,
    members: Vec<(String, Value)>,
}

impl Members {
    /// The members of `value`, which must be an object (`null` reads as an empty one).
    pub fn new(value: Value, context: &'static str) -> Result<Self, DecodeError> {
        match value {
            Value::Object(members) => Ok(Self { context, members }),
            Value::Null => Ok(Self {
                context,
                members: Vec::new(),
            }),
            _ => Err(error(format!("{context} must be a JSON object"))),
        }
    }

    /// Removes member `name`; a later duplicate wins. `null` reads as absent.
    pub fn take(&mut self, name: &str) -> Option<Value> {
        let mut found = None;
        self.members.retain_mut(|(key, value)| {
            if key == name {
                found = Some(std::mem::replace(value, Value::Null));
                false
            } else {
                true
            }
        });
        found.filter(|value| *value != Value::Null)
    }

    fn wrong(&self, name: &str, kind: &str) -> DecodeError {
        error(format!("{}.{name} must be {kind}", self.context))
    }

    pub fn str(&mut self, name: &str) -> Result<Option<String>, DecodeError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => Err(self.wrong(name, "a string")),
        }
    }

    pub fn string(&mut self, name: &str) -> Result<String, DecodeError> {
        Ok(self.str(name)?.unwrap_or_default())
    }

    pub fn u64(&mut self, name: &str) -> Result<Option<u64>, DecodeError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Number(text)) => text
                .parse::<u64>()
                .map(Some)
                .map_err(|_| self.wrong(name, "a non-negative integer")),
            Some(_) => Err(self.wrong(name, "a non-negative integer")),
        }
    }

    pub fn i64(&mut self, name: &str) -> Result<Option<i64>, DecodeError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Number(text)) => text
                .parse::<i64>()
                .map(Some)
                .map_err(|_| self.wrong(name, "an integer")),
            Some(_) => Err(self.wrong(name, "an integer")),
        }
    }

    pub fn bool(&mut self, name: &str) -> Result<Option<bool>, DecodeError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Bool(flag)) => Ok(Some(flag)),
            Some(_) => Err(self.wrong(name, "a boolean")),
        }
    }

    pub fn flag(&mut self, name: &str) -> Result<bool, DecodeError> {
        Ok(self.bool(name)?.unwrap_or(false))
    }

    pub fn array(&mut self, name: &str) -> Result<Vec<Value>, DecodeError> {
        match self.take(name) {
            None => Ok(Vec::new()),
            Some(Value::Array(items)) => Ok(items),
            Some(_) => Err(self.wrong(name, "an array")),
        }
    }

    pub fn strs(&mut self, name: &str) -> Result<Option<Vec<String>>, DecodeError> {
        match self.take(name) {
            None => Ok(None),
            Some(Value::Array(items)) => items
                .into_iter()
                .map(|item| match item {
                    Value::String(text) => Ok(text),
                    _ => Err(self.wrong(name, "an array of strings")),
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
            Some(_) => Err(self.wrong(name, "an array of strings")),
        }
    }

    pub fn map(&mut self, name: &str) -> Result<BTreeMap<String, String>, DecodeError> {
        match self.take(name) {
            None => Ok(BTreeMap::new()),
            // Inserted in order, so a later duplicate wins as in a collect, without the sort a
            // collected map brings into the guest binary.
            Some(Value::Object(members)) => {
                let mut map = BTreeMap::new();
                for (key, value) in members {
                    match value {
                        Value::String(text) => map.insert(key, text),
                        _ => return Err(self.wrong(name, "an object of strings")),
                    };
                }
                Ok(map)
            }
            Some(_) => Err(self.wrong(name, "an object of strings")),
        }
    }

    /// Refuses any member not taken, as a request decoder does.
    pub fn deny_unknown(self) -> Result<(), DecodeError> {
        match self.members.first() {
            None => Ok(()),
            Some((key, _)) => Err(error(format!("{}: unknown field {key:?}", self.context))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_and_members_round_trip() {
        let mut env = BTreeMap::new();
        env.insert("A".to_owned(), "1".to_owned());
        let encoded = ObjectWriter::new()
            .str("s", "x<y")
            .u64("n", 7)
            .i64("i", -2)
            .bool("b", true)
            .strs("list", &["a".into(), "b".into()])
            .map("env", &env)
            .opt_str("absent", None)
            .finish();
        let mut members = Members::new(parse(&encoded).unwrap(), "test").unwrap();
        assert_eq!(members.string("s").unwrap(), "x<y");
        assert_eq!(members.u64("n").unwrap(), Some(7));
        assert_eq!(members.i64("i").unwrap(), Some(-2));
        assert!(members.flag("b").unwrap());
        assert_eq!(members.strs("list").unwrap().unwrap(), ["a", "b"]);
        assert_eq!(members.map("env").unwrap(), env);
        assert_eq!(members.str("absent").unwrap(), None);
        members.deny_unknown().unwrap();
    }

    #[test]
    fn members_refuse_wrong_types_and_unknown_fields() {
        let mut members = Members::new(parse(br#"{"n":-1,"x":1}"#).unwrap(), "req").unwrap();
        assert_eq!(
            members.u64("n").unwrap_err().0,
            "req.n must be a non-negative integer"
        );
        assert!(members.deny_unknown().unwrap_err().0.contains("\"x\""));
        assert!(Members::new(Value::Bool(true), "req").is_err());
        let mut nulls = Members::new(parse(br#"{"a":null}"#).unwrap(), "req").unwrap();
        assert_eq!(nulls.str("a").unwrap(), None);
    }
}
