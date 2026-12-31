//! The one digest (kernel.md, "One mechanism per noun"): RFC 8785 canonical JSON, then
//! SHA-256, written `sha256:` and 64 lowercase hex digits. The daemon and the client core
//! share this crate, and Go and Swift check the same vectors in
//! `testdata/digest-vectors.json`.
//!
//! A [`Digest`] is typed by what it covers, so a payload digest cannot be compared with a
//! schema digest:
//!
//! ```compile_fail
//! use sw_digest::{Payload, Schema, digest};
//! let payload = digest::<Payload>("{}").unwrap();
//! let schema = digest::<Schema>("{}").unwrap();
//! assert!(payload == schema);
//! ```
//!
//! The canonicaliser reads JSON itself rather than through `serde_json`: every number is an
//! IEEE 754 double, as RFC 8785 says, and a duplicate member, trailing data or a number past
//! the double range is refused.
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

mod canonical;
#[cfg(any(test, feature = "fuzz"))]
pub mod fuzz;

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::marker::PhantomData;
use std::str::FromStr;

use sha2::{Digest as _, Sha256};

pub use canonical::{CanonicalError, canonical_len, canonicalize, format_number};

const PREFIX: &str = "sha256:";

mod sealed {
    pub trait Sealed {}
}

/// What a [`Digest`] covers. The set is closed: each kind is one of the Generations or
/// identities the kernel names.
pub trait DigestKind: sealed::Sealed {
    /// The kind's name, for `Debug`.
    const NAME: &'static str;
}

macro_rules! kinds {
    ($($(#[$doc:meta])* $kind:ident),* $(,)?) => {$(
        $(#[$doc])*
        #[derive(Debug)]
        pub enum $kind {}
        impl sealed::Sealed for $kind {}
        impl DigestKind for $kind {
            const NAME: &'static str = stringify!($kind);
        }
    )*};
}

kinds! {
    /// An Intent's arguments: the payload digest its key binds.
    Payload,
    /// A schema document, or a store table's DDL and body schema.
    Schema,
    /// A View's fold specification: its projection Generation.
    Fold,
    /// A policy layer.
    Policy,
    /// An extension bundle.
    Bundle,
    /// A prompt.
    Prompt,
    /// The capability registry.
    Registry,
    /// A capability's recovery revision: what its interrupted work means (durability design,
    /// "Preserve meaning through an upgrade").
    Recovery,
}

/// The SHA-256 of a canonical JSON text, typed by what it covers. It displays and parses
/// as `sha256:<hex>`.
pub struct Digest<K: DigestKind> {
    bytes: [u8; 32],
    kind: PhantomData<fn() -> K>,
}

/// The [`Digest`] of a JSON text: SHA-256 over its canonical form.
pub fn digest<K: DigestKind>(text: &str) -> Result<Digest<K>, CanonicalError> {
    Ok(Digest::of_canonical(canonicalize(text)?.as_bytes()))
}

/// The [`Digest`] of a `serde_json::Value`: SHA-256 over its RFC 8785 canonical form,
/// streamed into the hasher without serialising the value to a JSON text first.
///
/// The canonical bytes and refusals match [`digest`] on the value's serialised text:
/// members sort by their names' UTF-16 code units, strings take minimal escapes, numbers
/// are IEEE 754 doubles in ECMAScript's shortest round-trip form, and nesting deeper than
/// 1000 is refused.
#[cfg(any(test, feature = "json"))]
pub fn digest_value<K: DigestKind>(value: &serde_json::Value) -> Result<Digest<K>, CanonicalError> {
    // ast-grep-ignore: no-hand-rolled-sha256 -- home(digest): streaming hash
    let mut hasher = Sha256::new();
    match write_value(value, &mut hasher, 0) {
        Ok(()) => {
            let bytes: [u8; 32] = hasher.finalize().into();
            Ok(Digest {
                bytes,
                kind: PhantomData,
            })
        }
        // The streaming walk cannot know the byte offset the canonical parser reports, so
        // only on this exceptional path re-run the text digest to return the identical error.
        Err(CanonicalError::TooDeep { .. }) => {
            digest::<K>(&serde_json::to_string(value).unwrap_or_default())
        }
        Err(err) => Err(err),
    }
}

#[cfg(any(test, feature = "json"))]
const MAX_DEPTH: usize = 1000;

#[cfg(any(test, feature = "json"))]
fn write_value(
    value: &serde_json::Value,
    out: &mut Sha256,
    depth: usize,
) -> Result<(), CanonicalError> {
    if depth > MAX_DEPTH {
        return Err(CanonicalError::TooDeep { at: 0 });
    }
    match value {
        serde_json::Value::Null => {
            out.update(b"null");
        }
        serde_json::Value::Bool(true) => {
            out.update(b"true");
        }
        serde_json::Value::Bool(false) => {
            out.update(b"false");
        }
        serde_json::Value::Number(number) => {
            let text = number.to_string();
            let x = match text.parse::<f64>() {
                Ok(x) if x.is_finite() => x,
                _ => return Err(CanonicalError::NotFinite { text }),
            };
            out.update(format_number(x)?.as_bytes());
        }
        serde_json::Value::String(text) => write_string(text, out),
        serde_json::Value::Array(items) => {
            out.update(b"[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.update(b",");
                }
                write_value(item, out, depth + 1)?;
            }
            out.update(b"]");
        }
        serde_json::Value::Object(members) => {
            // Members sort by their names' UTF-16 code units (RFC 8785 section 3.2.3).
            let mut sorted: Vec<(&str, &serde_json::Value)> = members
                .iter()
                .map(|(name, value)| (name.as_str(), value))
                .collect();
            sorted.sort_by(|a, b| cmp_utf16(a.0, b.0));
            out.update(b"{");
            for (i, (name, value)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.update(b",");
                }
                write_string(name, out);
                out.update(b":");
                write_value(value, out, depth + 1)?;
            }
            out.update(b"}");
        }
    }
    Ok(())
}

#[cfg(any(test, feature = "json"))]
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

#[cfg(any(test, feature = "json"))]
fn write_string(s: &str, out: &mut Sha256) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.update(b"\"");
    for c in s.chars() {
        match c {
            '"' => out.update(b"\\\""),
            '\\' => out.update(b"\\\\"),
            '\u{8}' => out.update(b"\\b"),
            '\u{c}' => out.update(b"\\f"),
            '\n' => out.update(b"\\n"),
            '\r' => out.update(b"\\r"),
            '\t' => out.update(b"\\t"),
            c if u32::from(c) < 0x20 => {
                let byte = u32::from(c) as usize;
                out.update(b"\\u00");
                out.update([HEX[byte >> 4], HEX[byte & 15]]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.update(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.update(b"\"");
}

/// The 32-byte SHA-256 digest of raw `bytes`.
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The SHA-256 digest of raw `bytes` as 64 lowercase hex digits.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in sha256_bytes(bytes) {
        use fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

impl<K: DigestKind> Digest<K> {
    fn of_canonical(canonical: &[u8]) -> Self {
        Self {
            bytes: sha256_bytes(canonical),
            kind: PhantomData,
        }
    }

    /// The 32 bytes of the SHA-256.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl<K: DigestKind> fmt::Display for Digest<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(PREFIX)?;
        self.bytes
            .iter()
            .try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl<K: DigestKind> fmt::Debug for Digest<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest<{}>({self})", K::NAME)
    }
}

/// Why a text is not a `sha256:<hex>` digest.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseDigestError {
    #[error("a digest starts with {PREFIX}")]
    Prefix,
    #[error("a digest has 64 lowercase hex digits after {PREFIX}")]
    Hex,
}

impl<K: DigestKind> FromStr for Digest<K> {
    type Err = ParseDigestError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let hex = text
            .strip_prefix(PREFIX)
            .ok_or(ParseDigestError::Prefix)?
            .as_bytes();
        if hex.len() != 64 {
            return Err(ParseDigestError::Hex);
        }
        let nibble = |c: u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(ParseDigestError::Hex),
        };
        let mut bytes = [0u8; 32];
        let (pairs, _) = hex.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            *byte = nibble(*high)? << 4 | nibble(*low)?;
        }
        Ok(Self {
            bytes,
            kind: PhantomData,
        })
    }
}

impl<K: DigestKind> Clone for Digest<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: DigestKind> Copy for Digest<K> {}

impl<K: DigestKind> PartialEq for Digest<K> {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl<K: DigestKind> Eq for Digest<K> {}

impl<K: DigestKind> PartialOrd for Digest<K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<K: DigestKind> Ord for Digest<K> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl<K: DigestKind> Hash for Digest<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_displays_and_parses_as_its_contract_form() {
        let d =
            digest::<Payload>(r#"{"resource_generation":14,"machine":"apple/int-9313"}"#).unwrap();
        let text = d.to_string();
        assert_eq!(
            text,
            "sha256:c75e6665dda471c417a3faa146e8ba92c2cdcdaacb2d59890a3f03e908df42a8"
        );
        assert_eq!(text.parse::<Digest<Payload>>().unwrap(), d);
        assert_eq!(
            format!("{d:?}"),
            format!("Digest<Payload>({text})"),
            "Debug names the kind"
        );
    }

    #[test]
    fn only_the_contract_form_parses() {
        let good = digest::<Schema>("{}").unwrap().to_string();
        for (text, want) in [
            ("sha256:short".to_string(), ParseDigestError::Hex),
            ("sha256:ABC".to_string(), ParseDigestError::Hex),
            (good.to_uppercase(), ParseDigestError::Prefix),
            (format!("md5:{}", &good[7..]), ParseDigestError::Prefix),
            (format!("{good}0"), ParseDigestError::Hex),
            (
                format!("sha256:{}", good[7..].to_uppercase()),
                ParseDigestError::Hex,
            ),
        ] {
            assert_eq!(text.parse::<Digest<Schema>>(), Err(want), "{text}");
        }
    }

    #[test]
    fn sha256_helpers_match_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(sha256_bytes(b"abc")[0..4], [0xba, 0x78, 0x16, 0xbf]);
    }

    #[test]
    fn whitespace_and_member_order_do_not_change_a_digest() {
        let a = digest::<Fold>(r#"{"b":[1,2],"a":"x"}"#).unwrap();
        let b = digest::<Fold>(" { \"a\" : \"x\" , \"b\" : [ 1.0 , 2e0 ] } ").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn digest_value_matches_digest_of_serialised_text_byte_for_byte() {
        use serde_json::{Value, json};

        let mut values: Vec<Value> = vec![
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            json!([]),
            json!({}),
            json!([
                1,
                -1,
                0,
                1.0,
                1.5,
                -0.0,
                1e21,
                1e-7,
                0.000001,
                5e-324,
                f64::MAX
            ]),
            json!({"b": [1, 2], "a": "x", "nested": {"z": null, "y": true, "x": false}}),
            json!({"arguments": {"machine": "local/int-1", "force": false}, "capability": "machine.start.v1"}),
            // UTF-16 code unit order differs from scalar/UTF-8 order here: the emoji's
            // surrogate starts with 0xD83D, before U+E000.
            json!({"a": 1, "\u{e000}": 2, "😀": 3}),
            json!({"é": "héllo", "😀": "😀", "escapes": "\"\\/\u{8}\u{c}\n\r\t"}),
            json!({"control": "\u{0}\u{1f}\u{7f}", "line": "a\u{2028}b", "tab": "\t"}),
            json!({"array": [{"b": [1, {"z": "last", "a": "first"}]}, "x", null, false]}),
            json!({"empty_object": {}, "empty_array": [], "zero": 0, "neg_zero": -0.0}),
            json!({"big_u64": u64::MAX, "min_i64": i64::MIN, "max_i64": i64::MAX}),
        ];
        // Exactly at the nesting limit: 1000 arrays around null.
        let mut at_limit = Value::Null;
        for _ in 0..1000 {
            at_limit = Value::Array(vec![at_limit]);
        }
        values.push(at_limit);

        for value in values {
            let text = serde_json::to_string(&value).unwrap();
            let by_value = digest_value::<Payload>(&value).unwrap();
            let by_text = digest::<Payload>(&text).unwrap();
            assert_eq!(by_value, by_text, "{text}");
            assert_eq!(
                digest_value::<Fold>(&value),
                digest::<Fold>(&text),
                "{text}"
            );
            assert_eq!(
                digest_value::<Schema>(&value),
                digest::<Schema>(&text),
                "{text}"
            );
        }
    }

    #[test]
    fn digest_value_refuses_nesting_past_the_limit_like_digest() {
        let mut value = serde_json::Value::Null;
        for _ in 0..=1000 {
            value = serde_json::Value::Array(vec![value]);
        }
        let text = serde_json::to_string(&value).unwrap();
        let via_value = digest_value::<Payload>(&value);
        let via_text = digest::<Payload>(&text);
        assert_eq!(via_value, via_text);
    }
}
