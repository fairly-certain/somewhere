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
}
