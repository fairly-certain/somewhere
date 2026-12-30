//! Runtime-free closed identifier grammars shared across kernel, config, families, and clients.
#![cfg_attr(
    not(test),
    deny(
        clippy::wildcard_enum_match_arm,
        clippy::expect_used,
        clippy::indexing_slicing
    )
)]
#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "tests: the ast-grep rule no-real-time-in-tests holds them to the time rule"
    )
)]

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Why a string is not a valid [`ContextId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContextIdError {
    #[error("a context id cannot be empty")]
    Empty,
    #[error("a context id is at most 63 bytes, got {len}")]
    TooLong { len: usize },
    #[error("a context id must start and end with [a-z0-9] and contain only [a-z0-9-]: {value:?}")]
    InvalidCharacters { value: String },
}

/// A validated Context identifier: 1 to 63 ASCII bytes matching `[a-z0-9]([a-z0-9-]*[a-z0-9])?`.
///
/// The restricted character set (no `:`, `/`, whitespace, or uppercase) guarantees that
/// `ctx:<context>/<suffix>` is injective and unambiguous against unprefixed default keys.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct ContextId(String);

impl ContextId {
    /// The canonical default Context spelling.
    pub const DEFAULT_STR: &'static str = "default";

    /// Maximum byte length of a Context identifier (DNS label length).
    pub const MAX_LEN: usize = 63;

    /// Constructs a validated `ContextId`.
    pub fn new(raw: impl Into<String>) -> Result<Self, ContextIdError> {
        Self::try_from(raw.into())
    }

    /// Returns the default Context (`"default"`).
    pub fn default_context() -> Self {
        Self(Self::DEFAULT_STR.to_owned())
    }

    /// Returns `true` when this is the default Context (`"default"`).
    pub fn is_default(&self) -> bool {
        self.0 == Self::DEFAULT_STR
    }

    /// Returns the underlying Context identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Scopes `suffix` under this Context: unchanged for `"default"`, or
    /// `ctx:<context>/<suffix>` for any non-default Context.
    pub fn scoped(&self, suffix: &str) -> String {
        if self.is_default() {
            suffix.to_owned()
        } else {
            format!("ctx:{}/{suffix}", self.0)
        }
    }

    fn validate(raw: &str) -> Result<(), ContextIdError> {
        let bytes = raw.as_bytes();
        let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
            return Err(ContextIdError::Empty);
        };
        if bytes.len() > Self::MAX_LEN {
            return Err(ContextIdError::TooLong { len: bytes.len() });
        }
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let valid_body = bytes.iter().all(|&b| is_alnum(b) || b == b'-');
        if !is_alnum(first) || !is_alnum(last) || !valid_body {
            return Err(ContextIdError::InvalidCharacters {
                value: raw.to_owned(),
            });
        }
        Ok(())
    }
}

impl Default for ContextId {
    fn default() -> Self {
        Self::default_context()
    }
}

impl fmt::Display for ContextId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ContextId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<ContextId> for String {
    fn from(value: ContextId) -> String {
        value.0
    }
}

impl FromStr for ContextId {
    type Err = ContextIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl TryFrom<&str> for ContextId {
    type Error = ContextIdError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl TryFrom<String> for ContextId {
    type Error = ContextIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::validate(&value)?;
        Ok(Self(value))
    }
}

impl Serialize for ContextId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ContextId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

/// Why a string is not a valid client/wire [`IntentKey`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidKey {
    #[error("an Intent key cannot be empty")]
    Empty,
    #[error("an Intent key is at most 128 bytes, got {len}")]
    TooLong { len: usize },
    #[error("an Intent key must start with [A-Za-z0-9] and contain only [A-Za-z0-9._-]: {value:?}")]
    InvalidCharacters { value: String },
}

/// A validated client/wire Intent key: 1 to 128 ASCII bytes starting with `[A-Za-z0-9]` and
/// containing only `[A-Za-z0-9._-]`.
///
/// Safe across both the daemon HTTP wire and local file paths. (Internal kernel child keys in
/// `sw-kernel-types` enforce only the `1..=128` length bound so legacy internal keys such as
/// `cleanup:0` continue to load.)
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
#[repr(transparent)]
pub struct IntentKey(String);

impl IntentKey {
    /// Maximum length of an Intent key.
    pub const MAX: usize = 128;

    /// Constructs a validated `IntentKey`.
    pub fn new(key: impl Into<String>) -> Result<Self, InvalidKey> {
        let key = key.into();
        Self::validate(&key)?;
        Ok(Self(key))
    }

    /// Returns `true` when `key` satisfies the `IntentKey` grammar without allocating.
    pub fn is_valid_str(key: &str) -> bool {
        Self::validate_bytes(key.as_bytes()).is_ok()
    }

    /// Returns the underlying Intent key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn validate_bytes(bytes: &[u8]) -> Result<(), ()> {
        let Some(&first) = bytes.first() else {
            return Err(());
        };
        if bytes.len() > Self::MAX || !first.is_ascii_alphanumeric() {
            return Err(());
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(());
        }
        Ok(())
    }

    fn validate(raw: &str) -> Result<(), InvalidKey> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() {
            return Err(InvalidKey::Empty);
        }
        if bytes.len() > Self::MAX {
            return Err(InvalidKey::TooLong { len: bytes.len() });
        }
        Self::validate_bytes(bytes).map_err(|()| InvalidKey::InvalidCharacters {
            value: raw.to_owned(),
        })
    }
}

impl AsRef<str> for IntentKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for IntentKey {
    type Err = InvalidKey;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_from(s)
    }
}

impl TryFrom<&str> for IntentKey {
    type Error = InvalidKey;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::validate(value)?;
        Ok(Self(value.to_owned()))
    }
}

impl TryFrom<String> for IntentKey {
    type Error = InvalidKey;

    fn try_from(key: String) -> Result<Self, InvalidKey> {
        Self::new(key)
    }
}

impl From<IntentKey> for String {
    fn from(key: IntentKey) -> String {
        key.0
    }
}

impl fmt::Display for IntentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a name cannot be an identity label.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} {value:?} must be 1 to 64 characters of a-z, 0-9, '-', '_' and '.'")]
pub struct InvalidIdentity {
    pub what: &'static str,
    pub value: String,
}

fn check_identity(what: &'static str, value: &str) -> Result<(), InvalidIdentity> {
    let bytes = value.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 64
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        });
    if ok {
        Ok(())
    } else {
        Err(InvalidIdentity {
            what,
            value: value.to_owned(),
        })
    }
}

macro_rules! identity_label {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        #[repr(transparent)]
        pub struct $name(String);

        impl $name {
            /// Maximum byte length of this identifier.
            pub const MAX: usize = 64;

            /// Constructs a validated identifier.
            pub fn new(value: impl Into<String>) -> Result<Self, InvalidIdentity> {
                let value = value.into();
                check_identity($what, &value)?;
                Ok(Self(value))
            }

            /// Returns the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = InvalidIdentity;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_from(s)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = InvalidIdentity;

            fn try_from(value: &str) -> Result<Self, InvalidIdentity> {
                check_identity($what, value)?;
                Ok(Self(value.to_owned()))
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidIdentity;

            fn try_from(value: String) -> Result<Self, InvalidIdentity> {
                Self::new(value)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

identity_label!(
    /// A machine label: 1 to 64 bytes of `a-z`, `0-9`, `-`, `_`, and `.`.
    MachineLabel,
    "a machine label"
);
identity_label!(
    /// A provider kind: `fake`, `firecracker`, `apple`.
    ProviderKind,
    "a provider kind"
);
identity_label!(
    /// A configured provider instance's ID, unique on its daemon.
    InstanceId,
    "a provider instance ID"
);

/// Returns `true` when `label` is a valid RFC 1035/1123 DNS label: 1 to 63 ASCII bytes of
/// `[A-Za-z0-9-]`, neither starting nor ending with `-`.
pub fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_hex_literal_label(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    lower
        .strip_prefix("0x")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_numeric_or_hex_label(label: &str) -> bool {
    (!label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())) || is_hex_literal_label(label)
}

/// Returns `true` when `host` is a valid multi-label ASCII DNS hostname (at most 253 bytes,
/// no trailing dot, no IP literals, and no all-numeric or numeric/hex TLD).
pub fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') || !host.contains('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host.split('.').any(|l| !is_valid_dns_label(l)) {
        return false;
    }
    let Some(tld) = host.rsplit('.').next() else {
        return false;
    };
    if is_numeric_or_hex_label(tld) {
        return false;
    }
    if host.split('.').all(is_numeric_or_hex_label) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use serde::de::IntoDeserializer;
    use serde::de::value::{Error as DeError, StrDeserializer};

    use super::*;

    fn roundtrip_str<T>(value: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        struct StringSerializer;

        impl serde::Serializer for StringSerializer {
            type Ok = String;
            type Error = serde::de::value::Error;
            type SerializeSeq = serde::ser::Impossible<String, Self::Error>;
            type SerializeTuple = serde::ser::Impossible<String, Self::Error>;
            type SerializeTupleStruct = serde::ser::Impossible<String, Self::Error>;
            type SerializeTupleVariant = serde::ser::Impossible<String, Self::Error>;
            type SerializeMap = serde::ser::Impossible<String, Self::Error>;
            type SerializeStruct = serde::ser::Impossible<String, Self::Error>;
            type SerializeStructVariant = serde::ser::Impossible<String, Self::Error>;

            fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
                Ok(v.to_owned())
            }
            fn serialize_bool(self, _: bool) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_i8(self, _: i8) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_i16(self, _: i16) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_i32(self, _: i32) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_i64(self, _: i64) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_u8(self, _: u8) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_u16(self, _: u16) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_u32(self, _: u32) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_u64(self, _: u64) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_f32(self, _: f32) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_f64(self, _: f64) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_char(self, _: char) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_bytes(self, _: &[u8]) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_some<U: ?Sized + Serialize>(self, _: &U) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_unit_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
            ) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_newtype_struct<U: ?Sized + Serialize>(
                self,
                _: &'static str,
                value: &U,
            ) -> Result<Self::Ok, Self::Error> {
                value.serialize(self)
            }
            fn serialize_newtype_variant<U: ?Sized + Serialize>(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: &U,
            ) -> Result<Self::Ok, Self::Error> {
                unreachable!()
            }
            fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
                unreachable!()
            }
            fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
                unreachable!()
            }
            fn serialize_tuple_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> Result<Self::SerializeTupleStruct, Self::Error> {
                unreachable!()
            }
            fn serialize_tuple_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> Result<Self::SerializeTupleVariant, Self::Error> {
                unreachable!()
            }
            fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
                unreachable!()
            }
            fn serialize_struct(
                self,
                _: &'static str,
                _: usize,
            ) -> Result<Self::SerializeStruct, Self::Error> {
                unreachable!()
            }
            fn serialize_struct_variant(
                self,
                _: &'static str,
                _: u32,
                _: &'static str,
                _: usize,
            ) -> Result<Self::SerializeStructVariant, Self::Error> {
                unreachable!()
            }
        }

        let encoded = value.serialize(StringSerializer).unwrap();
        let de: StrDeserializer<'_, DeError> = encoded.as_str().into_deserializer();
        T::deserialize(de).unwrap()
    }

    fn de_str<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, DeError> {
        let de: StrDeserializer<'_, DeError> = raw.into_deserializer();
        T::deserialize(de)
    }

    #[test]
    fn context_id_accepts_valid_labels_and_rejects_divergent_ones() {
        assert_eq!(ContextId::default().as_str(), "default");
        assert!(ContextId::default().is_default());
        assert_eq!(ContextId::default_context(), ContextId::default());

        for valid in ["default", "work", "pr-42", "a", "0", &"a".repeat(63)] {
            let parsed: ContextId = valid.parse().expect("valid context id");
            assert_eq!(parsed.as_str(), valid);
            assert_eq!(ContextId::try_from(valid).unwrap(), parsed);
            assert_eq!(ContextId::try_from(valid.to_owned()).unwrap(), parsed);
            assert_eq!(roundtrip_str(&parsed), parsed);
        }

        // Regression tests for former client/config divergence (Bug #10).
        for invalid in [
            "",
            "work_ctx",
            "Work",
            "DEFAULT",
            "-bad",
            "bad-",
            "-",
            "a:b",
            "a/b",
            "a b",
            "a_b",
            "a.b",
            &"a".repeat(64),
        ] {
            let err = invalid
                .parse::<ContextId>()
                .expect_err(&format!("expected invalid context id: {invalid:?}"));
            match invalid {
                "" => assert_eq!(err, ContextIdError::Empty),
                s if s.len() > 63 => assert_eq!(err, ContextIdError::TooLong { len: s.len() }),
                _ => assert!(matches!(err, ContextIdError::InvalidCharacters { .. })),
            }
            assert!(
                de_str::<ContextId>(invalid).is_err(),
                "expected deserialization failure for {invalid:?}"
            );
        }
    }

    #[test]
    fn context_id_scoped_matches_kernel_semantics() {
        assert_eq!(ContextId::default().scoped("root:a@mac"), "root:a@mac");
        let work: ContextId = "work".parse().unwrap();
        assert!(!work.is_default());
        assert_eq!(work.scoped("root:a@mac"), "ctx:work/root:a@mac");
    }

    #[test]
    fn intent_key_enforces_bounds_and_character_set() {
        for valid in [
            "a",
            "0",
            "Mac-app_7f3e2c1a.start-int-9313",
            &"k".repeat(128),
        ] {
            assert!(IntentKey::is_valid_str(valid), "expected valid: {valid:?}");
            let key = IntentKey::new(valid).expect("valid intent key");
            assert_eq!(key.as_str(), valid);
            assert_eq!(roundtrip_str(&key), key);
        }

        for invalid in [
            "",
            "-bad",
            "_bad",
            ".bad",
            "a/b",
            "a:b",
            "has space",
            &"k".repeat(129),
        ] {
            assert!(
                !IntentKey::is_valid_str(invalid),
                "expected invalid: {invalid:?}"
            );
            assert!(
                IntentKey::new(invalid).is_err(),
                "expected invalid: {invalid:?}"
            );
            assert!(
                de_str::<IntentKey>(invalid).is_err(),
                "expected deserialization rejection for {invalid:?}"
            );
        }
    }

    #[test]
    fn identity_labels_validate_bounds_and_charset() {
        for valid in ["apple", "boat-eu", "local_1.v2", &"x".repeat(64)] {
            assert_eq!(MachineLabel::new(valid).unwrap().as_str(), valid);
            assert_eq!(ProviderKind::new(valid).unwrap().as_str(), valid);
            assert_eq!(InstanceId::new(valid).unwrap().as_str(), valid);
        }
        for invalid in ["", "Apple", "a/b", "has space", &"x".repeat(65)] {
            assert!(MachineLabel::new(invalid).is_err(), "{invalid:?}");
            assert!(ProviderKind::new(invalid).is_err(), "{invalid:?}");
            assert!(InstanceId::new(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn dns_labels_and_hostnames_reject_ip_literals_and_invalid_labels() {
        for label in ["a", "0", "api-1", "Example", &"a".repeat(63)] {
            assert!(is_valid_dns_label(label), "valid label: {label:?}");
        }
        for bad in ["", "-a", "a-", "a_b", "a.b", &"a".repeat(64)] {
            assert!(!is_valid_dns_label(bad), "invalid label: {bad:?}");
        }

        for host in [
            "api.example.com",
            "acct--forge-modal-bridge-api.us-east.modal.run",
            "App.Modal.Run",
        ] {
            assert!(is_valid_dns_hostname(host), "valid host: {host:?}");
        }
        for bad in [
            "",
            "localhost",
            "app.modal.run.",
            "127.0.0.1",
            "127.1",
            "::1",
            "0x7f.0.0.1",
            "0x7f000001",
            "0177.0.0.1",
            "2130706433",
            "foo.123",
            "foo.0x1f",
            "-bad.example.com",
            "bad-.example.com",
            "bad_label.example.com",
            &format!("{}.com", "a".repeat(64)),
            &format!(
                "{}.{}.{}.{}.com",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(63)
            ),
        ] {
            assert!(!is_valid_dns_hostname(bad), "invalid host: {bad:?}");
        }
    }
}
