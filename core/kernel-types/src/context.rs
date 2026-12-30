//! Validated Context identifiers (`ContextId`).
//!
//! Every admitted Operation binds an immutable `ContextId` at Stage 1 (`Admit`) and inherits
//! it across child Operations. The default Context (`"default"`) omits its prefix in storage
//! keys and wire payloads so existing stores and snapshots stay unchanged, while non-default
//! Contexts scope storage keys injectively via `ctx:<context>/<suffix>`.

use std::fmt;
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
pub struct ContextId(sw_ident::ContextId);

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
        Self(sw_ident::ContextId::default_context())
    }

    /// Returns `true` when this is the default Context (`"default"`).
    pub fn is_default(&self) -> bool {
        self.0.is_default()
    }

    /// Returns the underlying Context identifier string.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Scopes `suffix` under this Context: unchanged for `"default"`, or
    /// `ctx:<context>/<suffix>` for any non-default Context.
    pub fn scoped(&self, suffix: &str) -> String {
        self.0.scoped(suffix)
    }

    fn map_err(err: sw_ident::ContextIdError) -> ContextIdError {
        match err {
            sw_ident::ContextIdError::Empty => ContextIdError::Empty,
            sw_ident::ContextIdError::TooLong { len } => ContextIdError::TooLong { len },
            sw_ident::ContextIdError::InvalidCharacters { value } => {
                ContextIdError::InvalidCharacters { value }
            }
        }
    }
}

impl Default for ContextId {
    fn default() -> Self {
        Self::default_context()
    }
}

impl fmt::Display for ContextId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for ContextId {
    fn as_ref(&self) -> &str {
        self.as_str()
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
        sw_ident::ContextId::try_from(value)
            .map(Self)
            .map_err(Self::map_err)
    }
}

impl TryFrom<String> for ContextId {
    type Error = ContextIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        sw_ident::ContextId::try_from(value)
            .map(Self)
            .map_err(Self::map_err)
    }
}

impl Serialize for ContextId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ContextId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

const _: () = assert!(ContextId::MAX_LEN == sw_ident::ContextId::MAX_LEN);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_id_accepts_valid_labels_and_rejects_invalid_ones() {
        assert_eq!(ContextId::default().as_str(), "default");
        assert!(ContextId::default().is_default());
        assert_eq!(ContextId::default_context(), ContextId::default());

        for valid in ["default", "work", "pr-42", "a", "0", &"a".repeat(63)] {
            let parsed: ContextId = valid.parse().expect("valid context id");
            assert_eq!(parsed.as_str(), valid);
            assert_eq!(ContextId::try_from(valid).unwrap(), parsed);
            assert_eq!(ContextId::try_from(valid.to_owned()).unwrap(), parsed);
            let encoded = serde_json::to_string(&parsed).unwrap();
            let decoded: ContextId = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, parsed);
        }

        for invalid in [
            "",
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
            assert!(
                invalid.parse::<ContextId>().is_err(),
                "expected invalid: {invalid:?}"
            );
            assert!(
                ContextId::try_from(invalid).is_err(),
                "expected invalid: {invalid:?}"
            );
            let json = serde_json::to_string(invalid).unwrap();
            assert!(
                serde_json::from_str::<ContextId>(&json).is_err(),
                "expected JSON deserialization failure for {invalid:?}"
            );
        }
    }

    #[test]
    fn context_id_scoped_is_zero_migration_for_default_and_prefixed_otherwise() {
        let default = ContextId::default();
        assert_eq!(default.scoped("root:example@mac"), "root:example@mac");
        assert_eq!(default.scoped("ws:machine#repo"), "ws:machine#repo");

        let work: ContextId = "work".parse().unwrap();
        assert!(!work.is_default());
        assert_eq!(work.scoped("root:example@mac"), "ctx:work/root:example@mac");
        assert_eq!(work.scoped("ws:machine#repo"), "ctx:work/ws:machine#repo");
    }
}
