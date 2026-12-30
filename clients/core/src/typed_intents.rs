//! Typed Intent submission and validated [`CapabilityName`] wrapper (`sw-intent-types`).

use std::borrow::Cow;
use std::fmt;

use sw_intent_types::TypedIntent;

use crate::Core;
use crate::core::{Inner, Submission};
use crate::error::{CoreError, Result};

/// Returns true if `key` satisfies Somewhere's Intent key rules:
/// 1..=128 ASCII letters, digits, `.`, `_`, or `-`, starting with an ASCII letter or digit.
pub fn is_valid_intent_key(key: &str) -> bool {
    sw_ident::IntentKey::new(key).is_ok()
}

/// A capability name carried on the client transport (`Cow<'static, str>` so built-in
/// `sw_names::*` constants allocate nothing).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityName(Cow<'static, str>);

impl CapabilityName {
    /// Maximum byte length of a capability name.
    pub const MAX_LEN: usize = 128;

    /// Wraps a built-in static capability name without allocating.
    pub const fn from_static(name: &'static str) -> Self {
        Self(Cow::Borrowed(name))
    }

    /// Validates and wraps a dynamic capability name (e.g. from a bundle manifest),
    /// matching `sw_kernel_types::CapabilityName::new`: dotted lower-case words ending in `.v<N>`.
    pub fn parse(raw: impl Into<String>) -> Result<Self> {
        let raw = raw.into();
        let words: Vec<&str> = raw.split('.').collect();
        let word_ok = |w: &&str| {
            !w.is_empty()
                && w.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        };
        let version_ok = words
            .last()
            .and_then(|v| v.strip_prefix('v'))
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if raw.len() > Self::MAX_LEN || words.len() < 2 || !words.iter().all(word_ok) || !version_ok
        {
            return Err(CoreError::Invalid {
                detail: format!(
                    "{raw:?} is not a valid capability name: dotted lower-case words ending in .v<N>"
                ),
            });
        }
        Ok(Self(Cow::Owned(raw)))
    }

    /// Returns the underlying capability name string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for CapabilityName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Inner {
    /// Submits a statically typed root Intent in the core's active Context.
    pub fn submit_typed<T: TypedIntent>(
        &self,
        args: &T,
        key: Option<String>,
    ) -> Result<Submission> {
        self.submit_typed_in_context(args, key, None)
    }

    /// Submits a statically typed root Intent in an explicit Context.
    pub fn submit_typed_in_context<T: TypedIntent>(
        &self,
        args: &T,
        key: Option<String>,
        context: Option<&str>,
    ) -> Result<Submission> {
        let capability = CapabilityName::from_static(T::CAPABILITY);
        let arguments = serde_json::to_string(args).map_err(|e| CoreError::Invalid {
            detail: format!("cannot serialize {} arguments: {e}", capability.as_str()),
        })?;
        self.submit_in_context(capability.as_str(), &arguments, key, context)
    }
}

impl Core {
    /// Submits a statically typed root Intent whose capability name comes from
    /// [`TypedIntent::CAPABILITY`].
    pub fn submit_typed<T: TypedIntent>(
        &self,
        args: &T,
        key: Option<String>,
    ) -> Result<Submission> {
        self.inner.submit_typed(args, key)
    }

    /// Submits a statically typed root Intent in an explicit Context (falling back to the core's
    /// active Context when `context` is `None` or blank; `"default"` targets the default Context).
    pub fn submit_typed_in_context<T: TypedIntent>(
        &self,
        args: &T,
        key: Option<String>,
        context: Option<String>,
    ) -> Result<Submission> {
        self.inner
            .submit_typed_in_context(args, key, context.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_name_accepts_builtins_and_rejects_bad_strings() {
        let static_cap = CapabilityName::from_static("machine.start.v1");
        assert_eq!(static_cap.as_str(), "machine.start.v1");
        assert_eq!(static_cap.to_string(), "machine.start.v1");

        let parsed = CapabilityName::parse("bundle.my-op_1.v2").expect("valid capability");
        assert_eq!(parsed.as_str(), "bundle.my-op_1.v2");

        for good in ["machine.start.v1", "machine.service.ready.v1", "a.v0"] {
            assert_eq!(
                CapabilityName::parse(good)
                    .expect("valid capability")
                    .as_str(),
                good
            );
        }

        for bad in [
            "",
            "Machine.start.v1",
            "1bad",
            "a/b",
            "has space",
            "machine..start",
            "machine..start.v1",
            ".machine.start.v1",
            "machine.start.v1.",
            "machine.start",
            "machine.start.v",
            "v1",
            &format!("{}.v1", "a".repeat(126)),
        ] {
            assert!(
                CapabilityName::parse(bad).is_err(),
                "expected invalid capability name: {bad:?}"
            );
        }
    }
}
