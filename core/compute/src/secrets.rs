//! Zero-leak secret value wrappers, typed secret metadata, and output scrubbing shared across
//! `sw-compute` consumers (`sw-family-secrets`, `sw-family-access`, `sw-family-vpn`,
//! `sw-family-accounts`, `sw-family-workspace`, and `swd`).
//!
//! [`SecretBytes`] intentionally does **not** implement `serde::Serialize`, prints `[REDACTED]`
//! in both `Debug` and `Display`, and overwrites its heap buffer with zeroes on `Drop` using
//! safe Rust + `std::hint::black_box` (obeying `unsafe_code = "forbid"`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Placeholder emitted whenever a secret is formatted or scrubbed from process output.
pub const REDACTED: &str = "[REDACTED]";

/// Secret material held in memory by the host daemon only.
///
/// Never implements `Serialize`, always formats as `[REDACTED]`, and zeroes its buffer on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps raw secret bytes.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Wraps a UTF-8 secret string.
    #[must_use]
    pub fn from_string(text: String) -> Self {
        Self(text.into_bytes())
    }

    /// Borrows the raw secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Borrows the secret as UTF-8.
    pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.0)
    }

    /// Returns `true` when the secret holds zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length of the secret in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Consumes the wrapper and returns the inner buffer when handing bytes to an OS sink
    /// (such as a child process stdin or environment).
    #[must_use]
    pub fn into_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(self.0.as_slice());
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Kind of secret a named binding resolves to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// Arbitrary static secret (API token, password, database credential).
    #[default]
    Secret,
    /// Short-lived time-based one-time password (TOTP / 2FA code).
    Otp,
    /// Username + password pair (returned as secret bytes + optional username).
    UsernamePassword,
    /// Private SSH key material.
    SshKey,
    /// TLS certificate/key bundle.
    CertBundle,
}

impl SecretKind {
    /// Canonical wire/config representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Otp => "otp",
            Self::UsernamePassword => "username_password",
            Self::SshKey => "ssh_key",
            Self::CertBundle => "cert_bundle",
        }
    }
}

impl FromStr for SecretKind {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "" | "secret" => Ok(Self::Secret),
            "otp" => Ok(Self::Otp),
            "username_password" => Ok(Self::UsernamePassword),
            "ssh_key" => Ok(Self::SshKey),
            "cert_bundle" => Ok(Self::CertBundle),
            other => Err(format!(
                "unknown secret kind {other:?} (use secret, otp, username_password, ssh_key, or cert_bundle)"
            )),
        }
    }
}

/// Policy controlling how `swd` admits consumption of a named secret binding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPolicy {
    /// Prompt the person via `swd`'s Decision engine unless covered by a saved approval.
    #[default]
    Ask,
    /// Permit non-interactive resolution within the binding's Context and delegation ceiling.
    Allow,
    /// Refuse resolution unconditionally.
    Deny,
}

impl SecretPolicy {
    /// Canonical wire/config representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

impl FromStr for SecretPolicy {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "" | "ask" => Ok(Self::Ask),
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            other => Err(format!(
                "unknown secret policy {other:?} (use ask, allow, or deny)"
            )),
        }
    }
}

/// Non-secret metadata describing a configured named secret binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretBindingMeta {
    pub name: String,
    pub provider: String,
    pub kind: SecretKind,
    pub policy: SecretPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Resolved secret returned by a [`crate::SecretReader`] inside `swd`.
///
/// Never implements `Serialize`; formatting always redacts `bytes`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSecret {
    pub bytes: SecretBytes,
    pub kind: SecretKind,
    /// Remaining validity window in seconds (for example, TOTP rotation countdown).
    pub ttl_seconds: Option<u32>,
    /// Optional non-secret username paired with `UsernamePassword` bindings.
    pub username: Option<String>,
}

impl ResolvedSecret {
    /// Creates a plain static secret value.
    #[must_use]
    pub fn plain(bytes: Vec<u8>) -> Self {
        Self {
            bytes: SecretBytes::new(bytes),
            kind: SecretKind::Secret,
            ttl_seconds: None,
            username: None,
        }
    }

    /// Creates a short-lived OTP secret value with its remaining TTL in seconds.
    #[must_use]
    pub fn otp(code: String, ttl_seconds: Option<u32>) -> Self {
        Self {
            bytes: SecretBytes::from_string(code),
            kind: SecretKind::Otp,
            ttl_seconds,
            username: None,
        }
    }
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("bytes", &self.bytes)
            .field("kind", &self.kind)
            .field("ttl_seconds", &self.ttl_seconds)
            .field("username", &self.username)
            .finish()
    }
}

/// Replaces every exact occurrence of tracked secrets in text output with `[REDACTED]`.
///
/// Sorts needles longest-first so a shorter secret that is a substring of a longer one never
/// leaves fragments behind, and skips needles shorter than 4 bytes to avoid mangling ordinary
/// punctuation or single digits.
#[derive(Clone, Default)]
pub struct SecretScrubber {
    needles: Vec<SecretBytes>,
}

impl SecretScrubber {
    /// Creates an empty scrubber.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a resolved secret for redaction.
    pub fn add_secret(&mut self, secret: &SecretBytes) {
        let Ok(text) = secret.as_str() else {
            return;
        };
        let trimmed = text.trim();
        for candidate in [text, trimmed] {
            if candidate.len() >= 4
                && !self
                    .needles
                    .iter()
                    .any(|existing| existing.as_bytes() == candidate.as_bytes())
            {
                self.needles
                    .push(SecretBytes::new(candidate.as_bytes().to_vec()));
            }
        }
        self.needles
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.0.cmp(&b.0)));
    }

    /// Returns `true` when no secrets are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.needles.is_empty()
    }

    /// Returns a copy of `text` with every registered secret replaced by `[REDACTED]`.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        if self.needles.is_empty() || text.is_empty() {
            return text.to_owned();
        }
        let mut out = text.to_owned();
        for needle in &self.needles {
            if let Ok(pattern) = needle.as_str()
                && !pattern.is_empty()
                && out.contains(pattern)
            {
                out = out.replace(pattern, REDACTED);
            }
        }
        out
    }
}

impl fmt::Debug for SecretScrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretScrubber")
            .field("count", &self.needles.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_never_exposes_value_in_debug_or_display() {
        let secret = SecretBytes::from_string("super-secret-token-123".into());
        assert_eq!(format!("{secret:?}"), REDACTED);
        assert_eq!(format!("{secret}"), REDACTED);
        assert_eq!(secret.as_str().unwrap(), "super-secret-token-123");
        assert!(!secret.is_empty());
        assert_eq!(secret.len(), 22);
    }

    #[test]
    fn resolved_secret_debug_redacts_bytes_but_keeps_non_secret_metadata() {
        let resolved = ResolvedSecret::otp("482910".into(), Some(22));
        let rendered = format!("{resolved:?}");
        assert!(!rendered.contains("482910"));
        assert!(rendered.contains(REDACTED));
        assert!(rendered.contains("Otp"));
        assert!(rendered.contains("22"));
    }

    #[test]
    fn scrubber_redacts_longest_first_and_trims_newlines() {
        let mut scrubber = SecretScrubber::new();
        scrubber.add_secret(&SecretBytes::from_string("tok_short".into()));
        scrubber.add_secret(&SecretBytes::from_string("tok_short_extended\n".into()));
        let line = "Authorization: Bearer tok_short_extended and tok_short ok";
        let scrubbed = scrubber.scrub(line);
        assert_eq!(
            scrubbed,
            "Authorization: Bearer [REDACTED] and [REDACTED] ok"
        );
        assert!(!scrubbed.contains("tok_short"));
        assert_eq!(format!("{scrubber:?}"), "SecretScrubber { count: 3 }");
    }

    #[test]
    fn secret_kind_and_policy_roundtrip() {
        assert_eq!("otp".parse::<SecretKind>().unwrap(), SecretKind::Otp);
        assert_eq!(SecretKind::UsernamePassword.as_str(), "username_password");
        assert!("bogus".parse::<SecretKind>().is_err());

        assert_eq!("".parse::<SecretPolicy>().unwrap(), SecretPolicy::Ask);
        assert_eq!(
            "allow".parse::<SecretPolicy>().unwrap(),
            SecretPolicy::Allow
        );
        assert_eq!("deny".parse::<SecretPolicy>().unwrap(), SecretPolicy::Deny);
        assert!("always".parse::<SecretPolicy>().is_err());
    }
}
