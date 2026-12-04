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
    /// Unpadded standard and URL-safe base64 needles for catching line-wrapped base64 streams
    /// regardless of wrap width (76-col GNU `base64`, 64-col MIME/PEM, or arbitrary breaks).
    wrapped_b64_needles: Vec<SecretBytes>,
}

impl SecretScrubber {
    /// Creates an empty scrubber.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a resolved secret for redaction: raw, trimmed, and for secrets >= 6 bytes also
    /// standard & URL-safe base64 (padded, unpadded, and 76/64-column LF/CRLF line-wrapped),
    /// lower/upper hex, upper/lower RFC 3986 percent-encoding, and reversed text.
    pub fn add_secret(&mut self, secret: &SecretBytes) {
        let Ok(text) = secret.as_str() else {
            return;
        };
        let trimmed = text.trim();
        self.push_needle(text);
        self.push_needle(trimmed);
        self.register_encoded_variants(trimmed);
        if text != trimmed {
            self.register_encoded_variants(text);
        }
        self.needles
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.0.cmp(&b.0)));
        self.wrapped_b64_needles
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.0.cmp(&b.0)));
    }

    fn register_encoded_variants(&mut self, value: &str) {
        if value.len() < 6 {
            return;
        }
        let bytes = value.as_bytes();

        let b64_std = encode_base64(bytes);
        let b64_std_no_pad = b64_std.trim_end_matches('=');
        self.push_needle(&b64_std);
        self.push_needle(b64_std_no_pad);
        self.push_wrapped_b64_variants(&b64_std, b64_std_no_pad);

        let b64_url = encode_base64_url(bytes);
        let b64_url_no_pad = b64_url.trim_end_matches('=');
        self.push_needle(&b64_url);
        self.push_needle(b64_url_no_pad);
        self.push_wrapped_b64_variants(&b64_url, b64_url_no_pad);

        let hex_lower = encode_hex(bytes, false);
        let hex_upper = encode_hex(bytes, true);
        self.push_needle(&hex_lower);
        self.push_needle(&hex_upper);

        let pct_upper = percent_encode(value, true);
        if pct_upper != value {
            self.push_needle(&pct_upper);
            let pct_lower = percent_encode(value, false);
            if pct_lower != pct_upper {
                self.push_needle(&pct_lower);
            }
        }

        let reversed: String = value.chars().rev().collect();
        if reversed != value {
            self.push_needle(&reversed);
        }
    }

    fn push_wrapped_b64_variants(&mut self, padded: &str, unpadded: &str) {
        self.push_wrapped_b64_needle(unpadded);
        for cols in [76usize, 64usize] {
            if padded.len() > cols {
                self.push_needle(&wrap_lines(padded, cols, "\n"));
                self.push_needle(&wrap_lines(padded, cols, "\r\n"));
            }
            if unpadded.len() > cols {
                self.push_needle(&wrap_lines(unpadded, cols, "\n"));
                self.push_needle(&wrap_lines(unpadded, cols, "\r\n"));
            }
        }
    }

    fn push_wrapped_b64_needle(&mut self, candidate: &str) {
        if candidate.len() >= 8
            && !self
                .wrapped_b64_needles
                .iter()
                .any(|existing| existing.as_bytes() == candidate.as_bytes())
        {
            self.wrapped_b64_needles
                .push(SecretBytes::new(candidate.as_bytes().to_vec()));
        }
    }

    fn push_needle(&mut self, candidate: &str) {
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
        if !self.wrapped_b64_needles.is_empty()
            && out.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r')
        {
            out = scrub_line_wrapped_base64(&out, &self.wrapped_b64_needles);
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

fn encode_base64_with_table(input: &[u8], table: &[u8; 64]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((n >> 18) & 0x3f) as usize] as char);
        out.push(table[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    encode_base64_with_table(input, TABLE)
}

fn encode_base64_url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    encode_base64_with_table(input, TABLE)
}

fn wrap_lines(input: &str, cols: usize, sep: &str) -> String {
    if cols == 0 || input.len() <= cols {
        return input.to_owned();
    }
    let chunks = input.len().div_ceil(cols);
    let mut out = String::with_capacity(input.len() + chunks.saturating_sub(1) * sep.len());
    for (idx, chunk) in input.as_bytes().chunks(cols).enumerate() {
        if idx > 0 {
            out.push_str(sep);
        }
        if let Ok(part) = std::str::from_utf8(chunk) {
            out.push_str(part);
        }
    }
    out
}

fn encode_hex(input: &[u8], upper: bool) -> String {
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let table = if upper { UPPER } else { LOWER };
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0x0f) as usize] as char);
    }
    out
}

fn percent_encode(input: &str, upper: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else if upper {
            let _ = write!(out, "%{byte:02X}");
        } else {
            let _ = write!(out, "%{byte:02x}");
        }
    }
    out
}

/// Redacts occurrences of base64-encoded secrets that were split across lines with `\n` or `\r\n`
/// at arbitrary column widths (e.g., `base64 -w 40`, `base64 -w 76`, `openssl base64` 64-col, or
/// chunked streams).
fn scrub_line_wrapped_base64(text: &str, needles: &[SecretBytes]) -> String {
    let bytes = text.as_bytes();
    let mut stripped = Vec::with_capacity(bytes.len());
    let mut orig_idx = Vec::with_capacity(bytes.len());
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'\n' && b != b'\r' {
            stripped.push(b);
            orig_idx.push(idx);
        }
    }
    if stripped.is_empty() {
        return text.to_owned();
    }

    let mut spans: Vec<(usize, usize)> = Vec::new();
    for needle in needles {
        let pat = needle.as_bytes();
        if pat.is_empty() || pat.len() > stripped.len() {
            continue;
        }
        let mut pos = 0usize;
        while pos + pat.len() <= stripped.len() {
            let Some(rel) = stripped[pos..]
                .windows(pat.len())
                .position(|window| window == pat)
            else {
                break;
            };
            let start = pos + rel;
            let mut end = start + pat.len();
            // Absorb up to two base64 `=` padding characters immediately following the match.
            let mut pad = 0usize;
            while pad < 2 && stripped.get(end) == Some(&b'=') {
                end += 1;
                pad += 1;
            }
            let orig_start = orig_idx[start];
            let orig_end = orig_idx[end - 1] + 1;
            spans.push((orig_start, orig_end));
            pos = end;
        }
    }

    if spans.is_empty() {
        return text.to_owned();
    }
    // Sort by start ascending, then longest span first, and merge/drop overlapping spans.
    spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start < last.1
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in merged {
        if let Some(prefix) = text.get(cursor..start) {
            out.push_str(prefix);
        }
        out.push_str(REDACTED);
        cursor = end;
    }
    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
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
    fn scrubber_redacts_longest_first_trims_newlines_and_encoded_variants() {
        let mut scrubber = SecretScrubber::new();
        scrubber.add_secret(&SecretBytes::from_string("tok_short".into()));
        scrubber.add_secret(&SecretBytes::from_string("tok/special+secret\n".into()));
        let b64 = encode_base64(b"tok/special+secret");
        let pct = percent_encode("tok/special+secret", true);
        let line = format!("Bearer tok/special+secret raw=tok_short b64={b64} url={pct}");
        let scrubbed = scrubber.scrub(&line);
        assert_eq!(
            scrubbed,
            "Bearer [REDACTED] raw=[REDACTED] b64=[REDACTED] url=[REDACTED]"
        );
        assert!(!scrubbed.contains("tok_short"));
        assert!(!scrubbed.contains(&b64));
        assert!(!scrubbed.contains(&pct));
    }

    #[test]
    fn scrubber_redacts_wrapped_base64_urlsafe_hex_percent_and_reversed() {
        // 71-byte secret matching 32-F01 repro (produces 96-char base64, wrapped across 2 lines
        // at both 76-col GNU base64 and 64-col MIME/PEM widths).
        let long_secret = "REPRO-long-secret-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNO";
        assert_eq!(long_secret.len(), 71);
        // Secret containing chars whose base64 emits `+` and `/` so URL_SAFE differs from standard.
        let special_secret = "tok??>>special/secret+with_symbols=42";

        let mut scrubber = SecretScrubber::new();
        scrubber.add_secret(&SecretBytes::from_string(long_secret.into()));
        scrubber.add_secret(&SecretBytes::from_string(special_secret.into()));

        let b64_long = encode_base64(long_secret.as_bytes());
        assert!(b64_long.len() > 76);
        let b64_76_lf = wrap_lines(&b64_long, 76, "\n");
        let b64_76_crlf = wrap_lines(&b64_long, 76, "\r\n");
        let b64_64_lf = wrap_lines(&b64_long, 64, "\n");
        let b64_64_crlf = wrap_lines(&b64_long, 64, "\r\n");
        let b64_32_lf = wrap_lines(&b64_long, 32, "\n");
        let b64_nopad = b64_long.trim_end_matches('=');

        let b64_url = encode_base64_url(special_secret.as_bytes());
        let b64_url_nopad = b64_url.trim_end_matches('=');
        assert_ne!(b64_url, encode_base64(special_secret.as_bytes()));

        let hex_lower = encode_hex(long_secret.as_bytes(), false);
        let hex_upper = encode_hex(long_secret.as_bytes(), true);
        let pct_upper = percent_encode(special_secret, true);
        let pct_lower = percent_encode(special_secret, false);
        let rev: String = long_secret.chars().rev().collect();

        for (label, sample) in [
            ("76-col LF", format!("out:\n{b64_76_lf}\ndone")),
            ("76-col CRLF", format!("out:\r\n{b64_76_crlf}\r\ndone")),
            ("64-col LF", format!("pem:\n{b64_64_lf}\nend")),
            ("64-col CRLF", format!("pem:\r\n{b64_64_crlf}\r\nend")),
            ("arbitrary 32-col LF", format!("pref={b64_32_lf}!")),
            ("unpadded base64", format!("nopad={b64_nopad}")),
            ("url-safe base64", format!("urlb64={b64_url}")),
            ("url-safe unpadded", format!("urlnopad={b64_url_nopad}")),
            ("hex lower", format!("hex={hex_lower}")),
            ("hex upper", format!("HEX={hex_upper}")),
            ("percent upper", format!("pct={pct_upper}")),
            ("percent lower", format!("pct={pct_lower}")),
            ("reversed", format!("rev={rev}")),
        ] {
            let scrubbed = scrubber.scrub(&sample);
            assert!(
                scrubbed.contains(REDACTED),
                "{label}: expected [REDACTED] in {scrubbed:?}"
            );
            assert!(
                !scrubbed.contains(&b64_long[..20]),
                "{label}: leaked base64 prefix in {scrubbed:?}"
            );
            assert!(
                !scrubbed.contains(&hex_lower[..20]),
                "{label}: leaked hex lower in {scrubbed:?}"
            );
            assert!(
                !scrubbed.contains(&hex_upper[..20]),
                "{label}: leaked hex upper in {scrubbed:?}"
            );
            assert!(
                !scrubbed.contains(&rev),
                "{label}: leaked reversed secret in {scrubbed:?}"
            );
        }

        // Ordinary multi-line text without secrets is left completely intact.
        let benign = "line one\nline two\r\nline three\n";
        assert_eq!(scrubber.scrub(benign), benign);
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
