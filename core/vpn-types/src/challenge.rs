//! Pure helpers determining whether an active VPN MFA challenge permits automatic TOTP resolution.

use crate::profiles::LiveProfileStatus;

/// Whether the code request in `live` is one a saved one-time code answers.
#[must_use]
pub fn allows_automatic_code(live: &LiveProfileStatus) -> bool {
    challenge_allows_auto_otp(
        &live.challenge_kind,
        &live.challenge_url,
        Some(&live.challenge_prompt),
    )
}

/// Returns whether automatic `otp_binding` TOTP resolution is permitted for the active challenge.
///
/// Only empty, `"totp"`, `"otp"`, and `"token"` challenge kinds allow auto-OTP; `"passphrase"`,
/// `"saml_url"`, and URL-bearing prompts require explicit interactive user input.
#[must_use]
pub fn challenge_allows_auto_otp(
    challenge_kind: &str,
    challenge_url: &str,
    prompt: Option<&str>,
) -> bool {
    let kind = challenge_kind.trim();
    if !kind.is_empty() {
        return matches!(kind.to_ascii_lowercase().as_str(), "totp" | "otp" | "token");
    }
    if !challenge_url.trim().is_empty() {
        return false;
    }
    if let Some(p) = prompt {
        let lower = p.to_ascii_lowercase();
        if lower.contains("https://") || lower.contains("http://") || lower.contains("passphrase") {
            return false;
        }
    }
    true
}
