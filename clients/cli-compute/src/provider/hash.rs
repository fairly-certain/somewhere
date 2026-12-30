//! Pure-Rust FIPS 180-4 SHA-256 and provider bundle digest/ID validation helpers.

use serde_json::json;
use sw_client_cli_core::error::{CliError, CliResult};

/// Validates a provider bundle ID matching Go's `validateBundleID`.
pub(crate) fn validate_bundle_id(bundle_id: &str) -> CliResult<()> {
    let bytes = bundle_id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid bundle ID {bundle_id:?}: must be 1..64 characters"),
        ));
    }
    if bundle_id == "." || bundle_id == ".." || bundle_id.starts_with('.') {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid bundle ID {bundle_id:?}: must not be dot-prefixed"),
        ));
    }
    if bundle_id.contains('/') || bundle_id.contains('\\') {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid bundle ID {bundle_id:?}: must not contain path separators"),
        ));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let alnum = b.is_ascii_lowercase() || b.is_ascii_digit();
        if idx == 0 && !alnum {
            return Err(CliError::new(
                "SW_BUNDLE_INVALID",
                format!("invalid bundle ID {bundle_id:?}: must start with [a-z0-9]"),
            ));
        }
        if !alnum && !matches!(b, b'-' | b'_' | b'.') {
            return Err(CliError::new(
                "SW_BUNDLE_INVALID",
                format!(
                    "invalid bundle ID {bundle_id:?}: contains disallowed character {:?}",
                    char::from(b)
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) use sw_digest::sha256_hex;

/// Returns true for 64 lowercase hex characters.
pub(crate) fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns true for `sha256:<64 lowercase hex>`.
pub(crate) fn is_sha256_prefixed(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_lower_hex_64)
}

/// Computes the canonical bundle generation digest matching `daemon/extensions/src/installed.rs`.
pub(crate) fn bundle_generation_digest(
    manifest_digest: &str,
    executable_sha256: &str,
) -> CliResult<String> {
    if !is_sha256_prefixed(manifest_digest) {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid manifest digest {manifest_digest:?}"),
        ));
    }
    let exe_hex = executable_sha256
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(executable_sha256.trim())
        .to_ascii_lowercase();
    if !is_lower_hex_64(&exe_hex) {
        return Err(CliError::new(
            "SW_BUNDLE_INVALID",
            format!("invalid executable sha256 {executable_sha256:?}"),
        ));
    }
    let text = json!({
        "manifest": manifest_digest,
        "executable": exe_hex,
    })
    .to_string();
    sw_digest::digest::<sw_digest::Bundle>(&text)
        .map(|d| d.to_string())
        .map_err(|e| {
            CliError::new(
                "SW_BUNDLE_INVALID",
                format!("bundle generation digest: {e}"),
            )
        })
}
