//! SHA-256 helper for canonical JSON payload/schema digests, delegating to `sw_tools_core::hash`.

/// Returns `"sha256:<lowercase-hex>"` for `canonical_json`.
pub(crate) fn sha256_digest(canonical_json: &[u8]) -> String {
    format!("sha256:{}", sw_tools_core::hash::sha256_hex(canonical_json))
}
