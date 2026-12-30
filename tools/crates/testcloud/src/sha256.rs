//! SHA-256 and constant-time comparison helpers delegating to `sw_tools_core::hash`.

pub(crate) use sw_tools_core::hash::{hex_lower as hex_encode, sha256_hex};

/// Compares two byte slices in constant time with respect to their contents.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
