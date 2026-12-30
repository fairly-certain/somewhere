//! SHA-256 helper for `sw-lane` refusal-list digests, delegating to `sw_tools_core::hash`.

pub(crate) use sw_tools_core::hash::sha256_bytes;

pub(crate) fn need_id(data: &[u8]) -> String {
    let digest = sha256_bytes(data);
    sw_tools_core::hash::hex_lower(&digest[..8])
}
