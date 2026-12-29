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

/// Computes lowercase hex SHA-256 of `data` (pure Rust, FIPS 180-4, no external crate).
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *slot =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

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
