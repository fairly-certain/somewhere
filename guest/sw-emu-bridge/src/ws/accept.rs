//! RFC 6455 §4.2.2. A 24-byte key and the 36-byte GUID always occupy two
//! padded SHA-1 blocks. This digest only confirms the WebSocket handshake.
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(super) fn accept(key: &[u8]) -> Option<String> {
    // A canonical base64 encoding of 16 bytes has four zero pad bits.
    if key.len() != 24
        || !key.ends_with(b"==")
        || !b"AQgw".contains(&key[21])
        || !key[..21].iter().all(|c| ALPHABET.contains(c))
    {
        return None;
    }
    let mut padded = [0; 128];
    padded[..24].copy_from_slice(key);
    padded[24..60].copy_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    padded[60] = 0x80;
    padded[120..].copy_from_slice(&480u64.to_be_bytes());
    let mut hash = [
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    ];
    for block in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (w, bytes) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            *w = u32::from_be_bytes(*bytes);
        }
        for i in 16..80 {
            words[i] = (words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = hash;
        for (i, w) in words.into_iter().enumerate() {
            let (f, k) = match i {
                0..20 => ((b & c) | (!b & d), 0x5a827999),
                20..40 => (b ^ c ^ d, 0x6ed9eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w);
            [a, b, c, d, e] = [next, a, b.rotate_left(30), c, d];
        }
        for (h, v) in hash.iter_mut().zip([a, b, c, d, e]) {
            *h = h.wrapping_add(v);
        }
    }
    let mut out = String::with_capacity(28);
    let mut bits = 0u32;
    let mut count = 0;
    for byte in hash.into_iter().flat_map(u32::to_be_bytes) {
        bits = (bits << 8) | u32::from(byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            out.push(ALPHABET[((bits >> count) & 63) as usize] as char);
        }
    }
    out.push(ALPHABET[((bits << 2) & 63) as usize] as char);
    out.push('=');
    Some(out)
}
