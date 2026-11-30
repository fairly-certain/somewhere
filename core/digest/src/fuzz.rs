//! The digest's fuzz targets, ported from the Go kernel's: plain functions over raw bytes
//! that panic when a property fails. The cargo-fuzz crate in `fuzz/` explores them on
//! nightly through `make rust-fuzz`; the tests here replay every seed under
//! `testdata/fuzz/<target>/` on stable, so the seeds are a gate.

use crate::{Payload, canonical_len, canonicalize, digest, format_number};

/// `canonical_len` is the length of the canonical form, and refuses what `canonicalize`
/// refuses.
pub fn canonical_len_is_the_length_of_the_canonical_form(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match (canonicalize(text), canonical_len(text)) {
        (Ok(canonical), Ok(len)) => assert_eq!(len, canonical.len(), "{text:?}"),
        (Err(_), Err(_)) => {}
        (canonical, len) => panic!("{text:?}: canonicalize {canonical:?}, length {len:?}"),
    }
}

/// A double's canonical form reads back as the double, is its own canonical form, and has
/// no more digits than Rust's shortest round-trip form. The input is the double's bits,
/// big-endian, padded with zeros to eight bytes.
pub fn format_number_writes_the_shortest_form(data: &[u8]) {
    let mut bits = [0u8; 8];
    for (to, from) in bits.iter_mut().zip(data) {
        *to = *from;
    }
    let x = f64::from_bits(u64::from_be_bytes(bits));
    let formatted = format_number(x);
    if !x.is_finite() {
        assert!(formatted.is_err(), "{x} has no JSON form");
        return;
    }
    let Ok(text) = formatted else {
        panic!("{x:e} was refused: {formatted:?}");
    };
    assert_eq!(
        text.parse::<f64>(),
        Ok(if x == 0.0 { 0.0 } else { x }),
        "{text}"
    );
    assert_eq!(canonicalize(&text).as_deref(), Ok(text.as_str()));
    let count = |s: &str| {
        let mantissa = s.split(['e', 'E']).next().unwrap_or_default();
        let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
        digits.trim_start_matches('0').trim_end_matches('0').len()
    };
    let shortest = format!("{:e}", x.abs());
    assert!(
        count(&text) <= count(&shortest),
        "{text} has more digits than {shortest}"
    );
}

/// The canonical form is a fixed point, measured by `canonical_len`, and digests as the
/// text it came from.
pub fn canonicalize_is_a_fixed_point(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(canonical) = canonicalize(text) else {
        return;
    };
    assert_eq!(canonicalize(&canonical).as_deref(), Ok(canonical.as_str()));
    assert_eq!(canonical_len(text), Ok(canonical.len()));
    assert_eq!(digest::<Payload>(text), digest::<Payload>(&canonical));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    type Target = fn(&[u8]);

    const TARGETS: [(&str, Target); 3] = [
        (
            "canonical_len_is_the_length_of_the_canonical_form",
            canonical_len_is_the_length_of_the_canonical_form,
        ),
        (
            "format_number_writes_the_shortest_form",
            format_number_writes_the_shortest_form,
        ),
        (
            "canonicalize_is_a_fixed_point",
            canonicalize_is_a_fixed_point,
        ),
    ];

    #[test]
    fn every_seed_replays() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fuzz");
        let mut seen = Vec::new();
        for entry in std::fs::read_dir(&root).unwrap() {
            let dir = entry.unwrap().path();
            let name = dir.file_name().unwrap().to_string_lossy().into_owned();
            let target = TARGETS
                .iter()
                .find(|(target, _)| *target == name)
                .unwrap_or_else(|| panic!("testdata/fuzz/{name} names no fuzz target"))
                .1;
            let mut seeds = 0;
            for seed in std::fs::read_dir(&dir).unwrap() {
                let seed = seed.unwrap().path();
                target(&std::fs::read(&seed).unwrap());
                seeds += 1;
            }
            assert!(seeds > 0, "{name} has no seeds");
            seen.push(name);
        }
        for (target, _) in TARGETS {
            assert!(
                seen.iter().any(|name| name == target),
                "{target} has no seed directory"
            );
        }
    }
}
