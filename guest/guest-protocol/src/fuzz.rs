//! The protocol's fuzz target: v2 frame reassembly and JSON decoding (rust-workspace.md,
//! "Fuzz seeds"), a plain function over raw bytes that panics when a property fails. The
//! cargo-fuzz crate in `fuzz/` explores it on nightly through `make rust-fuzz`; a test
//! replays every seed under `testdata/fuzz/<target>/` on stable, so the seeds are a gate.

use crate::v2::{self, Assembler, CALL};
use crate::wire::{
    ExecRequest, ListRequest, PatchRequest, ReadRequest, SearchRequest, StatRequest, Wire,
};

/// Every body a decoder accepts encodes to a body that decodes to the same value.
fn fixed_point<T: Wire + PartialEq + std::fmt::Debug>(data: &[u8]) {
    let Ok(decoded) = T::from_json(data) else {
        return;
    };
    let encoded = decoded.encode();
    let again = T::from_json(&encoded).unwrap_or_else(|e| {
        panic!(
            "{e}: re-encoded body {:?} does not decode",
            String::from_utf8_lossy(&encoded)
        )
    });
    assert_eq!(
        again, decoded,
        "a request changed through encode and decode"
    );
}

fn every_method(data: &[u8]) {
    fixed_point::<ReadRequest>(data);
    fixed_point::<PatchRequest>(data);
    fixed_point::<SearchRequest>(data);
    fixed_point::<StatRequest>(data);
    fixed_point::<ListRequest>(data);
    fixed_point::<ExecRequest>(data);
}

/// A byte stream read as v2 frames never panics the reader, never yields a message over the
/// size limit, and every request body it carries (or the input itself, read as one body)
/// survives encode and decode unchanged.
pub fn v2_frames_decode_to_fixed_points(data: &[u8]) {
    every_method(data);
    let mut reader = data;
    let mut assembler = Assembler::new();
    while let Ok((header, payload)) = v2::read_frame(&mut reader) {
        let Ok(complete) = assembler.push(header, payload) else {
            break;
        };
        let Some((stream, kind, message)) = complete else {
            continue;
        };
        assert_ne!(stream, 0, "stream 0 is reserved");
        assert!(message.len() <= v2::MAX_MESSAGE);
        if kind != CALL {
            continue;
        }
        if let Ok(call) = v2::decode_call(&message) {
            let params = crate::jsonw::ObjectWriter::new().finish();
            let again = v2::decode_call(&v2::encode_call(&call.method, &call.user, &params));
            assert!(again.is_ok(), "a call envelope did not round-trip");
        }
        every_method(&message);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// A fuzz target: a property over raw bytes.
    type Target = fn(&[u8]);

    /// Every seed under `testdata/fuzz/<target>/` replays on stable.
    #[test]
    fn every_seed_replays() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fuzz");
        let targets: [(&str, Target); 1] = [(
            "v2_frames_decode_to_fixed_points",
            super::v2_frames_decode_to_fixed_points,
        )];
        for (name, target) in targets {
            let dir = root.join(name);
            let mut seeds = 0;
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                target(&std::fs::read(&path).unwrap());
                seeds += 1;
            }
            assert!(seeds > 0, "{} has no seeds", dir.display());
        }
    }
}
