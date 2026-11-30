//! The shared digest vectors in `testdata/digest-vectors.json`, which Go, Swift and Kotlin
//! check too: the same canonical bytes and the same digest for every document, the same
//! number forms and the same refusals.

use serde::Deserialize;
use sw_digest::{Digest, Payload, canonical_len, canonicalize, digest, format_number};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    #[serde(rename = "_note")]
    _note: String,
    documents: Vec<Document>,
    numbers: Vec<Number>,
    invalid: Vec<Invalid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    input: String,
    canonical: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Number {
    bits: String,
    canonical: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invalid {
    name: String,
    input: String,
}

fn vectors() -> Vectors {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/digest-vectors.json");
    let text = std::fs::read_to_string(path).expect("the shared digest vectors");
    let vectors: Vectors = serde_json::from_str(&text).expect("the vectors decode");
    assert!(
        !vectors.documents.is_empty() && !vectors.numbers.is_empty() && !vectors.invalid.is_empty(),
        "the vector file lost a section"
    );
    vectors
}

#[test]
fn every_document_canonicalises_and_digests_byte_for_byte() {
    for v in vectors().documents {
        let name = &v.name;
        let canonical = canonicalize(&v.input).unwrap();
        assert_eq!(canonical, v.canonical, "{name}");
        assert_eq!(
            canonical_len(&v.input).unwrap(),
            v.canonical.len(),
            "{name}"
        );
        let d = digest::<Payload>(&v.input).unwrap();
        assert_eq!(d.to_string(), v.digest, "{name}");
        assert_eq!(v.digest.parse::<Digest<Payload>>().unwrap(), d, "{name}");
        assert_eq!(
            canonicalize(&canonical).unwrap(),
            canonical,
            "{name} is a fixed point"
        );
    }
}

#[test]
fn every_number_formats_as_ecmascript() {
    for v in vectors().numbers {
        let bits = u64::from_str_radix(&v.bits, 16).unwrap();
        let number = f64::from_bits(bits);
        assert_eq!(
            format_number(number).unwrap(),
            v.canonical,
            "bits {bits:016x}"
        );
        let read: f64 = v.canonical.parse().unwrap();
        assert_eq!(
            read,
            if number == 0.0 { 0.0 } else { number },
            "reads back {bits:016x}"
        );
    }
}

#[test]
fn every_invalid_input_is_refused() {
    for v in vectors().invalid {
        assert!(canonicalize(&v.input).is_err(), "{} was accepted", v.name);
        assert!(canonical_len(&v.input).is_err(), "{} was measured", v.name);
    }
}
