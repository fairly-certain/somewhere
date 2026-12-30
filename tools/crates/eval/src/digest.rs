//! SHA-256 (via `sw_tools_core::hash`) and RFC 8785 canonical JSON digests for `sw-eval`.

use serde_json::Value;

use crate::EvalError;

/// Computes lowercase hex SHA-256 of `bytes`.
pub(crate) use sw_tools_core::hash::sha256_hex;

/// Computes `"sha256:<hex>"` of `bytes`.
pub(crate) fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Computes RFC 8785 canonical JSON SHA-256 digest (`"sha256:<hex>"`) of a JSON value.
///
/// Object keys are sorted in UTF-16 code unit order as required by RFC 8785.
pub(crate) fn canonical_json_digest(value: &Value) -> Result<String, EvalError> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(sha256_prefixed(out.as_bytes()))
}

fn write_canonical(value: &Value, out: &mut String) -> Result<(), EvalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(EvalError::Message(
                        "non-finite number in canonical JSON".to_owned(),
                    ));
                }
                if f == 0.0 {
                    out.push('0');
                } else {
                    out.push_str(
                        &serde_json::to_string(&f).map_err(|e| {
                            EvalError::Message(format!("format canonical float: {e}"))
                        })?,
                    );
                }
            }
        }
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(k, out);
                out.push(':');
                write_canonical(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn sha256_matches_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn canonical_json_digest_matches_sw_digest_vector() {
        let d = canonical_json_digest(&json!({
            "resource_generation": 14,
            "machine": "apple/int-9313"
        }))
        .expect("digest");
        assert_eq!(
            d,
            "sha256:c75e6665dda471c417a3faa146e8ba92c2cdcdaacb2d59890a3f03e908df42a8"
        );
    }
}
