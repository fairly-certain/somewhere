//! Read a settled machine exec result. Missing or null streams mean empty text.
//! The kernel retains streams over 2048 bytes separately. Only complete evidence
//! can replace those stubs. Unknown shapes and unresolved references are errors.

use serde_json::Value;

/// Reads the full UTF-8 stream selected by a retained artifact's JSON pointer.
pub trait BulkArtifactReader: Send + Sync {
    /// The member's full text, or why it could not be read.
    fn read_bulk(&self, artifact: &str, selector: &str) -> Result<String, String>;
}

/// `machine.exec.v1`'s settled output, as a caller uses it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    /// The command's standard output, with any bulk spill rehydrated.
    pub stdout: String,
    /// The command's standard error, with any bulk spill rehydrated.
    pub stderr: String,
    /// The exit status, from the result's `status` (or a legacy `exit_code`).
    pub exit_code: Option<i32>,
}

/// Why a `machine.exec.v1` result could not be read as its output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExecOutputError {
    /// The Operation's `result` is not a JSON object, so it carries no stream at all.
    #[error("the Operation result is a JSON {kind}, not an object")]
    ResultNotAnObject { kind: &'static str },
    /// The member is a bulk stub and no reader was given, or the reader could not resolve it.
    #[error("{field} is the bulk stub for artifact {artifact}, which was not rehydrated")]
    UnhydratedBulkStub { field: String, artifact: String },
    /// The member is some other JSON value: not text and not a stub.
    #[error("{field} is a JSON {kind}, not a string or a bulk stub")]
    InvalidStreamField { field: String, kind: &'static str },
    /// The reader was asked and failed: the artifact is missing, unreadable or truncated.
    #[error("reading {field} from artifact {artifact} failed: {message}")]
    HydrationFailed {
        field: String,
        artifact: String,
        message: String,
    },
    /// The exit status is present but not a 32-bit integer.
    #[error("status is a JSON {kind}, not a 32-bit integer")]
    InvalidExitStatus { kind: &'static str },
}

/// The JSON type of `value`, as an error names it.
fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// A kernel spill retains one JSON object. Earlier clients also stored a bare ref.
/// Reject mixed shapes so a malformed selector can never cause a different field to be read.
#[derive(serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum BulkStub<'a> {
    Spill {
        artifact: &'a str,
        selector: &'a str,
        omitted_bytes: usize,
        bytes: usize,
        head: &'a str,
        tail: &'a str,
        content: &'a str,
    },
    Compact {
        artifact: &'a str,
        selector: &'a str,
        omitted_bytes: usize,
    },
    Legacy {
        r#ref: &'a str,
    },
}

impl<'a> BulkStub<'a> {
    fn reference(&self, field: &str) -> Option<&'a str> {
        let id = match self {
            Self::Spill {
                artifact, selector, ..
            }
            | Self::Compact {
                artifact, selector, ..
            } if selector.strip_prefix('/') == Some(field) => *artifact,
            Self::Legacy { r#ref } => *r#ref,
            _ => return None,
        };
        (!id.is_empty() && id.trim() == id).then_some(id)
    }

    fn matches(&self, field: &str, text: &str, entry: Option<&Value>) -> bool {
        let digest = match self {
            Self::Spill {
                bytes,
                head,
                tail,
                omitted_bytes,
                content,
                ..
            } => {
                if text.len() != *bytes
                    || !text.starts_with(head)
                    || !text.ends_with(tail)
                    || bytes
                        .checked_sub(head.len())
                        .and_then(|n| n.checked_sub(tail.len()))
                        != Some(*omitted_bytes)
                {
                    return false;
                }
                Some(*content)
            }
            Self::Compact { omitted_bytes, .. } if text.len() < *omitted_bytes => return false,
            Self::Compact { .. } | Self::Legacy { .. } => None,
        };
        // The reference covers the retained JSON object, not just the unescaped stream.
        if digest.is_none() && entry.is_none() {
            return true;
        }
        let Ok(body) = serde_json::to_string(&std::collections::BTreeMap::from([(field, text)]))
        else {
            return false;
        };
        artifact_matches(&body, digest, entry)
    }
}

/// The kernel stores the length of the serialised JSON and the digest of its
/// canonical form. Verify both before dropping any reference from the result.
pub(crate) fn artifact_matches(body: &str, digest: Option<&str>, entry: Option<&Value>) -> bool {
    let Ok(actual) = sw_digest::digest::<sw_digest::Payload>(body) else {
        return false;
    };
    let actual = actual.to_string();
    digest.is_none_or(|expected| actual == expected)
        && entry.is_none_or(|entry| {
            entry.get("content").and_then(Value::as_str) == Some(actual.as_str())
                && entry.get("bytes").and_then(Value::as_u64) == Some(body.len() as u64)
        })
}

/// Read evidence with the same authority and context as the Operation.
pub(crate) struct EvidenceHydrator<'a> {
    pub(crate) inner: &'a crate::core::Inner,
    pub(crate) max_bytes: usize,
}

impl BulkArtifactReader for EvidenceHydrator<'_> {
    fn read_bulk(&self, artifact: &str, selector: &str) -> Result<String, String> {
        match self.inner.read_evidence_value(
            artifact,
            selector,
            &Value::Null,
            0,
            self.max_bytes,
        ) {
            Some(Value::String(text)) => Ok(text),
            _ => Err("missing or incomplete stream evidence".into()),
        }
    }
}

/// An omitted stream means the command printed nothing. A retained stream requires its
/// matching evidence, even when the head and tail look like a complete answer.
pub fn parse_exec_stream_field(
    result: &Value,
    field: &str,
    reader: Option<&dyn BulkArtifactReader>,
) -> Result<String, ExecOutputError> {
    use serde::Deserialize;
    let result = result
        .as_object()
        .ok_or_else(|| ExecOutputError::ResultNotAnObject {
            kind: json_kind(result),
        })?;
    let value = match result.get(field) {
        None | Some(Value::Null) => {
            if let Some(artifact) = result
                .get("output_artifact")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty() && *id == id.trim())
            {
                return Err(ExecOutputError::UnhydratedBulkStub {
                    field: field.to_owned(),
                    artifact: artifact.to_owned(),
                });
            }
            return Ok(String::new());
        }
        Some(Value::String(text)) => return Ok(text.clone()),
        Some(value) => value,
    };
    let invalid = || ExecOutputError::InvalidStreamField {
        field: field.to_owned(),
        kind: json_kind(value),
    };
    let stub = BulkStub::deserialize(value).map_err(|_| invalid())?;
    let artifact = stub.reference(field).ok_or_else(invalid)?;
    let entry = match result.get("artifacts") {
        None => None,
        Some(refs) => Some(
            refs.as_array()
                .and_then(|rows| {
                    rows.iter().find(|row| {
                        row.get("ref")
                            .or_else(|| row.get("reference"))
                            .and_then(Value::as_str)
                            == Some(artifact)
                    })
                })
                .ok_or_else(invalid)?,
        ),
    };
    let reader = reader.ok_or_else(|| ExecOutputError::UnhydratedBulkStub {
        field: field.into(),
        artifact: artifact.into(),
    })?;
    let failure = |message| ExecOutputError::HydrationFailed {
        field: field.into(),
        artifact: artifact.into(),
        message,
    };
    let text = reader
        .read_bulk(artifact, &format!("/{field}"))
        .map_err(failure)?;
    if !stub.matches(field, &text, entry) {
        return Err(failure(
            "stream does not match the retained artifact".into(),
        ));
    }
    Ok(text)
}

/// The exit status of `result`: its `status`, or a legacy `exit_code`, when present.
fn exit_status(result: &Value) -> Result<Option<i32>, ExecOutputError> {
    for field in ["status", "exit_code"] {
        match result.get(field) {
            None | Some(Value::Null) => continue,
            Some(Value::Number(number)) => {
                let Some(status) = number.as_i64().and_then(|n| i32::try_from(n).ok()) else {
                    return Err(ExecOutputError::InvalidExitStatus { kind: "number" });
                };
                return Ok(Some(status));
            }
            Some(other) => {
                return Err(ExecOutputError::InvalidExitStatus {
                    kind: json_kind(other),
                });
            }
        }
    }
    Ok(None)
}

/// `result` as its two streams and exit status, rehydrating every bulk stub through `reader`.
pub fn hydrate_exec_output(
    result: &Value,
    reader: Option<&dyn BulkArtifactReader>,
) -> Result<ExecOutput, ExecOutputError> {
    if let Some(value) = result.get("output_artifact").filter(|v| !v.is_null()) {
        let artifact = value.as_str().filter(|id| !id.is_empty()).ok_or_else(|| {
            ExecOutputError::InvalidStreamField {
                field: "output_artifact".into(),
                kind: json_kind(value),
            }
        })?;
        return Err(ExecOutputError::UnhydratedBulkStub {
            field: "result".into(),
            artifact: artifact.to_owned(),
        });
    }
    Ok(ExecOutput {
        stdout: parse_exec_stream_field(result, "stdout", reader)?,
        stderr: parse_exec_stream_field(result, "stderr", reader)?,
        exit_code: exit_status(result)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    struct Reader<'a> {
        field: &'a str,
        text: Option<&'a str>,
    }
    impl BulkArtifactReader for Reader<'_> {
        fn read_bulk(&self, id: &str, selector: &str) -> Result<String, String> {
            assert_eq!(id, "ev_stream");
            assert_eq!(selector.strip_prefix('/'), Some(self.field));
            self.text
                .map(str::to_owned)
                .ok_or_else(|| "not retained".to_owned())
        }
    }

    fn spilled(field: &str, text: &str) -> Value {
        let body = json!({field: text}).to_string();
        let digest = sw_digest::digest::<sw_digest::Payload>(&body)
            .unwrap()
            .to_string();
        let head = &text[..text.floor_char_boundary(1024)];
        let tail = &text[text.ceil_char_boundary(text.len() - 1024)..];
        json!({
            "artifacts": [{"ref":"ev_stream", "content":digest, "bytes":body.len()}],
            field: {"head":head, "tail":tail, "bytes":text.len(), "content":digest,
                    "omitted_bytes":text.len() - head.len() - tail.len(),
                    "artifact":"ev_stream", "selector":format!("/{field}")}
        })
    }

    // The oracle starts with the generated command output. Only a genuine spill depends
    // on the reader. A damaged or missing retained value must never yield a partial answer.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]
        #[test]
        fn hydrate_exec_output_matches_the_reference_model(
            len in prop_oneof![5 => 0..=4096usize, 1 => 2047..=2049usize],
            chars in prop::collection::vec(any::<char>(), 1..36),
            fault in 0..8u8, error_stream in any::<bool>(), status in any::<i32>(),
        ) {
            let field = if error_stream { "stderr" } else { "stdout" };
            let mut text = String::new();
            for c in chars.iter().cycle() {
                if text.len()+c.len_utf8() > len { break; }
                text.push(*c);
            }
            text.push_str(&"x".repeat(len-text.len()));
            let mut result = if len > 2048 { spilled(field, &text) } else { json!({field: text}) };
            result["status"] = json!(status);
            let mut reader = Reader { field, text: Some(&text) };
            let mut corrupt = text.clone();
            if len > 2048 {
                match fault {
                    1 => reader.text = None,
                    2 => {
                        let i = text.ceil_char_boundary(1024);
                        let j = text.ceil_char_boundary(i+1);
                        let replacement = if &text[i..j] == "!" { "?" } else { "!" };
                        corrupt.replace_range(i..j, &replacement.repeat(j-i));
                        reader.text = Some(&corrupt);
                    },
                    3 => result[field]["selector"] = json!("/other"),
                    4 => result["artifacts"][0]["ref"] = json!("ev_wrong"),
                    5 => result[field] = json!({"unknown": "stub"}),
                    6 => result[field]["omitted_bytes"] = json!("1"),
                    _ => {}
                }
            }
            let answer = hydrate_exec_output(&result, (fault != 7).then_some(&reader as &dyn BulkArtifactReader));
            if len <= 2048 || fault == 0 {
                let (stdout, stderr) = if error_stream { (String::new(), text) } else { (text, String::new()) };
                prop_assert_eq!(answer, Ok(ExecOutput { stdout, stderr, exit_code: Some(status) }));
            } else {
                prop_assert!(answer.is_err());
            }
        }
    }

    #[test]
    fn rejects_a_changed_middle_even_when_the_ends_and_counts_match() {
        let mut text = "x".repeat(4096);
        let result = spilled("stdout", &text);
        text.replace_range(2100..2101, "z");
        let reader = Reader {
            field: "stdout",
            text: Some(&text),
        };
        assert!(matches!(
            hydrate_exec_output(&result, Some(&reader)),
            Err(ExecOutputError::HydrationFailed { .. })
        ));
    }

    #[test]
    fn unknown_objects_and_missing_evidence_are_never_empty_output() {
        for value in [
            json!({"artifact":"ev_stream"}),
            json!({"ref":"ev_stream","extra":0}),
            json!({"ref":" "}),
            json!(false),
            json!(1),
            json!([]),
        ] {
            assert!(matches!(
                hydrate_exec_output(&json!({"stdout":value}), None),
                Err(ExecOutputError::InvalidStreamField { .. })
            ));
        }
        for result in [
            json!({"stderr":{"ref":"ev_stream"}}),
            json!({"output_artifact":"ev_outer"}),
        ] {
            assert!(matches!(
                hydrate_exec_output(&result, None),
                Err(ExecOutputError::UnhydratedBulkStub { .. })
            ));
        }
        let ok = json!({"stdout":null,"exit_code":-1});
        assert_eq!(
            hydrate_exec_output(&ok, None).unwrap(),
            ExecOutput {
                exit_code: Some(-1),
                ..Default::default()
            }
        );
        for status in [json!(false), json!(1.2), json!("0"), json!(2147483648i64)] {
            assert!(matches!(
                hydrate_exec_output(&json!({"status":status}), None),
                Err(ExecOutputError::InvalidExitStatus { .. })
            ));
        }
        assert!(matches!(
            hydrate_exec_output(&Value::Null, None),
            Err(ExecOutputError::ResultNotAnObject { .. })
        ));
    }
}
