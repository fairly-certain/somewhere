//! Evidence (agents.md, "Evidence packets" and "The agent's six calls"; fixtures decision
//! 28): a read that keeps its evidence retains its whole document as an artifact, each row a
//! View folds from it points into that document, and the `evidence` View reads one
//! reference at a selector within a budget. A reference grants nothing by itself: each read
//! is a fresh Decision, an `information.transfer` question about the reference to the
//! reader's destination, recorded like any other.
//!
//! The readings picked where the design is open, as the Go kernel picked them:
//!
//! - The destination of an agent run `agent:<harness>/<run>` is `model:<harness>`, the
//!   provider its harness sends context to; a person's is `person:<principal>`, and the
//!   daemon's own `daemon:<id>`.
//! - The rows are the selected value's parts in order, each with its own selector: the
//!   items of an array, the members of an object by name, or the value itself; a string
//!   longer than half the byte budget is cut into chunks at character boundaries, each
//!   with its byte offset.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sw_digest::{Digest, Payload};

use crate::id::{EvidenceId, OperationId};
use crate::principal::Principal;
use crate::wire;

/// The `evidence` View's name.
pub const VIEW: &str = "evidence";

/// The action of an information-placement question.
pub const TRANSFER: &str = "information.transfer";

/// A link from a row to the retained read it came from: the artifact, the Operation that
/// retained it, its content digest, and the RFC 6901 selector of the row's value in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    #[serde(rename = "ref")]
    pub reference: EvidenceId,
    pub operation: OperationId,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub selector: String,
    #[serde(with = "wire::digest")]
    pub content: Digest<Payload>,
}

impl EvidenceRef {
    /// The same reference at `selector` below its own.
    #[must_use]
    pub fn below(&self, selector: &str) -> Self {
        Self {
            selector: format!("{}{selector}", self.selector),
            ..self.clone()
        }
    }

    /// The same retained read at its whole document.
    #[must_use]
    pub fn whole(&self) -> Self {
        Self {
            selector: String::new(),
            ..self.clone()
        }
    }
}

/// A read's retained document as a fold sees it: the reference and the pointer to the rows
/// in it, so the row at index `i` is at `<rows>/<i>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadEvidence {
    pub reference: EvidenceId,
    pub operation: OperationId,
    pub content: Digest<Payload>,
    pub rows: String,
}

impl ReadEvidence {
    /// The evidence of the row at `index`.
    pub fn at(&self, index: usize) -> EvidenceRef {
        EvidenceRef {
            reference: self.reference,
            operation: self.operation,
            selector: format!("{}/{index}", self.rows),
            content: self.content,
        }
    }
}

/// A field the sources disagree on, with one value per meaning; never trimmed to fit a
/// budget. Its cause is `unknown` unless a deterministic check settles it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Contradiction {
    pub field: String,
    pub values: Map<String, Value>,
    pub cause: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What one meaning says of a field, as a contradiction weighs it.
#[derive(Debug, Clone, PartialEq)]
pub enum Said {
    /// A value.
    Value(Value),
    /// A source answered, and what it answered cannot be told apart: an unknown value.
    Unknown,
    /// Nothing to weigh: the source was not read, or it holds no row.
    Nothing,
}

/// One meaning's say about a field, and how a contradiction's detail describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Observed {
    pub meaning: String,
    pub said: Said,
    pub describe: String,
}

/// The contradiction of `field` among `observed`, when there is one: two meanings with
/// different values, or a value beside an unknown one. Its cause is unknown and its values
/// name every meaning that said something, null for an unknown; its detail joins each
/// description.
pub fn contradiction(field: &str, observed: &[Observed]) -> Option<Contradiction> {
    let mut values = Map::new();
    let mut distinct: Vec<&Value> = Vec::new();
    let mut unknown = false;
    let mut detail = Vec::new();
    for o in observed {
        match &o.said {
            Said::Value(value) => {
                values.insert(o.meaning.clone(), value.clone());
                if !distinct.contains(&value) {
                    distinct.push(value);
                }
            }
            Said::Unknown => {
                values.insert(o.meaning.clone(), Value::Null);
                unknown = true;
            }
            Said::Nothing => continue,
        }
        detail.push(o.describe.clone());
    }
    let disagree = distinct.len() >= 2 || (unknown && !distinct.is_empty());
    disagree.then(|| Contradiction {
        field: field.to_owned(),
        values,
        cause: "unknown".into(),
        detail: Some(format!("{}.", detail.join("; "))),
    })
}

/// Where content read by `principal` goes.
pub fn destination(principal: &Principal) -> String {
    match principal {
        Principal::Agent { harness, .. } => format!("model:{harness}"),
        Principal::Person(name) => format!("person:{name}"),
        Principal::Daemon(id) => format!("daemon:{id}"),
    }
}

/// The upstream source an artifact was read or derived from (F33; matches the
/// `artifacts.derived_from` schema in `forge-store`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedFrom {
    pub instance: String,
    pub object: String,
    #[serde(with = "wire::digest")]
    pub access: Digest<Payload>,
}

/// Recorded revocation of a principal's access to an upstream source object (Slice 8, S7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRevocation {
    pub principal: Principal,
    pub instance: String,
    pub object: String,
    pub revoked_at: Timestamp,
    pub reason: String,
}

/// Whether delivered content can be recalled after revocation (never recallable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryRecall {
    OutsideRecall,
}

/// Record that an evidence artifact was already delivered to a destination before revocation.
/// Delivered content cannot be recalled (`recall == DeliveryRecall::OutsideRecall`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveredEvidence {
    #[serde(rename = "ref")]
    pub reference: EvidenceId,
    pub operation: OperationId,
    pub principal: Principal,
    pub destination: String,
    pub delivered_at: Timestamp,
    pub recall: DeliveryRecall,
}

/// Whether a cached evidence entry may serve offline within its declared validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CachePolicy {
    OfflineAllowed,
    OnlineOnly,
}

/// Declared access-validity window for a cached evidence read (Slice 8, S7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheValidity {
    #[serde(rename = "ref")]
    pub reference: EvidenceId,
    pub principal: Principal,
    pub valid_until: Timestamp,
    pub policy: CachePolicy,
}

/// A retained artifact as the evidence View reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Artifact {
    pub reference: EvidenceId,
    pub operation: OperationId,
    pub content: Digest<Payload>,
    pub retained_at: Timestamp,
    pub body: Value,
    pub derived_from: Option<DerivedFrom>,
}

/// One part of the selected value: its selector, and the value or a chunk of a long string
/// from its byte offset.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvidenceRow {
    pub selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Why a selector reads nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{selector} selects nothing in {reference}")]
pub struct NoValue {
    pub reference: EvidenceId,
    pub selector: String,
}

/// The parts of `artifact`'s document at `selector`, within half of `bytes` for one
/// string chunk.
pub fn rows(
    artifact: &Artifact,
    selector: &str,
    bytes: usize,
) -> Result<Vec<EvidenceRow>, NoValue> {
    // "/" names the member "" by RFC 6901, which no retained document has: a reader who
    // writes it means the whole document, as an empty selector reads it.
    let selector = if selector == "/" { "" } else { selector };
    let value = artifact.body.pointer(selector).ok_or_else(|| NoValue {
        reference: artifact.reference,
        selector: selector.to_owned(),
    })?;
    let part = |selector: String, value: &Value| EvidenceRow {
        selector,
        value: Some(value.clone()),
        offset: None,
        text: None,
    };
    let rows: Vec<EvidenceRow> = match value {
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(i, item)| part(format!("{selector}/{i}"), item))
            .collect(),
        Value::Object(members) => {
            let sorted: BTreeMap<&String, &Value> = members.iter().collect();
            sorted
                .into_iter()
                .map(|(name, item)| {
                    let escaped = name.replace('~', "~0").replace('/', "~1");
                    part(format!("{selector}/{escaped}"), item)
                })
                .collect()
        }
        Value::String(text) if text.len() > bytes / 2 => chunks(selector, text, (bytes / 2).max(1)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            vec![part(selector.to_owned(), value)]
        }
    };
    Ok(rows)
}

/// A long string as rows of at most `size` bytes, cut at character boundaries.
fn chunks(selector: &str, text: &str, size: usize) -> Vec<EvidenceRow> {
    let mut rows = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + size).min(text.len());
        while end > start + 1 && !text.is_char_boundary(end) {
            end -= 1;
        }
        // A character wider than the chunk is still one whole row.
        while !text.is_char_boundary(end) {
            end += 1;
        }
        rows.push(EvidenceRow {
            selector: selector.to_owned(),
            value: None,
            offset: Some(start),
            text: Some(text[start..end].to_owned()),
        });
        start = end;
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn said(meaning: &str, said: Said) -> Observed {
        Observed {
            meaning: meaning.into(),
            said,
            describe: meaning.into(),
        }
    }

    #[test]
    fn meanings_contradict_on_two_values_or_a_value_beside_an_unknown() {
        let v = |s: &str| Said::Value(json!(s));
        assert!(contradiction("f", &[said("a", v("1")), said("b", v("1"))]).is_none());
        assert!(contradiction("f", &[said("a", v("1")), said("b", Said::Nothing)]).is_none());
        assert!(contradiction("f", &[said("a", Said::Unknown)]).is_none());
        let two = contradiction("f", &[said("a", v("1")), said("b", v("2"))]).unwrap();
        assert_eq!(
            two.values,
            json!({"a": "1", "b": "2"}).as_object().cloned().unwrap()
        );
        assert_eq!(two.cause, "unknown");
        let unknown = contradiction("f", &[said("a", v("1")), said("b", Said::Unknown)]).unwrap();
        assert_eq!(unknown.values.get("b"), Some(&Value::Null));
    }

    #[test]
    fn a_long_string_is_cut_into_chunks_at_character_boundaries() {
        let rows = chunks("/s", "aéééb", 3);
        let joined: String = rows.iter().filter_map(|r| r.text.clone()).collect();
        assert_eq!(joined, "aéééb");
        assert!(
            rows.iter()
                .all(|r| r.text.as_ref().is_some_and(|t| t.len() <= 3))
        );
    }
}
