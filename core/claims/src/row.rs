//! Canonical claim row envelope, key digest, and freshness calculation (edges.md, decisions 12, 14, 16).

use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_digest::{CanonicalError, Payload};
use sw_kernel_types::Freshness;

use crate::model::{Cardinality, ClaimObject, StaleRule, Subject, Writer};

/// Canonical string form of a claim's object, used for many-valued keys and reverse-walk indexing.
pub fn object_key(object: &ClaimObject) -> Result<String, CanonicalError> {
    match object {
        ClaimObject::Subject { subject } => Ok(format!("subject:{}", subject.as_str())),
        ClaimObject::Reference(reference) => Ok(format!("reference:{}", reference.canonical())),
        ClaimObject::Value { value } => {
            let text = serde_json::to_string(value).unwrap_or_default();
            let canonical = sw_digest::canonicalize(&text)?;
            Ok(format!("value:{canonical}"))
        }
    }
}

/// Computes the canonical RFC 8785 digest key for a claim (decisions 12 and 14).
///
/// - `Cardinality::One`: keyed by `(subject, type, writer)` so a writer's new value replaces its old one in place.
/// - `Cardinality::Many`: keyed by `(subject, type, object_key, writer)`.
pub fn compute_claim_key(
    subject: &Subject,
    claim_type: &str,
    cardinality: Cardinality,
    object: &ClaimObject,
    writer: &Writer,
) -> Result<String, CanonicalError> {
    let payload = match cardinality {
        Cardinality::One => json!({
            "cardinality": "one",
            "subject": subject.as_str(),
            "type": claim_type,
            "writer": writer.stamp_id(),
        }),
        Cardinality::Many => json!({
            "cardinality": "many",
            "subject": subject.as_str(),
            "type": claim_type,
            "object": object_key(object)?,
            "writer": writer.stamp_id(),
        }),
    };
    let digest = sw_digest::digest::<Payload>(&payload.to_string())?;
    Ok(digest.to_string())
}

/// Unstamped claim input emitted by an observer or asserted by a principal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimInput {
    pub subject: Subject,
    #[serde(rename = "type")]
    pub claim_type: String,
    pub object: ClaimObject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Typed arguments for a checked condition (decision 16, track F).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
}

/// One stored claim row in the `claims` View.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaimRow {
    /// Canonical `sha256:...` digest key (includes `writer` and, for many-valued types, `object_key`).
    pub key: String,
    pub subject: Subject,
    /// Owning resource ID (`subject.resource()`), for fast release cleanup.
    pub resource: String,
    #[serde(rename = "type")]
    pub claim_type: String,
    pub cardinality: Cardinality,
    pub object: ClaimObject,
    /// Canonical object key, indexed by the kernel for O(log N) reverse walks.
    pub object_key: String,
    pub writer: Writer,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_generation: Option<u64>,
    pub observed_at: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default)]
    pub derived: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
}

impl ClaimRow {
    /// Constructs a canonical stamped claim row from a validated input and its type metadata.
    pub fn build(
        input: ClaimInput,
        cardinality: Cardinality,
        derived: bool,
        stale: &StaleRule,
        writer: Writer,
        observed_at: Timestamp,
    ) -> Result<Self, CanonicalError> {
        let obj_key = object_key(&input.object)?;
        let key = compute_claim_key(
            &input.subject,
            &input.claim_type,
            cardinality,
            &input.object,
            &writer,
        )?;
        let stale_at = stale.stale_after_seconds().and_then(|secs| {
            let secs_i64 = i64::try_from(secs).ok()?;
            observed_at
                .checked_add(SignedDuration::from_secs(secs_i64))
                .ok()
        });
        let resource = input.subject.resource().to_owned();
        Ok(Self {
            key,
            subject: input.subject,
            resource,
            claim_type: input.claim_type,
            cardinality,
            object: input.object,
            object_key: obj_key,
            writer,
            resource_generation: input.resource_generation,
            observed_at,
            stale_at,
            ended_at: None,
            evidence: input.evidence,
            note: input.note,
            derived,
            arguments: input.arguments,
        })
    }

    /// Whether the claim is live (not retracted or ended with its owning resource).
    pub fn is_live(&self) -> bool {
        self.ended_at.is_none()
    }

    /// Computes this claim's freshness at `now` against its stale rule and current resource Generation.
    pub fn freshness(
        &self,
        now: Timestamp,
        stale_rule: Option<&StaleRule>,
        current_resource_generation: Option<u64>,
    ) -> Freshness {
        if let Some(stale_at) = self.stale_at
            && now > stale_at
        {
            return Freshness::Stale;
        }
        if stale_rule.is_some_and(StaleRule::checks_generation)
            && let (Some(observed_gen), Some(current_gen)) =
                (self.resource_generation, current_resource_generation)
            && current_gen > observed_gen
        {
            return Freshness::Stale;
        }
        Freshness::Current
    }
}
